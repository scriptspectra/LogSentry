"""Local stream processing and optional durable backend delivery."""

import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import BinaryIO, TextIO

from logsentry.backend.delivery import (
    DeliverySettings,
    DeliveryWorker,
    DurableOutbox,
    OutboxFullError,
)
from logsentry.detection import DetectionEngine, DetectionSettings, alert_to_dict
from logsentry.jsonl import (
    EventJSONError,
    normalized_event_from_json_line,
    normalized_event_to_dict,
)


def process_stream(
    stream: BinaryIO,
    *,
    event_log: Path,
    alert_log: Path,
    detection_settings: DetectionSettings,
    backend_url: str | None = None,
    outbox_path: Path | None = None,
    collector_token: str | None = None,
    delivery_settings: DeliverySettings | None = None,
) -> int:
    """Persist local JSONL and detect events while optionally queueing delivery."""
    if backend_url and (outbox_path is None or collector_token is None):
        print(
            "logsentry: backend delivery requires an outbox path and collector token",
            file=sys.stderr,
        )
        return 2
    try:
        event_stream = _open_private_append(event_log)
        alert_stream = _open_private_append(alert_log)
    except OSError as exc:
        print(f"logsentry: unable to open local output log: {exc}", file=sys.stderr)
        return 2

    outbox: DurableOutbox | None = None
    worker: DeliveryWorker | None = None
    if backend_url:
        try:
            config = delivery_settings or DeliverySettings.from_env()
            outbox = DurableOutbox(outbox_path, max_pending=config.outbox_max_pending)
            worker = DeliveryWorker(
                outbox,
                backend_url=backend_url,
                collector_token=collector_token or "",
                settings=config,
            )
            worker.start()
        except (OSError, ValueError, sqlite3.Error) as exc:
            event_stream.close()
            alert_stream.close()
            print(
                f"logsentry: unable to initialize durable delivery: {exc}",
                file=sys.stderr,
            )
            return 2

    engine = DetectionEngine(detection_settings)
    malformed = 0
    line_number = 0
    exit_code = 0
    try:
        for line_number, raw_line in enumerate(stream, start=1):
            try:
                event = normalized_event_from_json_line(raw_line)
            except EventJSONError as exc:
                malformed += 1
                print(
                    f"stdin: line {line_number} [malformed event JSON]: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            normalized = normalized_event_to_dict(event)
            _write_json_line(event_stream, normalized)
            alert_values = [alert_to_dict(alert) for alert in engine.process(event)]
            for alert_value in alert_values:
                _write_json_line(alert_stream, alert_value)
            if outbox is not None:
                outbox.enqueue("events", normalized)
                for alert_value in alert_values:
                    outbox.enqueue("alerts", alert_value)
    except (OSError, OutboxFullError, sqlite3.Error, ValueError) as exc:
        print(
            f"logsentry: stream processing stopped at line {line_number}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        exit_code = 2
    finally:
        event_stream.close()
        alert_stream.close()
        if worker is not None:
            worker.stop(
                timeout=(
                    delivery_settings or DeliverySettings.from_env()
                ).delivery_timeout_seconds
                + 1.0
            )

    if malformed:
        exit_code = 2
    print(
        f"Processing stream ended: lines={line_number} malformed={malformed} "
        f"pending_delivery={outbox.pending_count() if outbox else 0}",
        file=sys.stderr,
        flush=True,
    )
    return exit_code


def backend_url_from_env() -> str | None:
    """Read an optional backend URL without exposing the collector token."""
    value = os.getenv("LOGSENTRY_BACKEND_URL", "").strip()
    return value or None


def collector_token_from_env() -> str | None:
    """Read the opaque collector credential from the child process environment."""
    value = os.getenv("LOGSENTRY_COLLECTOR_TOKEN", "").strip()
    return value or None


def _open_private_append(path: Path) -> TextIO:
    """Create an append-only JSONL output and restrict it to the current user."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = path.open("a", encoding="utf-8")
    os.chmod(path, 0o600)
    return stream


def _write_json_line(stream: TextIO, value: dict[str, object]) -> None:
    """Write one complete JSON object and flush it for local tailing."""
    stream.write(json.dumps(value, separators=(",", ":"), ensure_ascii=True) + "\n")
    stream.flush()
