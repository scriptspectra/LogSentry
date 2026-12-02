"""Durable collector queue and stream-processing tests."""

import json
import sqlite3
import time
from io import BytesIO
from pathlib import Path
from threading import Event

import pytest

from logsentry.backend import delivery
from logsentry.backend.delivery import (
    DeliverySettings,
    DeliveryWorker,
    DurableOutbox,
    OutboxFullError,
)
from logsentry.backend.stream import process_stream
from logsentry.detection import DetectionSettings
from tests.backend.conftest import event_payload


def test_outbox_persists_records_and_rejects_queue_overflow(tmp_path: Path) -> None:
    database = tmp_path / "outbox.sqlite3"
    outbox = DurableOutbox(database, max_pending=1)
    record_id = outbox.enqueue("events", {"raw_line": "synthetic"})

    reopened = DurableOutbox(database, max_pending=1)
    assert reopened.due_batch(10) == [(record_id, "events", {"raw_line": "synthetic"})]
    with reopened._connect() as connection:
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == 2
    with pytest.raises(OutboxFullError):
        reopened.enqueue("alerts", {"alert_id": "test"})


def test_delivery_worker_retains_failed_batch_then_retries(
    tmp_path: Path,
) -> None:
    outbox = DurableOutbox(tmp_path / "outbox.sqlite3")
    outbox.enqueue("events", {"raw_line": "synthetic"})
    failed = Event()
    delivered = Event()
    attempts = 0

    def sender(
        _url: str,
        _kind: str,
        _records: list[dict[str, object]],
        _token: str,
        _timeout: float,
    ) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            failed.set()
            raise OSError("network unavailable")
        delivered.set()

    settings = DeliverySettings(
        outbox_batch_size=10,
        delivery_retry_max_seconds=1,
    )
    worker = DeliveryWorker(
        outbox,
        backend_url="https://backend.example.test",
        collector_token="synthetic-token",
        settings=settings,
        sender=sender,
        heartbeat_sender=lambda *_: None,
    )
    worker.start()
    try:
        assert failed.wait(2)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with sqlite3.connect(outbox.path) as connection:
                row = connection.execute(
                    "SELECT attempts FROM delivery_outbox"
                ).fetchone()
                if row and row[0] == 1:
                    connection.execute("UPDATE delivery_outbox SET next_attempt_at = 0")
                    break
            time.sleep(0.01)
        else:
            pytest.fail("failed batch was not retained for retry")
        assert delivered.wait(2)
        deadline = time.monotonic() + 2
        while outbox.pending_count() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert outbox.pending_count() == 0
    finally:
        worker.stop(timeout=2)


def test_delivery_worker_sends_heartbeat_without_waiting_for_events(
    tmp_path: Path,
) -> None:
    outbox = DurableOutbox(tmp_path / "outbox.sqlite3")
    heartbeats: list[tuple[str, str, float]] = []
    sent = Event()

    def heartbeat_sender(url: str, token: str, timeout: float) -> None:
        heartbeats.append((url, token, timeout))
        sent.set()

    worker = DeliveryWorker(
        outbox,
        backend_url="https://backend.example.test",
        collector_token="synthetic-token",
        settings=DeliverySettings(heartbeat_interval_seconds=0.05),
        heartbeat_sender=heartbeat_sender,
    )
    worker.start()
    try:
        assert sent.wait(1)
    finally:
        worker.stop(timeout=1)

    assert heartbeats == [("https://backend.example.test", "synthetic-token", 5.0)]


def test_process_stream_preserves_events_and_reports_malformed_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    payload = event_payload() | {"raw_line": "synthetic event"}
    input_stream = BytesIO(
        (json.dumps(payload) + "\n" + '{"invalid": true}\n').encode()
    )
    event_log = tmp_path / "events.jsonl"
    alert_log = tmp_path / "alerts.jsonl"

    exit_code = process_stream(
        input_stream,
        event_log=event_log,
        alert_log=alert_log,
        detection_settings=DetectionSettings(),
    )

    assert exit_code == 2
    assert json.loads(event_log.read_text(encoding="utf-8"))["raw_line"] == (
        "synthetic event"
    )
    assert alert_log.read_text(encoding="utf-8") == ""
    assert "line 2 [malformed event JSON]" in capsys.readouterr().err


def test_process_stream_queues_backend_delivery_without_losing_local_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = event_payload() | {"raw_line": "durable synthetic event"}
    outbox_path = tmp_path / "outbox.sqlite3"

    def offline_sender(
        _url: str,
        _kind: str,
        _records: list[dict[str, object]],
        _token: str,
        _timeout: float,
    ) -> None:
        raise OSError("synthetic backend outage")

    monkeypatch.setattr(delivery, "_send_batch", offline_sender)
    monkeypatch.setattr(delivery, "_send_heartbeat", lambda *_: None)
    exit_code = process_stream(
        BytesIO((json.dumps(payload) + "\n").encode()),
        event_log=tmp_path / "events.jsonl",
        alert_log=tmp_path / "alerts.jsonl",
        detection_settings=DetectionSettings(),
        backend_url="https://backend.example.test",
        outbox_path=outbox_path,
        collector_token="synthetic-token",
        delivery_settings=DeliverySettings(),
    )

    assert exit_code == 0
    assert "durable synthetic event" in (tmp_path / "events.jsonl").read_text(
        encoding="utf-8"
    )
    assert DurableOutbox(outbox_path).pending_count() == 1
