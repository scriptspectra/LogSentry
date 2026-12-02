"""Command-line entry point for LogSentry."""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from logsentry import __version__
from logsentry.backend.delivery import DeliverySettings
from logsentry.backend.stream import (
    backend_url_from_env,
    collector_token_from_env,
    process_stream,
)
from logsentry.config import ConfigError, load_config
from logsentry.connect import run_connect
from logsentry.detection import Alert, DetectionEngine, DetectionSettings, alert_to_dict
from logsentry.events import NormalizedEvent
from logsentry.ingestion import (
    IngestionError,
    IngestionResult,
    IssueKind,
    ParsingIssue,
    ingest_file,
    iter_ingest_lines,
)
from logsentry.jsonl import (
    EventJSONError,
    normalized_event_from_json_line,
    normalized_event_to_dict,
)
from logsentry.logging_config import configure_logging


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="Linux-focused security log analysis foundation.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="load settings from a TOML configuration file",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")
    ingest_parser = subparsers.add_parser(
        "ingest",
        help="parse supported Linux authentication log entries",
        description="Read a Linux authentication log file and summarize parsed events.",
    )
    ingest_parser.add_argument(
        "log_file",
        nargs="?",
        type=Path,
        help="authentication log file (omit when reading from --stdin)",
    )
    ingest_parser.add_argument(
        "--stdin",
        action="store_true",
        help="read newline-delimited records from stdin and emit JSON Lines events",
    )
    ingest_parser.add_argument(
        "--source",
        type=Path,
        help="source identifier for --stdin records (defaults to <stdin>)",
    )
    ingest_parser.add_argument(
        "--year",
        type=int,
        help="explicit year for traditional syslog timestamps without a year",
    )
    detect_parser = subparsers.add_parser(
        "detect",
        help="detect suspicious behavior in normalized JSON Lines events",
        description="Read normalized authentication events from stdin and emit alerts.",
    )
    detect_parser.add_argument(
        "--stdin",
        action="store_true",
        help="read normalized JSON Lines events from stdin",
    )
    process_parser = subparsers.add_parser(
        "process",
        help="persist normalized events locally, detect alerts, and optionally deliver",
        description=(
            "Read normalized JSON Lines, preserve local event/alert logs, and "
            "optionally queue secure backend delivery."
        ),
    )
    process_parser.add_argument(
        "--stdin", action="store_true", help="read normalized events from stdin"
    )
    process_parser.add_argument(
        "--event-log", type=Path, required=True, help="local normalized event JSONL log"
    )
    process_parser.add_argument(
        "--alert-log", type=Path, required=True, help="local structured alert JSONL log"
    )
    process_parser.add_argument(
        "--outbox-db",
        type=Path,
        help=(
            "durable SQLite delivery queue (required when backend delivery is enabled)"
        ),
    )
    process_parser.add_argument(
        "--backend-url",
        help="central backend base URL (or LOGSENTRY_BACKEND_URL)",
    )
    connect_parser = subparsers.add_parser(
        "connect",
        help="request permission and pair this Linux machine with a LogSentry server",
        description=(
            "Display monitoring disclosures, require explicit local consent, and "
            "pair this Linux host with a LogSentry workspace via browser approval."
        ),
    )
    connect_parser.add_argument(
        "--server",
        required=True,
        help="hosted LogSentry API base URL (e.g. https://api.example.com)",
    )
    connect_parser.add_argument(
        "--name",
        help="collector display name (defaults to machine hostname)",
    )
    connect_parser.add_argument(
        "--log-file",
        type=Path,
        default=Path("/var/log/auth.log"),
        help="Linux authentication log file to monitor (default: /var/log/auth.log)",
    )
    connect_parser.add_argument(
        "--state-dir",
        type=Path,
        help="directory for collector credentials, consent record, and outbox",
    )
    connect_parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="seconds to wait for browser approval (default: 600)",
    )
    connect_parser.add_argument(
        "--yes-i-consent",
        action="store_true",
        help="non-interactively confirm local monitoring consent",
    )
    return parser


def main() -> int:
    """Run the command-line interface."""
    parser = build_parser()
    args = parser.parse_args()

    if args.config is not None:
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            parser.error(str(exc))
        configure_logging(config.logging_level)

    if args.command == "ingest":
        if args.stdin:
            if args.log_file is not None:
                parser.error("provide either a log file or --stdin, not both")
            return _ingest_stdin(
                sys.stdin.buffer,
                args.source or Path("<stdin>"),
                year=args.year,
            )
        if args.log_file is None:
            parser.error("ingest requires a log file or --stdin")
        if args.source is not None:
            parser.error("--source can only be used with --stdin")
        try:
            result = ingest_file(
                args.log_file,
                reference_time=datetime.now().astimezone().replace(tzinfo=None),
                year=args.year,
            )
        except IngestionError as exc:
            print(f"logsentry: error: {exc}", file=sys.stderr)
            return 2
        _print_ingestion_result(result)
    elif args.command == "detect":
        if not args.stdin:
            parser.error("detect currently requires --stdin")
        settings = config.detection if args.config is not None else None
        return _detect_stdin(sys.stdin.buffer, DetectionEngine(settings))
    elif args.command == "process":
        if not args.stdin:
            parser.error("process currently requires --stdin")
        try:
            delivery_settings = DeliverySettings.from_env()
        except ValueError as exc:
            print(f"logsentry: invalid delivery settings: {exc}", file=sys.stderr)
            return 2
        return process_stream(
            sys.stdin.buffer,
            event_log=args.event_log,
            alert_log=args.alert_log,
            detection_settings=(
                config.detection if args.config is not None else DetectionSettings()
            ),
            backend_url=args.backend_url or backend_url_from_env(),
            outbox_path=args.outbox_db,
            collector_token=collector_token_from_env(),
            delivery_settings=delivery_settings,
        )
    elif args.command == "connect":
        return run_connect(
            server_url=args.server,
            collector_name=args.name,
            log_path=args.log_file,
            state_dir=args.state_dir,
            timeout_seconds=args.timeout,
            yes_i_consent=args.yes_i_consent,
        )

    return 0


def _print_ingestion_result(result: IngestionResult) -> None:
    """Print a concise summary, a small event sample, and issue details."""
    print(f"Ingestion summary: {result.source_file}")
    print(f"Lines processed: {result.lines_processed}")
    print(f"Supported events: {result.supported_events}")
    print(f"Unsupported lines: {result.unsupported_lines}")
    print(f"Malformed lines: {result.malformed_lines}")
    print("\nSample events (up to 5):")
    if result.events:
        for event in result.events[:5]:
            print(_format_event(event))
    else:
        print("(none)")

    if result.issues:
        print("\nParsing issues (up to 5):")
        for issue in result.issues[:5]:
            print(f"line {issue.line_number} [{issue.kind.value}]: {issue.message}")
        remaining = len(result.issues) - 5
        if remaining > 0:
            print(f"... and {remaining} more issue(s)")


def _format_event(event: NormalizedEvent) -> str:
    """Format one normalized event for terminal display."""
    timestamp = event.timestamp.isoformat(sep=" ")
    details = [
        f"{timestamp} (local time; timezone unspecified)",
        f"type={event.event_type.value}",
        f"host={event.hostname}",
        f"service={event.service}",
    ]
    if event.process_id is not None:
        details.append(f"pid={event.process_id}")
    if event.username is not None:
        details.append(f"username={event.username}")
    if event.authentication_method is not None:
        details.append(f"method={event.authentication_method}")
    if event.source_ip is not None:
        details.append(f"source_ip={event.source_ip}")
    if event.source_port is not None:
        details.append(f"source_port={event.source_port}")
    return "  " + " ".join(details)


def _ingest_stdin(stream: BinaryIO, source_file: Path, *, year: int | None) -> int:
    """Parse stdin incrementally and write normalized events as JSON Lines."""
    lines_processed = 0
    supported_events = 0
    unsupported_lines = 0
    malformed_lines = 0
    try:
        for record in iter_ingest_lines(stream, source_file, year=year):
            lines_processed += 1
            if isinstance(record, ParsingIssue):
                if record.kind is IssueKind.UNSUPPORTED:
                    unsupported_lines += 1
                else:
                    malformed_lines += 1
                    print(
                        f"{source_file}: line {record.line_number} "
                        f"[{record.kind.value}]: {record.message}",
                        file=sys.stderr,
                        flush=True,
                    )
                continue

            supported_events += 1
            print(
                json.dumps(normalized_event_to_dict(record), separators=(",", ":")),
                flush=True,
            )
    except OSError as exc:
        print(f"logsentry: error: unable to read stdin: {exc}", file=sys.stderr)
        return 2

    print(
        f"Stream ended for {source_file}: lines={lines_processed} "
        f"events={supported_events} unsupported={unsupported_lines} "
        f"malformed={malformed_lines}",
        file=sys.stderr,
        flush=True,
    )
    return 0


def _detect_stdin(stream: BinaryIO, engine: DetectionEngine) -> int:
    """Consume normalized JSON Lines and write each structured alert promptly."""
    lines_processed = 0
    alerts_emitted = 0
    invalid_records = 0
    try:
        for line_number, raw_line in enumerate(stream, start=1):
            lines_processed = line_number
            try:
                event = normalized_event_from_json_line(raw_line)
            except EventJSONError as exc:
                invalid_records += 1
                print(
                    f"stdin: line {line_number} [malformed event JSON]: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                continue

            for alert in engine.process(event):
                _print_alert(alert)
                alerts_emitted += 1
    except OSError as exc:
        print(f"logsentry: error: unable to read event stream: {exc}", file=sys.stderr)
        return 2

    print(
        f"Detection stream ended: lines={lines_processed} alerts={alerts_emitted} "
        f"invalid={invalid_records} suppressed={engine.suppressed_alert_count}",
        file=sys.stderr,
        flush=True,
    )
    return 2 if invalid_records else 0


def _print_alert(alert: Alert) -> None:
    """Write one alert as a flushed JSON Lines object."""
    print(json.dumps(alert_to_dict(alert), separators=(",", ":")), flush=True)
