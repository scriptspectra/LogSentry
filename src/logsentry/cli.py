"""Command-line entry point for LogSentry."""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from logsentry import __version__
from logsentry.config import ConfigError, load_config
from logsentry.events import NormalizedEvent
from logsentry.ingestion import IngestionError, IngestionResult, ingest_file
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
    ingest_parser.add_argument("log_file", type=Path, help="authentication log file")
    ingest_parser.add_argument(
        "--year",
        type=int,
        help="explicit year for traditional syslog timestamps without a year",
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
