"""Tests for file-based authentication log ingestion."""

from datetime import datetime
from pathlib import Path

import pytest

from logsentry.ingestion import IngestionError, IssueKind, ingest_file

REFERENCE_TIME = datetime(2026, 11, 29, 12, 0, 0)
FIXTURE_PATH = Path(__file__).parent / "fixtures" / "synthetic_auth.log"


def test_ingest_synthetic_fixture_tracks_events_and_issues() -> None:
    """Collect supported fixture events and keep unsupported/malformed lines."""
    result = ingest_file(FIXTURE_PATH, reference_time=REFERENCE_TIME)

    assert result.lines_processed == 6
    assert result.supported_events == 4
    assert result.unsupported_lines == 1
    assert result.malformed_lines == 1
    assert result.issues[0].line_number == 5
    assert result.issues[0].kind is IssueKind.UNSUPPORTED
    assert result.issues[1].line_number == 6
    assert result.issues[1].kind is IssueKind.MALFORMED
    assert result.events[0].raw_line.endswith("\n")


def test_empty_file_has_zero_counts(tmp_path: Path) -> None:
    """Return a successful empty result for an empty input file."""
    log_file = tmp_path / "empty.log"
    log_file.write_bytes(b"")

    result = ingest_file(log_file, reference_time=REFERENCE_TIME)

    assert result.lines_processed == 0
    assert result.events == ()
    assert result.issues == ()
    assert result.unsupported_lines == 0
    assert result.malformed_lines == 0


def test_multiple_entries_keep_line_numbers(tmp_path: Path) -> None:
    """Continue after bad lines and report their exact input positions."""
    log_file = tmp_path / "mixed.log"
    log_file.write_text(
        "malformed line\n"
        "Nov 29 09:13:05 ubuntu sshd[1235]: "
        "Failed password for user from 192.0.2.1 port 4444 ssh2\n"
        "Nov 29 09:14:00 ubuntu sshd[1236]: Server listening on port 22\n",
        encoding="utf-8",
    )

    result = ingest_file(log_file, reference_time=REFERENCE_TIME)

    assert result.lines_processed == 3
    assert result.supported_events == 1
    assert [(issue.line_number, issue.kind) for issue in result.issues] == [
        (1, IssueKind.MALFORMED),
        (3, IssueKind.UNSUPPORTED),
    ]


def test_invalid_utf8_line_does_not_stop_ingestion(tmp_path: Path) -> None:
    """Record undecodable input as malformed and continue to following lines."""
    log_file = tmp_path / "invalid-encoding.log"
    log_file.write_bytes(
        b"\xff\n"
        b"Nov 29 09:13:05 ubuntu sshd[1235]: "
        b"Failed password for user from 192.0.2.1 port 4444 ssh2\n"
    )

    result = ingest_file(log_file, reference_time=REFERENCE_TIME)

    assert result.lines_processed == 2
    assert result.malformed_lines == 1
    assert result.supported_events == 1
    assert result.issues[0].line_number == 1


def test_missing_file_raises_operational_error(tmp_path: Path) -> None:
    """Surface file access failures for the CLI to report as operational errors."""
    with pytest.raises(IngestionError, match="Unable to read log file"):
        ingest_file(tmp_path / "missing.log", reference_time=REFERENCE_TIME)
