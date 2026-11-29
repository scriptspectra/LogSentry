"""Line-by-line ingestion of Linux authentication log files."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from logsentry.events import NormalizedEvent
from logsentry.parser import ParseError, parse_auth_line


class IngestionError(OSError):
    """Raised when an input log cannot be opened or read."""


class IssueKind(StrEnum):
    """Classification for lines that did not produce normalized events."""

    UNSUPPORTED = "unsupported"
    MALFORMED = "malformed"


@dataclass(frozen=True)
class ParsingIssue:
    """Details for one unsupported or malformed input line."""

    line_number: int
    kind: IssueKind
    message: str
    raw_line: str


@dataclass(frozen=True)
class IngestionResult:
    """Events, line counts, and nonfatal parsing issues for one input file."""

    source_file: Path
    events: tuple[NormalizedEvent, ...]
    issues: tuple[ParsingIssue, ...]
    lines_processed: int

    @property
    def supported_events(self) -> int:
        """Return the number of successfully parsed events."""
        return len(self.events)

    @property
    def unsupported_lines(self) -> int:
        """Return the count of valid lines without a supported message."""
        return sum(issue.kind is IssueKind.UNSUPPORTED for issue in self.issues)

    @property
    def malformed_lines(self) -> int:
        """Return the count of lines that could not be safely parsed."""
        return sum(issue.kind is IssueKind.MALFORMED for issue in self.issues)


def iter_ingest_lines(
    lines: Iterable[bytes],
    source_file: str | Path,
    *,
    reference_time: datetime | None = None,
    year: int | None = None,
) -> Iterator[NormalizedEvent | ParsingIssue]:
    """Parse a byte stream one line at a time using the shared auth parser."""
    source = Path(source_file)
    for line_number, raw_bytes in enumerate(lines, start=1):
        try:
            raw_line = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            yield ParsingIssue(
                line_number=line_number,
                kind=IssueKind.MALFORMED,
                message="Line is not valid UTF-8",
                raw_line=raw_bytes.decode("utf-8", errors="surrogateescape"),
            )
            continue

        try:
            event = parse_auth_line(
                raw_line,
                source,
                reference_time=reference_time,
                year=year,
            )
        except ParseError as exc:
            yield ParsingIssue(
                line_number=line_number,
                kind=IssueKind.MALFORMED,
                message=str(exc),
                raw_line=raw_line,
            )
            continue

        if event is None:
            yield ParsingIssue(
                line_number=line_number,
                kind=IssueKind.UNSUPPORTED,
                message="No supported authentication message matched",
                raw_line=raw_line,
            )
        else:
            yield event


def ingest_file(
    path: str | Path,
    *,
    reference_time: datetime | None = None,
    year: int | None = None,
) -> IngestionResult:
    """Read a log file incrementally and collect events and line-level issues."""
    source_file = Path(path)
    events: list[NormalizedEvent] = []
    issues: list[ParsingIssue] = []
    lines_processed = 0

    try:
        with source_file.open("rb") as log_file:
            for record in iter_ingest_lines(
                log_file,
                source_file,
                reference_time=reference_time,
                year=year,
            ):
                lines_processed += 1
                if isinstance(record, ParsingIssue):
                    issues.append(record)
                else:
                    events.append(record)
    except OSError as exc:
        raise IngestionError(f"Unable to read log file {source_file}: {exc}") from exc

    return IngestionResult(
        source_file=source_file,
        events=tuple(events),
        issues=tuple(issues),
        lines_processed=lines_processed,
    )
