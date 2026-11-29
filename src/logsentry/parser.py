"""Parsers for traditional syslog-formatted Linux authentication records."""

import re
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path

from logsentry.events import EventType, NormalizedEvent

_HEADER_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<hostname>\S+) "
    r"(?P<service>[\w./@-]+)(?:\[(?P<pid>\d+)\])?: "
    r"(?P<message>.*)$"
)
_TIMESTAMP_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<clock>\d{2}:\d{2}:\d{2})$"
)
_AUTH_PATTERN = re.compile(
    r"^(?P<status>Failed|Accepted) "
    r"(?P<method>password|publickey) for "
    r"(?:(?P<invalid_user>invalid user) )?"
    r"(?P<username>\S+)(?P<details>.*)$"
)
_INVALID_USER_PATTERN = re.compile(r"^Invalid user (?P<username>\S+)(?P<details>.*)$")
_CONNECTION_PATTERN = re.compile(
    r"^(?P<kind>Connection closed|Disconnected)"
    r"(?:(?: by| from)\s+(?P<details>.*))?\.?$"
)
_CONNECTION_USER_PATTERN = re.compile(
    r"^(?:(?:authenticating|invalid) )?user (?P<username>\S+)"
    r"(?:\s+(?P<peer>.*))?$"
)
_PAM_PATTERN = re.compile(
    r"^pam_unix\(sshd(?::[^)]*)?\): authentication failure(?:;(?P<details>.*))?$"
)
_PAM_FIELD_PATTERN = re.compile(r"(?:^|\s)(?P<key>rhost|user)=(?P<value>\S*)")
_FROM_PATTERN = re.compile(r"\bfrom\s+(?P<address>\S+)(?:\s+port\s+(?P<port>\S+))?")
_DIRECT_PEER_PATTERN = re.compile(
    r"^(?P<address>\S+)(?:\s+port\s+(?P<port>\S+))?(?:\s|$)"
)
_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


class ParseError(ValueError):
    """Raised when a log line has invalid structure or field values."""


def parse_syslog_timestamp(
    value: str,
    *,
    reference_time: datetime | None = None,
    year: int | None = None,
) -> datetime:
    """Parse a yearless syslog timestamp into naive local wall time.

    If ``year`` is omitted, the closest valid date among the reference year and
    its adjacent years is used. The reference time must also be naive local
    wall time; no UTC or timezone is inferred from a traditional syslog entry.
    """
    match = _TIMESTAMP_PATTERN.fullmatch(value)
    if match is None or match["month"] not in _MONTHS:
        raise ParseError(f"Invalid syslog timestamp: {value!r}")

    month = _MONTHS[match["month"]]
    day = int(match["day"])
    hour, minute, second = (int(part) for part in match["clock"].split(":"))
    if year is not None:
        if isinstance(year, bool) or not 1 <= year <= 9999:
            raise ParseError(f"Invalid year for syslog timestamp: {year}")
        return _build_datetime(year, month, day, hour, minute, second, value)

    if reference_time is None:
        reference_time = datetime.now().astimezone().replace(tzinfo=None)
    elif reference_time.tzinfo is not None:
        raise ParseError("reference_time must be naive local wall time")

    candidates: list[datetime] = []
    for candidate_year in range(
        max(1, reference_time.year - 1), min(9999, reference_time.year + 1) + 1
    ):
        try:
            candidates.append(
                datetime(candidate_year, month, day, hour, minute, second)
            )
        except ValueError:
            continue

    if not candidates:
        raise ParseError(
            f"Timestamp has no valid date near {reference_time.year}: {value!r}"
        )
    candidates.sort(key=lambda candidate: abs(candidate - reference_time))
    if len(candidates) > 1 and abs(candidates[0] - reference_time) == abs(
        candidates[1] - reference_time
    ):
        raise ParseError(
            f"Timestamp year is ambiguous near {reference_time}: {value!r}"
        )
    return candidates[0]


def parse_auth_line(
    raw_line: str,
    source_file: str | Path,
    *,
    reference_time: datetime | None = None,
    year: int | None = None,
) -> NormalizedEvent | None:
    """Parse one syslog line; return None for valid but unsupported messages."""
    line = raw_line.rstrip("\r\n")
    header = _HEADER_PATTERN.fullmatch(line)
    if header is None:
        raise ParseError("Line does not match the supported syslog header format")

    timestamp = parse_syslog_timestamp(
        header["timestamp"], reference_time=reference_time, year=year
    )
    service = header["service"]
    if service not in {"sshd", "sshd-session"}:
        return None

    message = header["message"]
    common = {
        "timestamp": timestamp,
        "hostname": header["hostname"],
        "service": service,
        "process_id": int(header["pid"]) if header["pid"] is not None else None,
        "raw_line": raw_line,
        "source_file": Path(source_file),
    }

    auth_match = _AUTH_PATTERN.fullmatch(message)
    if auth_match is not None:
        source_ip, source_port = _extract_from_peer(auth_match["details"])
        status = auth_match["status"]
        return NormalizedEvent(
            **common,
            event_type=(
                EventType.AUTHENTICATION_FAILURE
                if status == "Failed"
                else EventType.AUTHENTICATION_SUCCESS
            ),
            username=auth_match["username"],
            source_ip=source_ip,
            source_port=source_port,
            authentication_method=auth_match["method"],
            invalid_user=auth_match["invalid_user"] is not None,
        )

    invalid_match = _INVALID_USER_PATTERN.fullmatch(message)
    if invalid_match is not None:
        source_ip, source_port = _extract_from_peer(invalid_match["details"])
        return NormalizedEvent(
            **common,
            event_type=EventType.INVALID_USER,
            username=invalid_match["username"],
            source_ip=source_ip,
            source_port=source_port,
        )

    pam_match = _PAM_PATTERN.fullmatch(message)
    if pam_match is not None:
        fields = {
            match["key"]: match["value"]
            for match in _PAM_FIELD_PATTERN.finditer(pam_match["details"] or "")
        }
        source_ip = _parse_ip(fields.get("rhost")) if fields.get("rhost") else None
        username = fields.get("user") or None
        return NormalizedEvent(
            **common,
            event_type=EventType.PAM_AUTHENTICATION_FAILURE,
            username=username,
            source_ip=source_ip,
            source_port=None,
        )

    connection_match = _CONNECTION_PATTERN.fullmatch(message)
    if connection_match is not None:
        details = (connection_match["details"] or "").strip()
        username: str | None = None
        user_match = _CONNECTION_USER_PATTERN.fullmatch(details)
        if user_match is not None:
            username = user_match["username"]
            details = user_match["peer"] or ""

        source_ip, source_port = _extract_direct_peer(details)
        event_type = (
            EventType.CONNECTION_CLOSED
            if connection_match["kind"] == "Connection closed"
            else EventType.DISCONNECTED
        )
        return NormalizedEvent(
            **common,
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            source_port=source_port,
        )

    return None


def _build_datetime(
    year: int, month: int, day: int, hour: int, minute: int, second: int, source: str
) -> datetime:
    """Build a timestamp and expose calendar errors as parse errors."""
    try:
        return datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise ParseError(f"Invalid syslog timestamp {source!r}: {exc}") from exc


def _extract_from_peer(
    details: str,
) -> tuple[IPv4Address | IPv6Address | None, int | None]:
    """Extract optional address and port from an OpenSSH ``from`` clause."""
    match = _FROM_PATTERN.search(details)
    if match is None:
        if re.search(r"\b(?:from|port)\b", details):
            raise ParseError(f"Invalid source address or port details: {details!r}")
        return None, None
    if re.search(r"\bport\b", details[match.end() :]):
        raise ParseError(f"Invalid source address or port details: {details!r}")
    return _validate_peer(match["address"], match["port"])


def _extract_direct_peer(
    details: str,
) -> tuple[IPv4Address | IPv6Address | None, int | None]:
    """Extract optional address and port from a connection-status message."""
    if not details or details.startswith("["):
        return None, None
    match = _DIRECT_PEER_PATTERN.match(details)
    if match is None:
        raise ParseError(f"Invalid connection peer details: {details!r}")
    return _validate_peer(match["address"], match["port"])


def _validate_peer(
    address: str, port: str | None
) -> tuple[IPv4Address | IPv6Address, int | None]:
    """Validate an IP address and optional TCP source port."""
    parsed_address = _parse_ip(address)
    parsed_port: int | None = None
    if port is not None:
        try:
            parsed_port = int(port)
        except ValueError as exc:
            raise ParseError(f"Invalid source port: {port!r}") from exc
        if not 1 <= parsed_port <= 65535:
            raise ParseError(f"Source port is outside the valid range: {port!r}")
    return parsed_address, parsed_port


def _parse_ip(value: str) -> IPv4Address | IPv6Address:
    """Parse an IP address, raising a useful parser error on invalid input."""
    try:
        return ip_address(value)
    except ValueError as exc:
        raise ParseError(f"Invalid source IP address: {value!r}") from exc
