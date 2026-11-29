"""Tests for OpenSSH and PAM authentication log parsing."""

from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

import pytest

from logsentry.events import EventType, NormalizedEvent
from logsentry.parser import ParseError, parse_auth_line, parse_syslog_timestamp

REFERENCE_TIME = datetime(2026, 11, 29, 12, 0, 0)
SOURCE_FILE = Path("synthetic_auth.log")


def parse_message(
    message: str, *, header: str = "ubuntu sshd[1234]"
) -> NormalizedEvent | None:
    """Parse a test message with a stable timestamp reference."""
    return parse_auth_line(
        f"Nov 29 09:12:31 {header}: {message}",
        SOURCE_FILE,
        reference_time=REFERENCE_TIME,
    )


def test_failed_password_for_invalid_user() -> None:
    """Preserve failure status and mark the invalid-user context."""
    event = parse_message(
        "Failed password for invalid user admin from 192.168.1.10 port 54321 ssh2"
    )

    assert event is not None
    assert event.event_type is EventType.AUTHENTICATION_FAILURE
    assert event.username == "admin"
    assert event.invalid_user is True
    assert event.authentication_method == "password"
    assert event.source_ip == ip_address("192.168.1.10")
    assert event.source_port == 54321


def test_failed_password_for_known_user() -> None:
    """Parse a failed password attempt without invalid-user metadata."""
    event = parse_message(
        "Failed password for sachini from 192.168.1.10 port 54322 ssh2"
    )

    assert event is not None
    assert event.event_type is EventType.AUTHENTICATION_FAILURE
    assert event.username == "sachini"
    assert event.invalid_user is False
    assert event.source_port == 54322


@pytest.mark.parametrize(
    ("message", "method"),
    [
        ("Accepted password for sachini from 192.0.2.1 port 22 ssh2", "password"),
        ("Accepted publickey for sachini from 2001:db8::1 port 2222 ssh2", "publickey"),
    ],
)
def test_successful_authentication(message: str, method: str) -> None:
    """Parse successful password and public-key authentication."""
    event = parse_message(message)

    assert event is not None
    assert event.event_type is EventType.AUTHENTICATION_SUCCESS
    assert event.username == "sachini"
    assert event.authentication_method == method


def test_missing_optional_fields_are_none() -> None:
    """Do not invent process, address, port, or username values."""
    event = parse_message(
        "Accepted password for account",
        header="ubuntu sshd",
    )

    assert event is not None
    assert event.process_id is None
    assert event.source_ip is None
    assert event.source_port is None
    assert event.username == "account"
    assert event.raw_line.endswith("Accepted password for account")
    assert event.source_file == SOURCE_FILE


def test_invalid_user_notice_is_supported() -> None:
    """Parse the standalone OpenSSH invalid-user message."""
    event = parse_message("Invalid user guest from 192.0.2.8 port 45000")

    assert event is not None
    assert event.event_type is EventType.INVALID_USER
    assert event.username == "guest"


def test_pam_authentication_failure() -> None:
    """Extract optional username and remote IP from a PAM failure."""
    event = parse_message(
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 "
        "euid=0 tty=ssh ruser= rhost=192.0.2.9 user=guest"
    )

    assert event is not None
    assert event.event_type is EventType.PAM_AUTHENTICATION_FAILURE
    assert event.username == "guest"
    assert event.source_ip == ip_address("192.0.2.9")
    assert event.source_port is None


@pytest.mark.parametrize(
    ("message", "event_type"),
    [
        (
            "Connection closed by 192.0.2.5 port 5555 [preauth]",
            EventType.CONNECTION_CLOSED,
        ),
        (
            "Disconnected from authenticating user guest 192.0.2.6 port 5556",
            EventType.DISCONNECTED,
        ),
    ],
)
def test_connection_status_messages(message: str, event_type: EventType) -> None:
    """Parse supported SSH connection closure and disconnect messages."""
    event = parse_message(message)

    assert event is not None
    assert event.event_type is event_type
    assert event.source_ip is not None


def test_connection_message_can_omit_remote_peer() -> None:
    """Keep available username data when a connection line omits its peer."""
    event = parse_message("Connection closed by authenticating user guest")

    assert event is not None
    assert event.event_type is EventType.CONNECTION_CLOSED
    assert event.username == "guest"
    assert event.source_ip is None


def test_unrecognized_sshd_message_is_unsupported() -> None:
    """Do not treat every syntactically valid sshd line as an event."""
    assert parse_message("Server listening on 0.0.0.0 port 22.") is None


@pytest.mark.parametrize(
    "message",
    [
        "Failed password for account from not-an-ip port 22",
        "Failed password for account from 192.0.2.1 port 70000",
        "Failed password for account from 192.0.2.1 port nope",
    ],
)
def test_invalid_ip_and_port_are_parse_errors(message: str) -> None:
    """Reject malformed addresses and ports rather than emitting bad events."""
    with pytest.raises(ParseError):
        parse_message(message)


def test_malformed_header_is_parse_error() -> None:
    """Reject lines that do not have a supported syslog header."""
    with pytest.raises(ParseError, match="syslog header"):
        parse_auth_line("garbage", SOURCE_FILE, reference_time=REFERENCE_TIME)


def test_timestamp_uses_explicit_year() -> None:
    """Honor an explicitly supplied year for archived log files."""
    assert parse_syslog_timestamp("Nov 29 09:12:31", year=2024) == datetime(
        2024, 11, 29, 9, 12, 31
    )


def test_yearless_timestamp_selects_nearest_year_across_boundary() -> None:
    """Infer adjacent-year dates around New Year from a fixed reference."""
    reference = datetime(2026, 1, 1, 0, 1, 0)

    assert parse_syslog_timestamp(
        "Dec 31 23:59:00", reference_time=reference
    ) == datetime(2025, 12, 31, 23, 59, 0)
    assert parse_syslog_timestamp(
        "Jan  1 00:00:30", reference_time=reference
    ) == datetime(2026, 1, 1, 0, 0, 30)


def test_invalid_timestamp_is_parse_error() -> None:
    """Reject invalid calendar dates instead of fabricating timestamps."""
    with pytest.raises(ParseError, match="Invalid syslog timestamp"):
        parse_syslog_timestamp("Feb 30 12:00:00", year=2026)


@pytest.mark.parametrize("year", [0, 10000, True])
def test_invalid_explicit_year_is_parse_error(year: int) -> None:
    """Reject invalid calendar years, including bool values passed to the API."""
    with pytest.raises(ParseError, match="Invalid year"):
        parse_syslog_timestamp("Nov 29 09:12:31", year=year)


def test_aware_reference_time_is_rejected() -> None:
    """Require local wall time rather than silently converting a timezone."""
    with pytest.raises(ParseError, match="naive local wall time"):
        parse_syslog_timestamp(
            "Nov 29 09:12:31",
            reference_time=datetime(2026, 11, 29, tzinfo=timezone.utc),
        )
