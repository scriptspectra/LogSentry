"""Normalized event types produced by supported log parsers."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path


class EventType(StrEnum):
    """Supported authentication and SSH connection event categories."""

    AUTHENTICATION_FAILURE = "authentication_failure"
    AUTHENTICATION_SUCCESS = "authentication_success"
    INVALID_USER = "invalid_user"
    CONNECTION_CLOSED = "connection_closed"
    DISCONNECTED = "disconnected"
    PAM_AUTHENTICATION_FAILURE = "pam_authentication_failure"


@dataclass(frozen=True)
class NormalizedEvent:
    """A parsed security event with optional fields left explicitly empty."""

    timestamp: datetime
    hostname: str
    service: str
    process_id: int | None
    event_type: EventType
    username: str | None
    source_ip: IPv4Address | IPv6Address | None
    source_port: int | None
    raw_line: str
    source_file: Path
    authentication_method: str | None = None
    invalid_user: bool = False
