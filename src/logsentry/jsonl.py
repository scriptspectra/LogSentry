"""JSON Lines serialization for normalized events."""

from datetime import datetime
from ipaddress import ip_address
import json
from pathlib import Path

from logsentry.events import EventType, NormalizedEvent


class EventJSONError(ValueError):
    """Raised when a JSON Lines record is not a normalized event."""


def normalized_event_to_dict(event: NormalizedEvent) -> dict[str, object]:
    """Convert a normalized event to a JSON-safe mapping."""
    timezone_name = (
        event.timestamp.tzname()
        if event.timestamp.tzinfo is not None
        and event.timestamp.utcoffset() is not None
        else None
    )
    return {
        "timestamp": event.timestamp.isoformat(sep=" "),
        "timestamp_timezone": timezone_name,
        "hostname": event.hostname,
        "service": event.service,
        "process_id": event.process_id,
        "event_type": event.event_type.value,
        "username": event.username,
        "source_ip": str(event.source_ip) if event.source_ip is not None else None,
        "source_port": event.source_port,
        "authentication_method": event.authentication_method,
        "invalid_user": event.invalid_user,
        "raw_line": event.raw_line,
        "source_file": str(event.source_file),
    }


def normalized_event_from_json_line(raw_line: bytes | str) -> NormalizedEvent:
    """Decode and validate one JSON Lines normalized-event record."""
    try:
        text = raw_line.decode("utf-8") if isinstance(raw_line, bytes) else raw_line
    except UnicodeDecodeError as exc:
        raise EventJSONError("record is not valid UTF-8") from exc

    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EventJSONError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise EventJSONError("record must be a JSON object")

    timestamp_value = _required_string(value, "timestamp")
    try:
        timestamp = datetime.fromisoformat(timestamp_value)
    except ValueError as exc:
        raise EventJSONError("timestamp must be an ISO-8601 datetime") from exc

    event_type_value = _required_string(value, "event_type")
    try:
        event_type = EventType(event_type_value)
    except ValueError as exc:
        raise EventJSONError(f"unsupported event_type: {event_type_value!r}") from exc

    source_ip_value = value.get("source_ip")
    if source_ip_value is not None and not isinstance(source_ip_value, str):
        raise EventJSONError("source_ip must be a string or null")
    try:
        source_ip = ip_address(source_ip_value) if source_ip_value is not None else None
    except ValueError as exc:
        raise EventJSONError("source_ip must be a valid IP address") from exc

    process_id = _optional_integer(value, "process_id", minimum=0)
    source_port = _optional_integer(value, "source_port", minimum=1, maximum=65535)
    username = _optional_string(value, "username")
    authentication_method = _optional_string(value, "authentication_method")
    raw_event_line = _required_string(value, "raw_line")
    source_file = _required_string(value, "source_file")
    invalid_user = value.get("invalid_user", False)
    if not isinstance(invalid_user, bool):
        raise EventJSONError("invalid_user must be a boolean")

    return NormalizedEvent(
        timestamp=timestamp,
        hostname=_required_string(value, "hostname"),
        service=_required_string(value, "service"),
        process_id=process_id,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        source_port=source_port,
        raw_line=raw_event_line,
        source_file=Path(source_file),
        authentication_method=authentication_method,
        invalid_user=invalid_user,
    )


def _required_string(value: dict[str, object], key: str) -> str:
    """Read a required string-valued JSON field."""
    field_value = value.get(key)
    if not isinstance(field_value, str):
        raise EventJSONError(f"{key} must be a string")
    return field_value


def _optional_string(value: dict[str, object], key: str) -> str | None:
    """Read an optional string-valued JSON field."""
    field_value = value.get(key)
    if field_value is not None and not isinstance(field_value, str):
        raise EventJSONError(f"{key} must be a string or null")
    return field_value


def _optional_integer(
    value: dict[str, object],
    key: str,
    *,
    minimum: int,
    maximum: int | None = None,
) -> int | None:
    """Read an optional integer field, rejecting booleans and out-of-range data."""
    field_value = value.get(key)
    if field_value is None:
        return None
    if type(field_value) is not int or field_value < minimum:
        raise EventJSONError(f"{key} must be an integer of at least {minimum}")
    if maximum is not None and field_value > maximum:
        raise EventJSONError(f"{key} must not exceed {maximum}")
    return field_value
