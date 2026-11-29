"""Persistence helpers that keep ingestion idempotent across retries."""

import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from logsentry.backend.models import SecurityAlert, SecurityEvent
from logsentry.backend.schemas import AlertInput, EventInput


def insert_events(
    session: Session, collector_id: UUID, workspace_id: UUID, events: list[EventInput]
) -> list[SecurityEvent]:
    """Insert new event fingerprints, returning only records persisted now."""
    values_by_fingerprint: dict[str, dict[str, object]] = {}
    for event in events:
        payload = event.model_dump(mode="json")
        fingerprint = _fingerprint(payload)
        if fingerprint in values_by_fingerprint:
            continue
        occurred_at, timestamp_is_aware = _timestamp_for_storage(event.timestamp)
        values_by_fingerprint[fingerprint] = {
            "id": uuid4(),
            "workspace_id": workspace_id,
            "collector_id": collector_id,
            "fingerprint": fingerprint,
            "occurred_at": occurred_at,
            "timestamp_is_aware": timestamp_is_aware,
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
            "source_file": event.source_file,
            "payload": payload,
            "received_at": datetime.now(timezone.utc),
        }
    return _insert_idempotently(
        session,
        SecurityEvent,
        list(values_by_fingerprint.values()),
        ("collector_id", "fingerprint"),
    )


def insert_alerts(
    session: Session, collector_id: UUID, workspace_id: UUID, alerts: list[AlertInput]
) -> list[SecurityAlert]:
    """Insert new collector alert IDs, returning only newly persisted alerts."""
    values_by_external_id: dict[str, dict[str, object]] = {}
    for alert in alerts:
        payload = alert.model_dump(mode="json")
        first_seen, times_are_aware = _timestamp_for_storage(alert.first_seen)
        last_seen, _ = _timestamp_for_storage(alert.last_seen)
        values_by_external_id.setdefault(
            alert.alert_id,
            {
                "id": uuid4(),
                "workspace_id": workspace_id,
                "collector_id": collector_id,
                "external_alert_id": alert.alert_id,
                "rule_id": alert.rule_id,
                "title": alert.title,
                "description": alert.description,
                "severity": alert.severity.value,
                "source_ip": str(alert.source_ip),
                "username": alert.username,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "times_are_aware": times_are_aware,
                "event_count": alert.event_count,
                "supporting_event_refs": alert.supporting_event_refs,
                "status": "new",
                "created_at": datetime.now(timezone.utc),
                "payload": payload,
            },
        )
    return _insert_idempotently(
        session,
        SecurityAlert,
        list(values_by_external_id.values()),
        ("collector_id", "external_alert_id"),
    )


def event_timestamp_response(record: SecurityEvent) -> datetime:
    """Restore UTC awareness only for timestamps originally carrying a timezone."""
    if record.timestamp_is_aware:
        return record.occurred_at.replace(tzinfo=timezone.utc)
    return record.occurred_at


def alert_time_response(record: SecurityAlert, name: str) -> datetime:
    """Restore UTC awareness for alert times marked aware at ingestion."""
    value = getattr(record, name)
    if record.times_are_aware:
        return value.replace(tzinfo=timezone.utc)
    return value


def _insert_idempotently(
    session: Session,
    model: type[SecurityEvent] | type[SecurityAlert],
    values: list[dict[str, object]],
    conflict_columns: tuple[str, str],
) -> list[SecurityEvent] | list[SecurityAlert]:
    """Use a database unique constraint to make concurrent retries idempotent."""
    if not values:
        return []
    dialect = session.get_bind().dialect.name
    insert = {
        "postgresql": postgres_insert,
        "sqlite": sqlite_insert,
    }.get(dialect)
    if insert is None:
        raise RuntimeError(f"Unsupported database dialect for ingest: {dialect}")
    statement = (
        insert(model)
        .values(values)
        .on_conflict_do_nothing(index_elements=list(conflict_columns))
    )
    inserted = list(session.scalars(statement.returning(model)).all())
    session.commit()
    return inserted


def _timestamp_for_storage(value: datetime) -> tuple[datetime, bool]:
    """Store UTC wall time for aware input and preserve naive local wall time."""
    if value.tzinfo is None or value.utcoffset() is None:
        return value, False
    return value.astimezone(timezone.utc).replace(tzinfo=None), True


def _fingerprint(payload: dict[str, object]) -> str:
    """Hash the normalized payload into a stable collector-scoped idempotency key."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
