"""Explicit persistence-to-API response conversion."""

from datetime import datetime, timezone

from logsentry.backend.config import BackendSettings
from logsentry.backend.models import Collector, Incident, SecurityAlert, SecurityEvent
from logsentry.backend.repositories import alert_time_response, event_timestamp_response
from logsentry.backend.schemas import (
    AlertRead,
    CollectorRead,
    EventRead,
    IncidentRead,
)


def event_read(record: SecurityEvent) -> EventRead:
    """Serialize a persisted event without discarding its timestamp domain."""
    received_at = record.received_at
    if received_at.tzinfo is None:
        received_at = received_at.replace(tzinfo=timezone.utc)
    return EventRead(
        id=record.id,
        collector_id=record.collector_id,
        timestamp=event_timestamp_response(record),
        timestamp_is_aware=record.timestamp_is_aware,
        hostname=record.hostname,
        service=record.service,
        process_id=record.process_id,
        event_type=record.event_type,
        username=record.username,
        source_ip=record.source_ip,
        source_port=record.source_port,
        authentication_method=record.authentication_method,
        invalid_user=record.invalid_user,
        raw_line=record.raw_line,
        source_file=record.source_file,
        received_at=received_at,
    )


def alert_read(record: SecurityAlert) -> AlertRead:
    """Serialize an alert and restore awareness only when known."""
    created_at = record.created_at
    acknowledged_at = record.acknowledged_at
    resolved_at = record.resolved_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    if acknowledged_at is not None and acknowledged_at.tzinfo is None:
        acknowledged_at = acknowledged_at.replace(tzinfo=timezone.utc)
    if resolved_at is not None and resolved_at.tzinfo is None:
        resolved_at = resolved_at.replace(tzinfo=timezone.utc)
    return AlertRead(
        id=record.id,
        collector_id=record.collector_id,
        external_alert_id=record.external_alert_id,
        rule_id=record.rule_id,
        title=record.title,
        description=record.description,
        severity=record.severity,
        source_ip=record.source_ip,
        username=record.username,
        first_seen=alert_time_response(record, "first_seen"),
        last_seen=alert_time_response(record, "last_seen"),
        times_are_aware=record.times_are_aware,
        event_count=record.event_count,
        supporting_event_refs=record.supporting_event_refs,
        status=record.status,
        acknowledged_at=acknowledged_at,
        resolved_at=resolved_at,
        created_at=created_at,
    )


def collector_read(
    record: Collector, settings: BackendSettings, *, now: datetime | None = None
) -> CollectorRead:
    """Compute status from last heartbeat without returning credential material."""
    current_time = now or datetime.now(timezone.utc)
    last_heartbeat = record.last_heartbeat_at
    if last_heartbeat is not None and last_heartbeat.tzinfo is None:
        last_heartbeat = last_heartbeat.replace(tzinfo=timezone.utc)
    if record.revoked_at is not None:
        status = "revoked"
    elif (
        last_heartbeat is not None
        and (current_time - last_heartbeat).total_seconds()
        <= settings.collector_online_seconds
    ):
        status = "online"
    else:
        status = "offline"
    created_at = record.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    revoked_at = record.revoked_at
    if revoked_at is not None and revoked_at.tzinfo is None:
        revoked_at = revoked_at.replace(tzinfo=timezone.utc)
    return CollectorRead(
        id=record.id,
        workspace_id=record.workspace_id,
        name=record.name,
        hostname=record.hostname,
        created_at=created_at,
        revoked_at=revoked_at,
        last_heartbeat_at=last_heartbeat,
        status=status,
        metadata=record.metadata_json,
    )


def incident_read(record: Incident) -> IncidentRead:
    """Serialize incident fields and linked alert IDs."""
    created_at = record.created_at
    updated_at = record.updated_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    return IncidentRead(
        id=record.id,
        workspace_id=record.workspace_id,
        title=record.title,
        description=record.description,
        severity=record.severity,
        status=record.status,
        created_at=created_at,
        updated_at=updated_at,
        alert_ids=[link.alert_id for link in record.alert_links],
    )
