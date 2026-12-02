"""SQLAlchemy persistence models for the multi-workspace backend."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

_JSON_TYPE = JSON().with_variant(JSONB, "postgresql")


def utc_now() -> datetime:
    """Return an aware UTC timestamp for server-generated records."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base shared by all backend models."""


class User(Base):
    """Workspace user with a password hash and active-state flag."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )
    memberships: Mapped[list["WorkspaceMembership"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class Workspace(Base):
    """Tenant boundary for users, collectors, events, alerts, and incidents."""

    __tablename__ = "workspaces"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(180), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    memberships: Mapped[list["WorkspaceMembership"]] = relationship(
        back_populates="workspace", cascade="all, delete-orphan"
    )
    collectors: Mapped[list["Collector"]] = relationship(back_populates="workspace")


class WorkspaceMembership(Base):
    """User-to-workspace membership and authorization role."""

    __tablename__ = "workspace_memberships"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(String(32), default="owner", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    user: Mapped[User] = relationship(back_populates="memberships")
    workspace: Mapped[Workspace] = relationship(back_populates="memberships")


class Collector(Base):
    """Registered machine and hashed bearer credential."""

    __tablename__ = "collectors"
    __table_args__ = (
        UniqueConstraint("workspace_id", "name", name="uq_collector_workspace_name"),
        Index("ix_collectors_workspace_created", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    credential_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    metadata_json: Mapped[dict[str, object]] = mapped_column(
        _JSON_TYPE, default=dict, nullable=False
    )
    workspace: Mapped[Workspace] = relationship(back_populates="collectors")


class CollectorHeartbeat(Base):
    """Immutable heartbeat/status history from a collector."""

    __tablename__ = "collector_heartbeats"
    __table_args__ = (Index("ix_heartbeats_collector_time", "collector_id", "seen_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False
    )
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    status: Mapped[str] = mapped_column(String(32), default="online", nullable=False)
    agent_version: Mapped[str | None] = mapped_column(String(64))


class SecurityEvent(Base):
    """Normalized event plus indexed search fields and its original payload."""

    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint(
            "collector_id", "fingerprint", name="uq_event_collector_fingerprint"
        ),
        Index("ix_events_workspace_time", "workspace_id", "occurred_at"),
        Index(
            "ix_events_workspace_type_time", "workspace_id", "event_type", "occurred_at"
        ),
        Index(
            "ix_events_workspace_source_time",
            "workspace_id",
            "source_ip",
            "occurred_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False
    )
    timestamp_is_aware: Mapped[bool] = mapped_column(Boolean, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    service: Mapped[str] = mapped_column(String(128), nullable=False)
    process_id: Mapped[int | None] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    username: Mapped[str | None] = mapped_column(String(256))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    source_port: Mapped[int | None] = mapped_column(Integer)
    authentication_method: Mapped[str | None] = mapped_column(String(64))
    invalid_user: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    raw_line: Mapped[str] = mapped_column(Text, nullable=False)
    source_file: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, object]] = mapped_column(_JSON_TYPE, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class SecurityAlert(Base):
    """Persistent structured detection alert with workflow status."""

    __tablename__ = "security_alerts"
    __table_args__ = (
        UniqueConstraint(
            "collector_id", "external_alert_id", name="uq_alert_collector_external_id"
        ),
        Index("ix_alerts_workspace_created", "workspace_id", "created_at"),
        Index("ix_alerts_workspace_severity", "workspace_id", "severity"),
        Index("ix_alerts_workspace_status", "workspace_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False
    )
    external_alert_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    username: Mapped[str | None] = mapped_column(String(256))
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False
    )
    times_are_aware: Mapped[bool] = mapped_column(Boolean, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    supporting_event_refs: Mapped[list[str]] = mapped_column(_JSON_TYPE, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="new", nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    payload: Mapped[dict[str, object]] = mapped_column(_JSON_TYPE, nullable=False)


class Incident(Base):
    """Workspace incident grouping and investigation status."""

    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_workspace_status", "workspace_id", "status"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )
    alert_links: Mapped[list["IncidentAlert"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentAlert(Base):
    """Association between an incident and an alert in the same workspace."""

    __tablename__ = "incident_alerts"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("security_alerts.id", ondelete="CASCADE"), primary_key=True
    )
    incident: Mapped[Incident] = relationship(back_populates="alert_links")


class AuditRecord(Base):
    """Append-only record of security-relevant administrative actions."""

    __tablename__ = "audit_records"
    __table_args__ = (
        Index("ix_audit_workspace_created", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id")
    )
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("collectors.id", ondelete="SET NULL")
    )
    action: Mapped[str] = mapped_column(String(96), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[dict[str, object]] = mapped_column(_JSON_TYPE, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class CollectorPairingRequest(Base):
    """Short-lived device pairing request requiring local and browser consent."""

    __tablename__ = "collector_pairing_requests"
    __table_args__ = (
        Index("ix_collector_pairing_status_expires", "status", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_code: Mapped[str] = mapped_column(
        String(16), unique=True, index=True, nullable=False
    )
    device_code_hash: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    collector_name: Mapped[str] = mapped_column(String(160), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    log_path: Mapped[str] = mapped_column(Text, nullable=False)
    scopes_json: Mapped[list[str]] = mapped_column(
        _JSON_TYPE, default=list, nullable=False
    )
    local_consent_granted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    local_consent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    agent_version: Mapped[str | None] = mapped_column(String(64))
    metadata_json: Mapped[dict[str, object]] = mapped_column(
        _JSON_TYPE, default=dict, nullable=False
    )
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("collectors.id", ondelete="SET NULL")
    )
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    denial_reason: Mapped[str | None] = mapped_column(String(255))
    sealed_credential: Mapped[str | None] = mapped_column(Text)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
