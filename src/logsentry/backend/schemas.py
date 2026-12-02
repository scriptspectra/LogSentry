"""Pydantic request and response schemas for the backend API."""

from datetime import datetime
from enum import StrEnum
from typing import Generic, TypeVar
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
    model_validator,
)

from logsentry.detection import AlertSeverity
from logsentry.events import EventType

T = TypeVar("T")


class APIModel(BaseModel):
    """Common strict API model configuration."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)


class UserRegistrationRequest(APIModel):
    """Development-only first-user/workspace registration payload."""

    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    workspace_name: str = Field(min_length=1, max_length=160)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Normalize and minimally validate email syntax."""
        normalized = value.strip().lower()
        if normalized.count("@") != 1 or "." not in normalized.rsplit("@", 1)[1]:
            raise ValueError("email must be a valid address")
        return normalized

    @field_validator("workspace_name")
    @classmethod
    def strip_workspace_name(cls, value: str) -> str:
        """Reject whitespace-only workspace names."""
        normalized = value.strip()
        if not normalized:
            raise ValueError("workspace_name must not be blank")
        return normalized


class LoginRequest(APIModel):
    """Password login payload."""

    email: str
    password: str


class TokenResponse(APIModel):
    """Short-lived workspace-user token."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserRead(APIModel):
    """Public user identity without password/token material."""

    id: UUID
    email: str
    is_active: bool
    created_at: datetime


class WorkspaceRead(APIModel):
    """Workspace identity."""

    id: UUID
    name: str
    slug: str
    created_at: datetime


class DevelopmentRegistrationResponse(APIModel):
    """One-time development registration result."""

    user: UserRead
    workspace: WorkspaceRead
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class CollectorCreate(APIModel):
    """Request to register a Linux collector."""

    name: str = Field(min_length=1, max_length=160)
    hostname: str = Field(min_length=1, max_length=255)
    metadata: dict[str, object] = Field(default_factory=dict)


class CollectorRead(APIModel):
    """Public collector details; never contains its credential hash."""

    id: UUID
    workspace_id: UUID
    name: str
    hostname: str
    created_at: datetime
    revoked_at: datetime | None
    last_heartbeat_at: datetime | None
    status: str
    metadata: dict[str, object]


class CollectorRegistrationResponse(APIModel):
    """Collector details and its one-time plaintext credential."""

    collector: CollectorRead
    credential: str


class HeartbeatRequest(APIModel):
    """Optional collector software version for heartbeat state."""

    agent_version: str | None = Field(default=None, max_length=64)


class PairingStartRequest(APIModel):
    """Request initiated by a Linux collector after explicit local OS consent."""

    name: str = Field(min_length=1, max_length=160)
    hostname: str = Field(min_length=1, max_length=255)
    log_path: str = Field(default="/var/log/auth.log", min_length=1, max_length=2048)
    scopes: list[str] = Field(
        default_factory=lambda: ["read_auth_log", "stream_events", "send_alerts"],
        min_length=1,
        max_length=16,
    )
    local_consent_granted: bool
    local_consent_at: datetime
    agent_version: str | None = Field(default=None, max_length=64)
    metadata: dict[str, object] = Field(default_factory=dict)

    @field_validator("name", "hostname", "log_path")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        """Reject whitespace-only collector identifiers."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("value must not be blank")
        return cleaned


class PairingStartResponse(APIModel):
    """Short-lived device code and user verification code for browser approval."""

    pairing_id: UUID
    user_code: str
    device_code: str
    verification_url: str | None
    expires_at: datetime
    poll_interval_seconds: int = 3
    status: str


class PairingLookupResponse(APIModel):
    """Pairing request summary shown in the browser permission review dialog."""

    pairing_id: UUID
    user_code: str
    collector_name: str
    hostname: str
    log_path: str
    scopes: list[str]
    local_consent_granted: bool
    local_consent_at: datetime
    agent_version: str | None
    status: str
    expires_at: datetime
    created_at: datetime
    metadata: dict[str, object]


class PairingApproveRequest(APIModel):
    """Workspace user confirmation approving a pending Linux collector."""

    user_code: str = Field(min_length=4, max_length=32)
    permission_granted: bool
    collector_name: str | None = Field(default=None, min_length=1, max_length=160)


class PairingDenyRequest(APIModel):
    """Workspace user rejection of a pending Linux collector."""

    user_code: str = Field(min_length=4, max_length=32)
    reason: str | None = Field(default=None, max_length=255)


class PairingDecisionResponse(APIModel):
    """Result returned after approving or denying a pairing request."""

    pairing_id: UUID
    user_code: str
    status: str
    collector: CollectorRead | None = None
    decided_at: datetime


class PairingPollRequest(APIModel):
    """Polling request sent by the waiting Linux CLI."""

    device_code: str = Field(min_length=16, max_length=256)


class PairingPollResponse(APIModel):
    """Current pairing state plus one-time credential when first approved."""

    status: str
    collector: CollectorRead | None = None
    credential: str | None = None
    workspace_id: UUID | None = None
    expires_at: datetime


class EventInput(APIModel):
    """Normalized event schema matching the existing JSONL event contract."""

    timestamp: datetime
    timestamp_timezone: str | None = None
    hostname: str = Field(min_length=1, max_length=255)
    service: str = Field(min_length=1, max_length=128)
    process_id: int | None = Field(default=None, ge=0)
    event_type: EventType
    username: str | None = Field(default=None, max_length=256)
    source_ip: IPvAnyAddress | None = None
    source_port: int | None = Field(default=None, ge=1, le=65535)
    authentication_method: str | None = Field(default=None, max_length=64)
    invalid_user: bool = False
    raw_line: str = Field(max_length=8192)
    source_file: str = Field(min_length=1, max_length=2048)


class AlertInput(APIModel):
    """Structured alert schema matching the detection engine output."""

    alert_id: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(max_length=8192)
    severity: AlertSeverity
    source_ip: IPvAnyAddress
    username: str | None = Field(default=None, max_length=256)
    first_seen: datetime
    last_seen: datetime
    event_count: int = Field(ge=1)
    supporting_event_refs: list[str] = Field(max_length=100)

    @model_validator(mode="after")
    def validate_time_order(self) -> "AlertInput":
        """Require one timestamp awareness domain and nondecreasing times."""
        first_aware = self.first_seen.tzinfo is not None
        last_aware = self.last_seen.tzinfo is not None
        if first_aware != last_aware:
            raise ValueError("alert timestamps must use the same timezone awareness")
        if self.first_seen > self.last_seen:
            raise ValueError("first_seen must not be later than last_seen")
        return self


class EventBatch(APIModel):
    """Batch event submission."""

    events: list[EventInput] = Field(min_length=1, max_length=500)


class AlertBatch(APIModel):
    """Batch alert submission."""

    alerts: list[AlertInput] = Field(min_length=1, max_length=500)


class IngestionReceipt(APIModel):
    """Counts for an idempotent event or alert batch."""

    received: int
    inserted: int
    duplicates: int


class EventRead(APIModel):
    """Persisted event response with explicit timestamp domain."""

    id: UUID
    collector_id: UUID
    timestamp: datetime
    timestamp_is_aware: bool
    hostname: str
    service: str
    process_id: int | None
    event_type: EventType
    username: str | None
    source_ip: str | None
    source_port: int | None
    authentication_method: str | None
    invalid_user: bool
    raw_line: str
    source_file: str
    received_at: datetime


class AlertRead(APIModel):
    """Persisted alert and its response workflow state."""

    id: UUID
    collector_id: UUID
    external_alert_id: str
    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    source_ip: str
    username: str | None
    first_seen: datetime
    last_seen: datetime
    times_are_aware: bool
    event_count: int
    supporting_event_refs: list[str]
    status: str
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    created_at: datetime


class IncidentSeverity(StrEnum):
    """Incident severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(StrEnum):
    """Investigation lifecycle states."""

    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"


class IncidentCreate(APIModel):
    """Create an incident and optionally link same-workspace alerts."""

    title: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=8192)
    severity: IncidentSeverity = IncidentSeverity.MEDIUM
    alert_ids: list[UUID] = Field(default_factory=list, max_length=100)


class IncidentRead(APIModel):
    """Incident details and linked alert identifiers."""

    id: UUID
    workspace_id: UUID
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    created_at: datetime
    updated_at: datetime
    alert_ids: list[UUID]


class Page(APIModel, Generic[T]):
    """Offset/limit pagination envelope."""

    items: list[T]
    total: int
    limit: int
    offset: int


class OverviewResponse(APIModel):
    """Computed workspace totals for current operational overview."""

    event_count: int
    alert_count: int
    new_alert_count: int
    acknowledged_alert_count: int
    resolved_alert_count: int
    collector_count: int
    online_collector_count: int


class SeriesPoint(APIModel):
    """One time-bucket count for historical analytics."""

    period_start: datetime
    event_count: int
    alert_count: int


class AnalyticsResponse(APIModel):
    """Historical event and alert count series."""

    points: list[SeriesPoint]
    interval: str
