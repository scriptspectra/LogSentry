"""Two-way collector pairing and explicit monitoring permission approval routes."""

import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
    status,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import (
    get_current_user,
    get_session,
    require_workspace_access,
)
from logsentry.backend.models import (
    AuditRecord,
    Collector,
    CollectorPairingRequest,
    User,
)
from logsentry.backend.schemas import (
    PairingApproveRequest,
    PairingDecisionResponse,
    PairingDenyRequest,
    PairingLookupResponse,
    PairingPollRequest,
    PairingPollResponse,
    PairingStartRequest,
    PairingStartResponse,
)
from logsentry.backend.security import (
    create_collector_credential,
    create_pairing_device_code,
    create_pairing_user_code,
    hash_collector_credential,
    normalize_pairing_user_code,
    seal_ephemeral_secret,
    unseal_ephemeral_secret,
)
from logsentry.backend.views import collector_read

router = APIRouter(prefix="/api/v1", tags=["collector-pairing"])


def _as_utc(value: datetime) -> datetime:
    """Normalize naive SQLite timestamps as UTC for consistent comparisons."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _is_expired(record: CollectorPairingRequest, now: datetime) -> bool:
    """Return True when a pairing request has passed its expiration timestamp."""
    return _as_utc(record.expires_at) <= now


def _build_verification_url(request: Request, user_code: str) -> str | None:
    """Build a browser approval link from LOGSENTRY_FRONTEND_URL or CORS origin."""
    settings = request.app.state.settings
    base = settings.frontend_url
    if not base and settings.cors_origins:
        base = settings.cors_origins[0].rstrip("/")
    if not base:
        return None
    query = urlencode({"pair": user_code})
    return f"{base}/collectors?{query}"


@router.post(
    "/collectors/pair/start",
    response_model=PairingStartResponse,
    status_code=status.HTTP_201_CREATED,
)
def start_collector_pairing(
    payload: PairingStartRequest,
    request: Request,
    session: Session = Depends(get_session),
) -> PairingStartResponse:
    """Start a short-lived pairing session after local OS consent is granted."""
    if not payload.local_consent_granted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Explicit local consent on the Linux machine is required before pairing"
            ),
        )

    settings = request.app.state.settings
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=settings.pairing_ttl_seconds)

    user_code = ""
    for _ in range(10):
        candidate = create_pairing_user_code()
        exists = session.scalar(
            select(CollectorPairingRequest.id).where(
                CollectorPairingRequest.user_code == candidate
            )
        )
        if exists is None:
            user_code = candidate
            break
    if not user_code:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to allocate pairing code; please retry",
        )

    device_code = create_pairing_device_code()
    record = CollectorPairingRequest(
        user_code=user_code,
        device_code_hash=hash_collector_credential(device_code),
        collector_name=payload.name,
        hostname=payload.hostname,
        log_path=payload.log_path,
        scopes_json=list(payload.scopes),
        local_consent_granted=True,
        local_consent_at=_as_utc(payload.local_consent_at),
        agent_version=payload.agent_version,
        metadata_json=dict(payload.metadata),
        status="pending",
        expires_at=expires_at,
    )
    session.add(record)
    session.commit()

    return PairingStartResponse(
        pairing_id=record.id,
        user_code=record.user_code,
        device_code=device_code,
        verification_url=_build_verification_url(request, record.user_code),
        expires_at=expires_at,
        poll_interval_seconds=3,
        status=record.status,
    )


@router.get(
    "/collectors/pair/lookup",
    response_model=PairingLookupResponse,
)
def lookup_collector_pairing(
    user_code: str = Query(min_length=4, max_length=32),
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> PairingLookupResponse:
    """Return pairing details so a signed-in user can review requested permissions."""
    del user
    normalized = normalize_pairing_user_code(user_code)
    record = session.scalar(
        select(CollectorPairingRequest).where(
            CollectorPairingRequest.user_code == normalized
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Pairing code not found")

    now = datetime.now(timezone.utc)
    if record.status == "pending" and _is_expired(record, now):
        record.status = "expired"
        session.commit()

    return PairingLookupResponse(
        pairing_id=record.id,
        user_code=record.user_code,
        collector_name=record.collector_name,
        hostname=record.hostname,
        log_path=record.log_path,
        scopes=list(record.scopes_json),
        local_consent_granted=record.local_consent_granted,
        local_consent_at=_as_utc(record.local_consent_at),
        agent_version=record.agent_version,
        status=record.status,
        expires_at=_as_utc(record.expires_at),
        created_at=_as_utc(record.created_at),
        metadata=dict(record.metadata_json),
    )


@router.post(
    "/workspaces/{workspace_id}/collectors/pair/approve",
    response_model=PairingDecisionResponse,
)
def approve_collector_pairing(
    workspace_id: uuid.UUID,
    payload: PairingApproveRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> PairingDecisionResponse:
    """Approve a pending Linux machine after reviewing its monitoring permissions."""
    require_workspace_access(session, user, workspace_id)
    if not payload.permission_granted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit permission confirmation is required to approve monitoring",
        )

    normalized = normalize_pairing_user_code(payload.user_code)
    record = session.scalar(
        select(CollectorPairingRequest).where(
            CollectorPairingRequest.user_code == normalized
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Pairing code not found")

    now = datetime.now(timezone.utc)
    if record.status == "pending" and _is_expired(record, now):
        record.status = "expired"
        session.commit()
    if record.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Pairing request cannot be approved (status: {record.status})",
        )

    collector_name = (payload.collector_name or record.collector_name).strip()
    if not collector_name:
        raise HTTPException(status_code=400, detail="Collector name must not be blank")
    if session.scalar(
        select(Collector.id).where(
            Collector.workspace_id == workspace_id, Collector.name == collector_name
        )
    ):
        raise HTTPException(status_code=409, detail="Collector name already exists")

    settings = request.app.state.settings
    credential = create_collector_credential()
    metadata = {
        "platform": "linux",
        **dict(record.metadata_json),
        "log_path": record.log_path,
        "scopes": list(record.scopes_json),
        "local_consent_granted": record.local_consent_granted,
        "local_consent_at": _as_utc(record.local_consent_at).isoformat(),
        "approved_by_user_id": str(user.id),
        "approved_at": now.isoformat(),
    }
    collector = Collector(
        workspace_id=workspace_id,
        name=collector_name,
        hostname=record.hostname,
        credential_hash=hash_collector_credential(credential),
        metadata_json=metadata,
    )
    session.add(collector)
    session.flush()

    record.status = "approved"
    record.workspace_id = workspace_id
    record.collector_id = collector.id
    record.decided_by_user_id = user.id
    record.decided_at = now
    record.sealed_credential = seal_ephemeral_secret(credential, settings.secret_key)

    session.add(
        AuditRecord(
            workspace_id=workspace_id,
            actor_user_id=user.id,
            collector_id=collector.id,
            action="collector.pairing_approved",
            resource_type="collector",
            resource_id=str(collector.id),
            details={
                "pairing_id": str(record.id),
                "user_code": record.user_code,
                "name": collector.name,
                "hostname": collector.hostname,
                "log_path": record.log_path,
                "scopes": list(record.scopes_json),
                "local_consent_at": _as_utc(record.local_consent_at).isoformat(),
            },
        )
    )
    session.commit()

    background_tasks.add_task(
        request.app.state.websocket_hub.broadcast,
        workspace_id,
        {
            "type": "collector.status",
            "data": {
                "collector_id": str(collector.id),
                "status": "offline",
                "last_heartbeat_at": None,
            },
        },
    )
    return PairingDecisionResponse(
        pairing_id=record.id,
        user_code=record.user_code,
        status=record.status,
        collector=collector_read(collector, settings, now=now),
        decided_at=now,
    )


@router.post(
    "/workspaces/{workspace_id}/collectors/pair/deny",
    response_model=PairingDecisionResponse,
)
def deny_collector_pairing(
    workspace_id: uuid.UUID,
    payload: PairingDenyRequest,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> PairingDecisionResponse:
    """Explicitly deny monitoring permission for a pending Linux collector."""
    require_workspace_access(session, user, workspace_id)
    normalized = normalize_pairing_user_code(payload.user_code)
    record = session.scalar(
        select(CollectorPairingRequest).where(
            CollectorPairingRequest.user_code == normalized
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Pairing code not found")

    now = datetime.now(timezone.utc)
    if record.status == "pending" and _is_expired(record, now):
        record.status = "expired"
        session.commit()
    if record.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Pairing request cannot be denied (status: {record.status})",
        )

    record.status = "denied"
    record.workspace_id = workspace_id
    record.decided_by_user_id = user.id
    record.decided_at = now
    record.denial_reason = payload.reason.strip() if payload.reason else None
    record.sealed_credential = None

    session.add(
        AuditRecord(
            workspace_id=workspace_id,
            actor_user_id=user.id,
            action="collector.pairing_denied",
            resource_type="collector_pairing",
            resource_id=str(record.id),
            details={
                "user_code": record.user_code,
                "name": record.collector_name,
                "hostname": record.hostname,
                "reason": record.denial_reason,
            },
        )
    )
    session.commit()

    return PairingDecisionResponse(
        pairing_id=record.id,
        user_code=record.user_code,
        status=record.status,
        collector=None,
        decided_at=now,
    )


@router.post(
    "/collectors/pair/poll",
    response_model=PairingPollResponse,
)
def poll_collector_pairing(
    payload: PairingPollRequest,
    request: Request,
    session: Session = Depends(get_session),
) -> PairingPollResponse:
    """Poll pairing status using the secret device code and claim token once."""
    code_hash = hash_collector_credential(payload.device_code)
    record = session.scalar(
        select(CollectorPairingRequest).where(
            CollectorPairingRequest.device_code_hash == code_hash
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Pairing session not found")

    now = datetime.now(timezone.utc)
    expires_at = _as_utc(record.expires_at)
    if record.status == "pending" and expires_at <= now:
        record.status = "expired"
        session.commit()
        return PairingPollResponse(status="expired", expires_at=expires_at)

    if record.status == "approved":
        if expires_at <= now or not record.sealed_credential or not record.collector_id:
            record.status = "expired"
            record.sealed_credential = None
            session.commit()
            return PairingPollResponse(status="expired", expires_at=expires_at)

        collector = session.get(Collector, record.collector_id)
        if collector is None:
            record.status = "denied"
            record.sealed_credential = None
            session.commit()
            return PairingPollResponse(status="denied", expires_at=expires_at)

        settings = request.app.state.settings
        credential = unseal_ephemeral_secret(
            record.sealed_credential, settings.secret_key
        )
        record.sealed_credential = None
        record.claimed_at = now
        record.status = "claimed"
        session.commit()

        return PairingPollResponse(
            status="approved",
            collector=collector_read(collector, settings, now=now),
            credential=credential,
            workspace_id=collector.workspace_id,
            expires_at=expires_at,
        )

    return PairingPollResponse(
        status=record.status,
        workspace_id=record.workspace_id,
        expires_at=expires_at,
    )
