"""Workspace collector registration and machine heartbeat routes."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import (
    get_current_collector,
    get_current_user,
    get_session,
    require_workspace_access,
)
from logsentry.backend.models import (
    AuditRecord,
    Collector,
    CollectorHeartbeat,
    User,
)
from logsentry.backend.schemas import (
    CollectorCreate,
    CollectorRead,
    CollectorRegistrationResponse,
    HeartbeatRequest,
)
from logsentry.backend.security import (
    create_collector_credential,
    hash_collector_credential,
)
from logsentry.backend.views import collector_read

router = APIRouter(prefix="/api/v1", tags=["collectors"])


@router.post(
    "/workspaces/{workspace_id}/collectors",
    response_model=CollectorRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_collector(
    workspace_id: uuid.UUID,
    payload: CollectorCreate,
    request: Request,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> CollectorRegistrationResponse:
    """Register a collector in the user's workspace and reveal its token once."""
    require_workspace_access(session, user, workspace_id)
    if session.scalar(
        select(Collector).where(
            Collector.workspace_id == workspace_id, Collector.name == payload.name
        )
    ):
        raise HTTPException(status_code=409, detail="Collector name already exists")

    credential = create_collector_credential()
    collector = Collector(
        workspace_id=workspace_id,
        name=payload.name,
        hostname=payload.hostname,
        credential_hash=hash_collector_credential(credential),
        metadata_json=payload.metadata,
    )
    session.add(collector)
    session.flush()
    session.add(
        AuditRecord(
            workspace_id=workspace_id,
            actor_user_id=user.id,
            collector_id=collector.id,
            action="collector.registered",
            resource_type="collector",
            resource_id=str(collector.id),
            details={"name": collector.name, "hostname": collector.hostname},
        )
    )
    session.commit()
    return CollectorRegistrationResponse(
        collector=collector_read(collector, request.app.state.settings),
        credential=credential,
    )


@router.get(
    "/workspaces/{workspace_id}/collectors",
    response_model=list[CollectorRead],
)
def list_collectors(
    workspace_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> list[CollectorRead]:
    """List collectors within a membership-verified workspace."""
    require_workspace_access(session, user, workspace_id)
    records = session.scalars(
        select(Collector)
        .where(Collector.workspace_id == workspace_id)
        .order_by(Collector.created_at.desc())
    ).all()
    return [collector_read(record, request.app.state.settings) for record in records]


@router.get(
    "/workspaces/{workspace_id}/collectors/{collector_id}",
    response_model=CollectorRead,
)
def get_collector(
    workspace_id: uuid.UUID,
    collector_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> CollectorRead:
    """Return one collector only when both workspace and membership match."""
    require_workspace_access(session, user, workspace_id)
    record = session.scalar(
        select(Collector).where(
            Collector.id == collector_id, Collector.workspace_id == workspace_id
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Collector not found")
    return collector_read(record, request.app.state.settings)


@router.post(
    "/workspaces/{workspace_id}/collectors/{collector_id}/revoke",
    response_model=CollectorRead,
)
def revoke_collector(
    workspace_id: uuid.UUID,
    collector_id: uuid.UUID,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> CollectorRead:
    """Revoke a collector credential and persist an audit record."""
    require_workspace_access(session, user, workspace_id)
    record = session.scalar(
        select(Collector).where(
            Collector.id == collector_id,
            Collector.workspace_id == workspace_id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Collector not found")
    if record.revoked_at is None:
        record.revoked_at = datetime.now(timezone.utc)
        session.add(
            AuditRecord(
                workspace_id=workspace_id,
                actor_user_id=user.id,
                collector_id=record.id,
                action="collector.revoked",
                resource_type="collector",
                resource_id=str(record.id),
                details={"name": record.name},
            )
        )
        session.commit()
        background_tasks.add_task(
            request.app.state.websocket_hub.broadcast,
            workspace_id,
            {
                "type": "collector.status",
                "data": {
                    "collector_id": str(record.id),
                    "status": "revoked",
                    "last_heartbeat_at": record.last_heartbeat_at.isoformat()
                    if record.last_heartbeat_at
                    else None,
                },
            },
        )
    return collector_read(record, request.app.state.settings)


@router.post("/collectors/heartbeat", response_model=CollectorRead)
async def collector_heartbeat(
    payload: HeartbeatRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    collector: Collector = Depends(get_current_collector),
) -> CollectorRead:
    """Persist heartbeat before announcing the collector's online status."""
    now = datetime.now(timezone.utc)
    collector.last_heartbeat_at = now
    session.add(
        CollectorHeartbeat(
            workspace_id=collector.workspace_id,
            collector_id=collector.id,
            seen_at=now,
            status="online",
            agent_version=payload.agent_version,
        )
    )
    session.commit()
    response = collector_read(collector, request.app.state.settings, now=now)
    background_tasks.add_task(
        request.app.state.websocket_hub.broadcast,
        collector.workspace_id,
        {
            "type": "collector.status",
            "data": {
                "collector_id": str(collector.id),
                "status": response.status,
                "last_heartbeat_at": response.last_heartbeat_at.isoformat()
                if response.last_heartbeat_at
                else None,
            },
        },
    )
    return response
