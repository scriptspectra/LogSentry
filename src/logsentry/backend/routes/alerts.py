"""Workspace alert search and response workflow routes."""

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import IPvAnyAddress
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import (
    get_current_user,
    get_session,
    require_workspace_access,
)
from logsentry.backend.models import AuditRecord, SecurityAlert, User
from logsentry.backend.schemas import AlertRead, AlertSeverity, Page
from logsentry.backend.views import alert_read

router = APIRouter(prefix="/api/v1/workspaces/{workspace_id}/alerts", tags=["alerts"])


@router.get("", response_model=Page[AlertRead])
def list_alerts(
    workspace_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    severity: AlertSeverity | None = None,
    alert_status: str | None = Query(
        default=None, alias="status", pattern="^(new|acknowledged|resolved)$"
    ),
    source_ip: IPvAnyAddress | None = None,
    collector_id: UUID | None = None,
) -> Page[AlertRead]:
    """Return workspace alerts with status, severity, source, and paging filters."""
    require_workspace_access(session, user, workspace_id)
    filters = [SecurityAlert.workspace_id == workspace_id]
    if severity is not None:
        filters.append(SecurityAlert.severity == severity.value)
    if alert_status is not None:
        filters.append(SecurityAlert.status == alert_status)
    if source_ip is not None:
        filters.append(SecurityAlert.source_ip == str(source_ip))
    if collector_id is not None:
        filters.append(SecurityAlert.collector_id == collector_id)
    total = session.scalar(
        select(func.count()).select_from(SecurityAlert).where(*filters)
    )
    records = session.scalars(
        select(SecurityAlert)
        .where(*filters)
        .order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return Page(
        items=[alert_read(record) for record in records],
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.get("/{alert_id}", response_model=AlertRead)
def get_alert(
    workspace_id: UUID,
    alert_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> AlertRead:
    """Return one alert without leaking whether another workspace owns it."""
    require_workspace_access(session, user, workspace_id)
    record = _get_alert(session, workspace_id, alert_id)
    return alert_read(record)


@router.post("/{alert_id}/acknowledge", response_model=AlertRead)
async def acknowledge_alert(
    workspace_id: UUID,
    alert_id: UUID,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> AlertRead:
    """Acknowledge an alert, audit the action, then publish the persisted update."""
    require_workspace_access(session, user, workspace_id)
    record = _get_alert(session, workspace_id, alert_id)
    if record.status == "resolved":
        raise HTTPException(
            status_code=409, detail="Resolved alert cannot be acknowledged"
        )
    if record.status == "new":
        record.status = "acknowledged"
        record.acknowledged_at = datetime.now(timezone.utc)
        record.acknowledged_by = user.id
        _audit_alert(session, record, user, "alert.acknowledged")
        session.commit()
        _broadcast_update(request, background_tasks, workspace_id, record)
    return alert_read(record)


@router.post("/{alert_id}/resolve", response_model=AlertRead)
async def resolve_alert(
    workspace_id: UUID,
    alert_id: UUID,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> AlertRead:
    """Resolve an alert, audit the action, then publish the persisted update."""
    require_workspace_access(session, user, workspace_id)
    record = _get_alert(session, workspace_id, alert_id)
    if record.status != "resolved":
        record.status = "resolved"
        record.resolved_at = datetime.now(timezone.utc)
        record.resolved_by = user.id
        _audit_alert(session, record, user, "alert.resolved")
        session.commit()
        _broadcast_update(request, background_tasks, workspace_id, record)
    return alert_read(record)


def _get_alert(session: Session, workspace_id: UUID, alert_id: UUID) -> SecurityAlert:
    """Get an alert scoped to a verified workspace."""
    record = session.scalar(
        select(SecurityAlert).where(
            SecurityAlert.id == alert_id,
            SecurityAlert.workspace_id == workspace_id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return record


def _audit_alert(
    session: Session, record: SecurityAlert, user: User, action: str
) -> None:
    """Add an audit record in the same transaction as the alert update."""
    session.add(
        AuditRecord(
            workspace_id=record.workspace_id,
            actor_user_id=user.id,
            collector_id=record.collector_id,
            action=action,
            resource_type="alert",
            resource_id=str(record.id),
            details={"status": record.status},
        )
    )


def _broadcast_update(
    request: Request,
    background_tasks: BackgroundTasks,
    workspace_id: UUID,
    record: SecurityAlert,
) -> None:
    """Queue an update only after the session commit has succeeded."""
    background_tasks.add_task(
        request.app.state.websocket_hub.broadcast,
        workspace_id,
        {"type": "alert.updated", "data": alert_read(record).model_dump(mode="json")},
    )
