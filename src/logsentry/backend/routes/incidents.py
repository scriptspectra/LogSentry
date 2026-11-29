"""Workspace incident creation, listing, and detail routes."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import (
    get_current_user,
    get_session,
    require_workspace_access,
)
from logsentry.backend.models import (
    AuditRecord,
    Incident,
    IncidentAlert,
    SecurityAlert,
    User,
)
from logsentry.backend.schemas import IncidentCreate, IncidentRead, Page
from logsentry.backend.views import incident_read

router = APIRouter(
    prefix="/api/v1/workspaces/{workspace_id}/incidents", tags=["incidents"]
)


@router.post("", response_model=IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident(
    workspace_id: UUID,
    payload: IncidentCreate,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> IncidentRead:
    """Create an incident and link only alerts belonging to the same workspace."""
    require_workspace_access(session, user, workspace_id)
    requested_ids = set(payload.alert_ids)
    alerts = (
        session.scalars(
            select(SecurityAlert).where(
                SecurityAlert.workspace_id == workspace_id,
                SecurityAlert.id.in_(requested_ids),
            )
        ).all()
        if requested_ids
        else []
    )
    if len(alerts) != len(requested_ids):
        raise HTTPException(
            status_code=404,
            detail="One or more alerts were not found in this workspace",
        )
    incident = Incident(
        workspace_id=workspace_id,
        title=payload.title,
        description=payload.description,
        severity=payload.severity.value,
        status="open",
        created_by=user.id,
    )
    session.add(incident)
    session.flush()
    session.add_all(
        IncidentAlert(incident_id=incident.id, alert_id=alert.id) for alert in alerts
    )
    session.add(
        AuditRecord(
            workspace_id=workspace_id,
            actor_user_id=user.id,
            action="incident.created",
            resource_type="incident",
            resource_id=str(incident.id),
            details={"alert_count": len(alerts)},
        )
    )
    session.commit()
    return incident_read(incident)


@router.get("", response_model=Page[IncidentRead])
def list_incidents(
    workspace_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    incident_status: str | None = Query(
        default=None, alias="status", pattern="^(open|investigating|resolved)$"
    ),
) -> Page[IncidentRead]:
    """List workspace incidents with pagination and optional status filtering."""
    require_workspace_access(session, user, workspace_id)
    filters = [Incident.workspace_id == workspace_id]
    if incident_status is not None:
        filters.append(Incident.status == incident_status)
    total = session.scalar(select(func.count()).select_from(Incident).where(*filters))
    records = session.scalars(
        select(Incident)
        .where(*filters)
        .order_by(Incident.updated_at.desc(), Incident.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return Page(
        items=[incident_read(record) for record in records],
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.get("/{incident_id}", response_model=IncidentRead)
def get_incident(
    workspace_id: UUID,
    incident_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> IncidentRead:
    """Return incident detail only from a membership-verified workspace."""
    require_workspace_access(session, user, workspace_id)
    record = session.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.workspace_id == workspace_id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_read(record)
