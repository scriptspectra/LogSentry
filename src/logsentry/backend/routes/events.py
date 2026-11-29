"""Workspace event search, pagination, and detail routes."""

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import IPvAnyAddress
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import (
    get_current_user,
    get_session,
    require_workspace_access,
)
from logsentry.backend.models import SecurityEvent, User
from logsentry.backend.schemas import EventRead, Page
from logsentry.backend.views import event_read
from logsentry.events import EventType

router = APIRouter(prefix="/api/v1/workspaces/{workspace_id}/events", tags=["events"])


@router.get("", response_model=Page[EventRead])
def list_events(
    workspace_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    event_type: EventType | None = None,
    source_ip: IPvAnyAddress | None = None,
    username: str | None = Query(default=None, max_length=256),
    collector_id: UUID | None = None,
    occurred_after: datetime | None = None,
    occurred_before: datetime | None = None,
) -> Page[EventRead]:
    """Return newest workspace events with validated filters and pagination."""
    require_workspace_access(session, user, workspace_id)
    filters = [SecurityEvent.workspace_id == workspace_id]
    if event_type is not None:
        filters.append(SecurityEvent.event_type == event_type.value)
    if source_ip is not None:
        filters.append(SecurityEvent.source_ip == str(source_ip))
    if username is not None:
        filters.append(SecurityEvent.username == username)
    if collector_id is not None:
        filters.append(SecurityEvent.collector_id == collector_id)
    if occurred_after is not None:
        filters.append(SecurityEvent.timestamp_is_aware == _is_aware(occurred_after))
        filters.append(SecurityEvent.occurred_at >= _filter_wall_time(occurred_after))
    if occurred_before is not None:
        filters.append(SecurityEvent.timestamp_is_aware == _is_aware(occurred_before))
        filters.append(SecurityEvent.occurred_at <= _filter_wall_time(occurred_before))
    if occurred_after and occurred_before:
        after_aware = _is_aware(occurred_after)
        before_aware = _is_aware(occurred_before)
        if after_aware != before_aware:
            raise HTTPException(
                status_code=422,
                detail=(
                    "occurred_after and occurred_before must share timezone awareness"
                ),
            )
        if occurred_after > occurred_before:
            raise HTTPException(
                status_code=422, detail="occurred_after must not exceed occurred_before"
            )
    total = session.scalar(
        select(func.count()).select_from(SecurityEvent).where(*filters)
    )
    records = session.scalars(
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.occurred_at.desc(), SecurityEvent.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return Page(
        items=[event_read(record) for record in records],
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.get("/{event_id}", response_model=EventRead)
def get_event(
    workspace_id: UUID,
    event_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> EventRead:
    """Return one event only from a workspace the user belongs to."""
    require_workspace_access(session, user, workspace_id)
    record = session.scalar(
        select(SecurityEvent).where(
            SecurityEvent.id == event_id,
            SecurityEvent.workspace_id == workspace_id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return event_read(record)


def _filter_wall_time(value: datetime) -> datetime:
    """Convert aware query times to UTC wall time for the shared storage column."""
    if not _is_aware(value):
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _is_aware(value: datetime) -> bool:
    """Return whether a datetime identifies an actual timezone-aware instant."""
    return value.tzinfo is not None and value.utcoffset() is not None
