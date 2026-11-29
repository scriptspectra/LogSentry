"""Computed workspace overview and historical analytics routes."""

from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import (
    get_current_user,
    get_session,
    require_workspace_access,
)
from logsentry.backend.models import Collector, SecurityAlert, SecurityEvent, User
from logsentry.backend.schemas import AnalyticsResponse, OverviewResponse, SeriesPoint

router = APIRouter(prefix="/api/v1/workspaces/{workspace_id}", tags=["analytics"])


@router.get("/overview", response_model=OverviewResponse)
def workspace_overview(
    workspace_id: UUID,
    request: Request,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> OverviewResponse:
    """Compute current event, alert, and collector totals from persisted rows."""
    require_workspace_access(session, user, workspace_id)
    event_count = session.scalar(
        select(func.count())
        .select_from(SecurityEvent)
        .where(SecurityEvent.workspace_id == workspace_id)
    )
    alert_rows = session.execute(
        select(SecurityAlert.status, func.count())
        .where(SecurityAlert.workspace_id == workspace_id)
        .group_by(SecurityAlert.status)
    ).all()
    alert_counts = {row[0]: row[1] for row in alert_rows}
    collector_rows = session.scalars(
        select(Collector).where(Collector.workspace_id == workspace_id)
    ).all()
    now = datetime.now(timezone.utc)
    online = 0
    for collector in collector_rows:
        heartbeat = collector.last_heartbeat_at
        if heartbeat is not None and heartbeat.tzinfo is None:
            heartbeat = heartbeat.replace(tzinfo=timezone.utc)
        if (
            collector.revoked_at is None
            and heartbeat is not None
            and (now - heartbeat).total_seconds()
            <= request.app.state.settings.collector_online_seconds
        ):
            online += 1
    return OverviewResponse(
        event_count=event_count or 0,
        alert_count=sum(alert_counts.values()),
        new_alert_count=alert_counts.get("new", 0),
        acknowledged_alert_count=alert_counts.get("acknowledged", 0),
        resolved_alert_count=alert_counts.get("resolved", 0),
        collector_count=len(collector_rows),
        online_collector_count=online,
    )


@router.get("/analytics", response_model=AnalyticsResponse)
def workspace_analytics(
    workspace_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
    start: datetime | None = None,
    end: datetime | None = None,
    interval: str = Query(default="day", pattern="^day$"),
) -> AnalyticsResponse:
    """Aggregate event and alert history into database-derived daily counts."""
    require_workspace_access(session, user, workspace_id)
    end_time = end or datetime.now(timezone.utc)
    start_time = start or end_time - timedelta(days=30)
    if start_time.tzinfo is None or end_time.tzinfo is None:
        raise HTTPException(
            status_code=422, detail="analytics start and end must include a timezone"
        )
    if start_time > end_time:
        raise HTTPException(status_code=422, detail="start must not exceed end")
    if end_time - start_time > timedelta(days=366):
        raise HTTPException(
            status_code=422, detail="analytics range cannot exceed 366 days"
        )

    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        event_bucket = func.to_char(
            func.date_trunc("day", SecurityEvent.occurred_at), "YYYY-MM-DD"
        )
        alert_bucket = func.to_char(
            func.date_trunc("day", SecurityAlert.created_at), "YYYY-MM-DD"
        )
    else:
        event_bucket = func.strftime("%Y-%m-%d", SecurityEvent.occurred_at)
        alert_bucket = func.strftime("%Y-%m-%d", SecurityAlert.created_at)

    utc_start = start_time.astimezone(timezone.utc)
    utc_end = end_time.astimezone(timezone.utc)
    event_start = utc_start.replace(tzinfo=None)
    event_end = utc_end.replace(tzinfo=None)
    event_rows = session.execute(
        select(event_bucket, func.count())
        .where(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.timestamp_is_aware.is_(True),
            SecurityEvent.occurred_at >= event_start,
            SecurityEvent.occurred_at <= event_end,
        )
        .group_by(event_bucket)
    ).all()
    alert_rows = session.execute(
        select(alert_bucket, func.count())
        .where(
            SecurityAlert.workspace_id == workspace_id,
            SecurityAlert.created_at >= utc_start,
            SecurityAlert.created_at <= utc_end,
        )
        .group_by(alert_bucket)
    ).all()
    event_counts = {str(period): count for period, count in event_rows}
    alert_counts = {str(period): count for period, count in alert_rows}
    all_periods = sorted(event_counts.keys() | alert_counts.keys())
    return AnalyticsResponse(
        interval=interval,
        points=[
            SeriesPoint(
                period_start=datetime.strptime(period, "%Y-%m-%d"),
                event_count=event_counts.get(period, 0),
                alert_count=alert_counts.get(period, 0),
            )
            for period in all_periods
        ],
    )
