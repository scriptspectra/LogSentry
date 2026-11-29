"""Collector-authenticated idempotent event and alert ingestion routes."""

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import get_current_collector, get_session
from logsentry.backend.models import Collector
from logsentry.backend.repositories import insert_alerts, insert_events
from logsentry.backend.schemas import (
    AlertBatch,
    AlertInput,
    EventBatch,
    EventInput,
    IngestionReceipt,
)
from logsentry.backend.views import alert_read, event_read

router = APIRouter(prefix="/api/v1/collectors", tags=["collector ingestion"])


@router.post("/events/batch", response_model=IngestionReceipt, status_code=202)
async def ingest_event_batch(
    payload: EventBatch,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    collector: Collector = Depends(get_current_collector),
) -> IngestionReceipt:
    """Persist a collector event batch before scheduling workspace broadcasts."""
    _check_batch_size(payload.events, request.app.state.settings.max_batch_size)
    inserted = insert_events(
        session, collector.id, collector.workspace_id, payload.events
    )
    for record in inserted:
        event = event_read(record)
        background_tasks.add_task(
            request.app.state.websocket_hub.broadcast,
            collector.workspace_id,
            {"type": "event.created", "data": event.model_dump(mode="json")},
        )
    return IngestionReceipt(
        received=len(payload.events),
        inserted=len(inserted),
        duplicates=len(payload.events) - len(inserted),
    )


@router.post("/alerts/batch", response_model=IngestionReceipt, status_code=202)
async def ingest_alert_batch(
    payload: AlertBatch,
    request: Request,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    collector: Collector = Depends(get_current_collector),
) -> IngestionReceipt:
    """Persist structured alerts before scheduling workspace broadcasts."""
    _check_batch_size(payload.alerts, request.app.state.settings.max_batch_size)
    inserted = insert_alerts(
        session, collector.id, collector.workspace_id, payload.alerts
    )
    for record in inserted:
        alert = alert_read(record)
        background_tasks.add_task(
            request.app.state.websocket_hub.broadcast,
            collector.workspace_id,
            {"type": "alert.created", "data": alert.model_dump(mode="json")},
        )
    return IngestionReceipt(
        received=len(payload.alerts),
        inserted=len(inserted),
        duplicates=len(payload.alerts) - len(inserted),
    )


def _check_batch_size(
    records: list[EventInput] | list[AlertInput], maximum: int
) -> None:
    """Apply deployment batch limit in addition to the Pydantic static maximum."""
    if len(records) > maximum:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=413,
            detail=f"Batch exceeds configured maximum of {maximum}",
        )
