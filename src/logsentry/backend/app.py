"""FastAPI application factory and route registration."""

from fastapi import FastAPI
from sqlalchemy import Engine

from logsentry.backend.config import BackendSettings
from logsentry.backend.db import make_engine, make_session_factory
from logsentry.backend.realtime import WorkspaceWebSocketHub
from logsentry.backend.routes import (
    alerts,
    analytics,
    auth,
    collectors,
    events,
    health,
    incidents,
    ingestion,
    websockets,
)


def create_app(
    settings: BackendSettings | None = None, *, engine: Engine | None = None
) -> FastAPI:
    """Build an API app without creating production tables implicitly."""
    app_settings = settings or BackendSettings.from_env()
    database_engine = engine or make_engine(app_settings)
    application = FastAPI(
        title="LogSentry API",
        version="0.1.0",
        description="Multi-workspace API for LogSentry events, alerts, and collectors.",
    )
    application.state.settings = app_settings
    application.state.engine = database_engine
    application.state.session_factory = make_session_factory(database_engine)
    application.state.websocket_hub = WorkspaceWebSocketHub()
    application.include_router(health.router)
    application.include_router(auth.router)
    application.include_router(collectors.router)
    application.include_router(ingestion.router)
    application.include_router(events.router)
    application.include_router(alerts.router)
    application.include_router(incidents.router)
    application.include_router(analytics.router)
    application.include_router(websockets.router)
    return application


app = create_app()
