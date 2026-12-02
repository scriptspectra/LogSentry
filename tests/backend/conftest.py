"""Isolated SQLite and FastAPI fixtures for backend tests."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from logsentry.backend.app import create_app
from logsentry.backend.config import BackendSettings
from logsentry.backend.db import make_engine
from logsentry.backend.models import Base


@pytest.fixture
def backend_settings(tmp_path: Path) -> BackendSettings:
    """Provide deterministic test authentication and an isolated SQL database."""
    return BackendSettings(
        database_url=f"sqlite:///{tmp_path / 'backend-test.sqlite3'}",
        secret_key="test-signing-key-that-is-at-least-thirty-two-bytes",
        environment="test",
        dev_registration_enabled=True,
        cors_origins=("http://frontend.test",),
    )


@pytest.fixture
def backend_engine(backend_settings: BackendSettings) -> Iterator[Engine]:
    """Create and drop an isolated test schema."""
    engine = make_engine(backend_settings)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def api_client(
    backend_settings: BackendSettings, backend_engine: Engine
) -> Iterator[TestClient]:
    """Provide a synchronous client bound to an isolated API application."""
    app = create_app(backend_settings, engine=backend_engine)
    with TestClient(app) as client:
        yield client


def register_workspace(
    client: TestClient,
    *,
    email: str = "owner@example.test",
    workspace_name: str = "Test Workspace",
) -> dict[str, object]:
    """Register a synthetic user/workspace through the dev-only API."""
    response = client.post(
        "/api/v1/auth/dev/register",
        json={
            "email": email,
            "password": "correct horse battery staple",
            "workspace_name": workspace_name,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def register_collector(
    client: TestClient,
    workspace: dict[str, object],
    token: str,
    *,
    name: str = "node-1",
) -> dict[str, object]:
    """Register a collector in a test workspace and return its one-time credential."""
    response = client.post(
        f"/api/v1/workspaces/{workspace['workspace']['id']}/collectors",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": name, "hostname": name, "metadata": {"platform": "synthetic"}},
    )
    assert response.status_code == 201, response.text
    return response.json()


def event_payload(
    *,
    timestamp: str = "2026-11-29T10:00:00",
    username: str | None = "alice",
    source_ip: str | None = "203.0.113.8",
    raw_line: str = "synthetic failed password",
) -> dict[str, object]:
    """Return one normalized event matching the Phase 2 JSONL contract."""
    return {
        "timestamp": timestamp,
        "timestamp_timezone": None,
        "hostname": "testhost",
        "service": "sshd",
        "process_id": 321,
        "event_type": "authentication_failure",
        "username": username,
        "source_ip": source_ip,
        "source_port": 51000,
        "authentication_method": "password",
        "invalid_user": False,
        "raw_line": raw_line,
        "source_file": "synthetic_auth.log",
    }


def alert_payload(
    *, alert_id: str = "01" * 16, source_ip: str = "203.0.113.8"
) -> dict[str, object]:
    """Return one structured alert matching the Phase 4 output contract."""
    return {
        "alert_id": alert_id,
        "rule_id": "auth.brute_force",
        "title": "Brute-force authentication activity",
        "description": "Synthetic test alert.",
        "severity": "high",
        "source_ip": source_ip,
        "username": None,
        "first_seen": "2026-11-29T10:00:00",
        "last_seen": "2026-11-29T10:00:10",
        "event_count": 5,
        "supporting_event_refs": ["sha256:synthetic"],
    }


__all__ = [
    "alert_payload",
    "event_payload",
    "register_collector",
    "register_workspace",
]
