"""Tests for production auth routes, DB URL normalization, and collector pairing."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from logsentry.backend.app import create_app
from logsentry.backend.config import BackendSettings
from logsentry.backend.db import make_engine, normalize_database_url
from logsentry.backend.models import Base

from .conftest import register_workspace


def test_normalize_database_url_rewrites_postgres_schemes() -> None:
    """Hosted Postgres URLs are normalized to use the psycopg v3 SQLAlchemy driver."""
    assert (
        normalize_database_url("postgres://u:p@db.example:5432/app")
        == "postgresql+psycopg://u:p@db.example:5432/app"
    )
    assert (
        normalize_database_url("postgresql://u:p@db.example:5432/app")
        == "postgresql+psycopg://u:p@db.example:5432/app"
    )
    assert (
        normalize_database_url("postgresql+psycopg://u:p@db.example:5432/app")
        == "postgresql+psycopg://u:p@db.example:5432/app"
    )
    assert normalize_database_url("sqlite:///./dev.db") == "sqlite:///./dev.db"


def test_public_registration_and_workspace_listing(tmp_path: Path) -> None:
    """Self-service registration creates a workspace and /auth/workspaces lists it."""
    settings = BackendSettings(
        database_url=f"sqlite:///{tmp_path / 'public-reg.sqlite3'}",
        secret_key="test-signing-key-that-is-at-least-thirty-two-bytes",
        environment="test",
        dev_registration_enabled=False,
        public_registration_enabled=True,
        cors_origins=("https://app.example.test",),
    )
    engine = make_engine(settings)
    Base.metadata.create_all(engine)
    try:
        with TestClient(create_app(settings, engine=engine)) as client:
            dev_resp = client.post(
                "/api/v1/auth/dev/register",
                json={
                    "email": "dev@example.test",
                    "password": "correct horse battery staple",
                    "workspace_name": "Blocked Dev",
                },
            )
            assert dev_resp.status_code == 404

            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "alice@example.test",
                    "password": "correct horse battery staple",
                    "workspace_name": "Alice Security",
                },
            )
            assert reg.status_code == 201, reg.text
            body = reg.json()
            token = body["access_token"]
            workspace_id = body["workspace"]["id"]

            workspaces = client.get(
                "/api/v1/auth/workspaces",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert workspaces.status_code == 200
            items = workspaces.json()
            assert len(items) == 1
            assert items[0]["id"] == workspace_id
            assert items[0]["name"] == "Alice Security"
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_collector_pairing_requires_local_and_browser_consent(
    api_client: TestClient,
) -> None:
    """Pairing enforces local consent, browser approval, and one-time token delivery."""
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    user_headers = {"Authorization": f"Bearer {registration['access_token']}"}
    now_iso = datetime.now(timezone.utc).isoformat()

    rejected_start = api_client.post(
        "/api/v1/collectors/pair/start",
        json={
            "name": "ubuntu-laptop",
            "hostname": "ubuntu-laptop",
            "log_path": "/var/log/auth.log",
            "local_consent_granted": False,
            "local_consent_at": now_iso,
        },
    )
    assert rejected_start.status_code == 400

    started = api_client.post(
        "/api/v1/collectors/pair/start",
        json={
            "name": "ubuntu-laptop",
            "hostname": "ubuntu-laptop",
            "log_path": "/var/log/auth.log",
            "scopes": ["read_auth_log", "stream_events", "send_alerts"],
            "local_consent_granted": True,
            "local_consent_at": now_iso,
            "agent_version": "0.1.0",
        },
    )
    assert started.status_code == 201, started.text
    start_body = started.json()
    user_code = start_body["user_code"]
    device_code = start_body["device_code"]
    assert start_body["status"] == "pending"
    assert start_body["verification_url"] == (
        f"http://frontend.test/collectors?pair={user_code}"
    )

    pending_poll = api_client.post(
        "/api/v1/collectors/pair/poll",
        json={"device_code": device_code},
    )
    assert pending_poll.status_code == 200
    assert pending_poll.json()["status"] == "pending"
    assert pending_poll.json()["credential"] is None

    # Lookup works with lowercase and without hyphen.
    compact_code = user_code.replace("-", "").lower()
    lookup = api_client.get(
        f"/api/v1/collectors/pair/lookup?user_code={compact_code}",
        headers=user_headers,
    )
    assert lookup.status_code == 200
    lookup_body = lookup.json()
    assert lookup_body["hostname"] == "ubuntu-laptop"
    assert lookup_body["log_path"] == "/var/log/auth.log"
    assert lookup_body["local_consent_granted"] is True

    # Approving without explicit permission_granted is rejected.
    rejected_approve = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/collectors/pair/approve",
        headers=user_headers,
        json={"user_code": user_code, "permission_granted": False},
    )
    assert rejected_approve.status_code == 400

    approved = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/collectors/pair/approve",
        headers=user_headers,
        json={"user_code": user_code, "permission_granted": True},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    collector_id = approved.json()["collector"]["id"]
    assert approved.json()["collector"]["metadata"]["local_consent_granted"] is True

    # First poll claims the credential once.
    first_poll = api_client.post(
        "/api/v1/collectors/pair/poll",
        json={"device_code": device_code},
    )
    assert first_poll.status_code == 200
    claimed = first_poll.json()
    assert claimed["status"] == "approved"
    credential = claimed["credential"]
    assert isinstance(credential, str) and credential.startswith("ls_col_")
    assert claimed["collector"]["id"] == collector_id

    # Second poll does not expose the credential again.
    second_poll = api_client.post(
        "/api/v1/collectors/pair/poll",
        json={"device_code": device_code},
    )
    assert second_poll.status_code == 200
    assert second_poll.json()["status"] == "claimed"
    assert second_poll.json()["credential"] is None

    # The claimed credential works immediately for collector heartbeats.
    hb = api_client.post(
        "/api/v1/collectors/heartbeat",
        headers={"Authorization": f"Bearer {credential}"},
        json={"agent_version": "0.1.0"},
    )
    assert hb.status_code == 200
    assert hb.json()["status"] == "online"


def test_collector_pairing_can_be_denied(api_client: TestClient) -> None:
    """Denying permission in the browser stops the collector from receiving a token."""
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    user_headers = {"Authorization": f"Bearer {registration['access_token']}"}

    started = api_client.post(
        "/api/v1/collectors/pair/start",
        json={
            "name": "unknown-host",
            "hostname": "unknown-host",
            "log_path": "/var/log/auth.log",
            "local_consent_granted": True,
            "local_consent_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    assert started.status_code == 201
    user_code = started.json()["user_code"]
    device_code = started.json()["device_code"]

    denied = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/collectors/pair/deny",
        headers=user_headers,
        json={"user_code": user_code, "reason": "Unrecognized machine"},
    )
    assert denied.status_code == 200
    assert denied.json()["status"] == "denied"

    polled = api_client.post(
        "/api/v1/collectors/pair/poll",
        json={"device_code": device_code},
    )
    assert polled.status_code == 200
    assert polled.json()["status"] == "denied"
    assert polled.json()["credential"] is None
