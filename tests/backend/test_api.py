"""Backend authentication, tenancy, persistence, and API route tests."""

from pathlib import Path
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from logsentry.backend.config import BackendSettings
from logsentry.backend.models import (
    AuditRecord,
    Collector,
    CollectorHeartbeat,
    Incident,
    SecurityAlert,
    SecurityEvent,
)
from logsentry.backend.security import hash_collector_credential
from tests.backend.conftest import (
    alert_payload,
    event_payload,
    register_collector,
    register_workspace,
)


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _collector_headers(credential: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {credential}"}


def test_health_liveness_and_readiness(api_client: TestClient) -> None:
    assert api_client.get("/health/live").json() == {"status": "ok"}
    assert api_client.get("/health/ready").json() == {"status": "ready"}


def test_cors_preflight_allows_only_configured_frontend(api_client: TestClient) -> None:
    allowed = api_client.options(
        "/api/v1/auth/token",
        headers={
            "Origin": "http://frontend.test",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "http://frontend.test"

    denied = api_client.options(
        "/api/v1/auth/token",
        headers={
            "Origin": "https://untrusted.test",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in denied.headers


def test_development_registration_password_login_and_authentication(
    api_client: TestClient,
) -> None:
    registration = register_workspace(api_client)
    assert "password_hash" not in registration["user"]
    assert registration["workspace"]["name"] == "Test Workspace"
    assert registration["expires_in"] > 0

    login = api_client.post(
        "/api/v1/auth/token",
        json={
            "email": "OWNER@example.test",
            "password": "correct horse battery staple",
        },
    )
    assert login.status_code == 200
    assert login.json()["access_token"]

    invalid = api_client.post(
        "/api/v1/auth/token",
        json={"email": "owner@example.test", "password": "incorrect password"},
    )
    assert invalid.status_code == 401
    missing_auth = api_client.get(
        f"/api/v1/workspaces/{registration['workspace']['id']}/collectors"
    )
    assert missing_auth.status_code == 401


def test_development_registration_is_disabled_outside_development(
    backend_engine, tmp_path: Path
) -> None:
    settings = BackendSettings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        secret_key="p" * 48,
        environment="production",
        dev_registration_enabled=False,
    )
    from fastapi.testclient import TestClient

    from logsentry.backend.app import create_app

    with TestClient(create_app(settings, engine=backend_engine)) as client:
        response = client.post(
            "/api/v1/auth/dev/register",
            json={
                "email": "owner@example.test",
                "password": "correct horse battery staple",
                "workspace_name": "Production",
            },
        )
    assert response.status_code == 404


def test_collector_registration_hashing_heartbeat_and_revocation(
    api_client: TestClient,
) -> None:
    registration = register_workspace(api_client)
    token = registration["access_token"]
    workspace_id = registration["workspace"]["id"]
    created = register_collector(api_client, registration, token)
    credential = created["credential"]
    collector_id = created["collector"]["id"]
    assert created["collector"]["status"] == "offline"
    assert "credential_hash" not in created["collector"]

    session = api_client.app.state.session_factory()
    try:
        collector = session.get(Collector, UUID(collector_id))
        assert collector is not None
        assert collector.credential_hash == hash_collector_credential(credential)
        assert collector.credential_hash != credential
    finally:
        session.close()

    heartbeat = api_client.post(
        "/api/v1/collectors/heartbeat",
        headers=_collector_headers(credential),
        json={"agent_version": "0.1.0"},
    )
    assert heartbeat.status_code == 200
    assert heartbeat.json()["status"] == "online"

    session = api_client.app.state.session_factory()
    try:
        assert session.scalar(select(func.count()).select_from(CollectorHeartbeat)) == 1
    finally:
        session.close()

    revoked = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/collectors/{collector_id}/revoke",
        headers=_headers(token),
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    after_revoke = api_client.post(
        "/api/v1/collectors/heartbeat",
        headers=_collector_headers(credential),
        json={},
    )
    assert after_revoke.status_code == 401


def test_collector_cannot_be_listed_or_accessed_across_workspaces(
    api_client: TestClient,
) -> None:
    first = register_workspace(api_client)
    second = register_workspace(
        api_client, email="other@example.test", workspace_name="Other Workspace"
    )
    collector = register_collector(
        api_client, first, first["access_token"], name="private-node"
    )
    first_workspace = first["workspace"]["id"]
    second_workspace = second["workspace"]["id"]

    hidden = api_client.get(
        f"/api/v1/workspaces/{first_workspace}/collectors/{collector['collector']['id']}",
        headers=_headers(second["access_token"]),
    )
    assert hidden.status_code == 404
    assert (
        api_client.get(
            f"/api/v1/workspaces/{first_workspace}/collectors",
            headers=_headers(second["access_token"]),
        ).status_code
        == 404
    )
    visible = api_client.get(
        f"/api/v1/workspaces/{second_workspace}/collectors",
        headers=_headers(second["access_token"]),
    )
    assert visible.status_code == 200
    assert visible.json() == []


def test_event_batch_is_validated_idempotent_and_searchable(
    api_client: TestClient,
) -> None:
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    collector = register_collector(
        api_client, registration, registration["access_token"]
    )
    headers = _collector_headers(collector["credential"])
    payload = event_payload()

    first = api_client.post(
        "/api/v1/collectors/events/batch",
        headers=headers,
        json={"events": [payload, payload]},
    )
    assert first.status_code == 202
    assert first.json() == {"received": 2, "inserted": 1, "duplicates": 1}

    retry = api_client.post(
        "/api/v1/collectors/events/batch",
        headers=headers,
        json={"events": [payload]},
    )
    assert retry.json() == {"received": 1, "inserted": 0, "duplicates": 1}

    listed = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/events"
        "?event_type=authentication_failure&source_ip=203.0.113.8&limit=1",
        headers=_headers(registration["access_token"]),
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["timestamp_is_aware"] is False
    assert listed.json()["items"][0]["source_file"] == "synthetic_auth.log"
    detail_id = listed.json()["items"][0]["id"]
    detail = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/events/{detail_id}",
        headers=_headers(registration["access_token"]),
    )
    assert detail.status_code == 200

    invalid = payload | {"source_ip": "not-an-address"}
    rejected = api_client.post(
        "/api/v1/collectors/events/batch",
        headers=headers,
        json={"events": [invalid]},
    )
    assert rejected.status_code == 422

    session = api_client.app.state.session_factory()
    try:
        assert (
            session.scalar(
                select(func.count())
                .select_from(SecurityEvent)
                .where(SecurityEvent.workspace_id == UUID(workspace_id))
            )
            == 1
        )
    finally:
        session.close()


def test_collector_credential_is_required_and_revocation_blocks_ingestion(
    api_client: TestClient,
) -> None:
    registration = register_workspace(api_client)
    collector = register_collector(
        api_client, registration, registration["access_token"]
    )
    request_payload = {"events": [event_payload()]}
    unauthenticated = api_client.post(
        "/api/v1/collectors/events/batch", json=request_payload
    )
    assert unauthenticated.status_code == 401

    api_client.post(
        f"/api/v1/workspaces/{registration['workspace']['id']}/collectors/"
        f"{collector['collector']['id']}/revoke",
        headers=_headers(registration["access_token"]),
    )
    revoked = api_client.post(
        "/api/v1/collectors/events/batch",
        headers=_collector_headers(collector["credential"]),
        json=request_payload,
    )
    assert revoked.status_code == 401


def test_alert_ingestion_workflow_audit_incidents_and_statistics(
    api_client: TestClient,
) -> None:
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    owner_headers = _headers(registration["access_token"])
    collector = register_collector(
        api_client, registration, registration["access_token"]
    )
    collector_auth = _collector_headers(collector["credential"])
    api_client.post(
        "/api/v1/collectors/events/batch",
        headers=collector_auth,
        json={"events": [event_payload(timestamp="2026-11-29T10:00:00Z")]},
    )

    alert_data = alert_payload()
    created = api_client.post(
        "/api/v1/collectors/alerts/batch",
        headers=collector_auth,
        json={"alerts": [alert_data]},
    )
    assert created.status_code == 202
    assert created.json()["inserted"] == 1
    duplicate = api_client.post(
        "/api/v1/collectors/alerts/batch",
        headers=collector_auth,
        json={"alerts": [alert_data]},
    )
    assert duplicate.json()["duplicates"] == 1

    alerts = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/alerts?severity=high&status=new",
        headers=owner_headers,
    )
    assert alerts.status_code == 200
    assert alerts.json()["total"] == 1
    alert_id = alerts.json()["items"][0]["id"]

    ack = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/alerts/{alert_id}/acknowledge",
        headers=owner_headers,
    )
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"
    resolved = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/alerts/{alert_id}/resolve",
        headers=owner_headers,
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    incident = api_client.post(
        f"/api/v1/workspaces/{workspace_id}/incidents",
        headers=owner_headers,
        json={
            "title": "Synthetic SSH investigation",
            "description": "Test incident only.",
            "severity": "high",
            "alert_ids": [alert_id],
        },
    )
    assert incident.status_code == 201
    incident_id = incident.json()["id"]
    incident_list = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/incidents?status=open",
        headers=owner_headers,
    )
    assert incident_list.json()["total"] == 1
    incident_detail = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/incidents/{incident_id}",
        headers=owner_headers,
    )
    assert incident_detail.json()["alert_ids"] == [alert_id]

    overview = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/overview", headers=owner_headers
    )
    assert overview.json() == {
        "event_count": 1,
        "alert_count": 1,
        "new_alert_count": 0,
        "acknowledged_alert_count": 0,
        "resolved_alert_count": 1,
        "collector_count": 1,
        "online_collector_count": 0,
    }
    analytics = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/analytics"
        "?start=2026-11-29T00%3A00%3A00Z&end=2026-11-30T00%3A00%3A00Z",
        headers=owner_headers,
    )
    assert analytics.status_code == 200
    assert analytics.json()["points"][0]["event_count"] == 1
    assert analytics.json()["points"][0]["alert_count"] == 1

    session = api_client.app.state.session_factory()
    try:
        actions = session.scalars(
            select(AuditRecord.action).where(
                AuditRecord.workspace_id == UUID(workspace_id)
            )
        ).all()
        assert "collector.registered" in actions
        assert "alert.acknowledged" in actions
        assert "alert.resolved" in actions
        assert "incident.created" in actions
        assert session.scalar(select(func.count()).select_from(SecurityAlert)) == 1
        assert session.scalar(select(func.count()).select_from(Incident)) == 1
    finally:
        session.close()


def test_workspace_isolation_for_event_and_alert_queries(
    api_client: TestClient,
) -> None:
    first = register_workspace(api_client)
    second = register_workspace(
        api_client, email="second@example.test", workspace_name="Second"
    )
    collector = register_collector(
        api_client, first, first["access_token"], name="first-node"
    )
    api_client.post(
        "/api/v1/collectors/events/batch",
        headers=_collector_headers(collector["credential"]),
        json={"events": [event_payload()]},
    )
    hidden = api_client.get(
        f"/api/v1/workspaces/{first['workspace']['id']}/events",
        headers=_headers(second["access_token"]),
    )
    assert hidden.status_code == 404
    other_workspace = api_client.get(
        f"/api/v1/workspaces/{second['workspace']['id']}/events",
        headers=_headers(second["access_token"]),
    )
    assert other_workspace.json()["total"] == 0


def test_event_filters_and_date_range_validation(api_client: TestClient) -> None:
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    collector = register_collector(
        api_client, registration, registration["access_token"]
    )
    headers = _collector_headers(collector["credential"])
    for offset in range(3):
        record = event_payload(
            timestamp=f"2026-11-29T10:00:0{offset}",
            raw_line=f"synthetic event {offset}",
        )
        api_client.post(
            "/api/v1/collectors/events/batch",
            headers=headers,
            json={"events": [record]},
        )

    page = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/events?limit=1&offset=1",
        headers=_headers(registration["access_token"]),
    )
    assert page.status_code == 200
    assert page.json()["total"] == 3
    assert len(page.json()["items"]) == 1

    invalid_range = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/events"
        "?occurred_after=2026-11-29T11%3A00%3A00Z"
        "&occurred_before=2026-11-29T10%3A00%3A00",
        headers=_headers(registration["access_token"]),
    )
    assert invalid_range.status_code == 422


def test_event_time_filters_do_not_mix_naive_and_aware_timestamps(
    api_client: TestClient,
) -> None:
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    collector = register_collector(
        api_client, registration, registration["access_token"]
    )
    headers = _collector_headers(collector["credential"])
    records = [
        event_payload(raw_line="synthetic naive timestamp"),
        event_payload(
            timestamp="2026-11-29T10:00:00Z",
            raw_line="synthetic aware timestamp",
        ),
    ]
    response = api_client.post(
        "/api/v1/collectors/events/batch",
        headers=headers,
        json={"events": records},
    )
    assert response.status_code == 202

    aware_results = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/events"
        "?occurred_after=2026-11-29T09%3A00%3A00Z",
        headers=_headers(registration["access_token"]),
    )
    naive_results = api_client.get(
        f"/api/v1/workspaces/{workspace_id}/events"
        "?occurred_after=2026-11-29T09%3A00%3A00",
        headers=_headers(registration["access_token"]),
    )
    assert aware_results.json()["total"] == 1
    assert aware_results.json()["items"][0]["timestamp_is_aware"] is True
    assert naive_results.json()["total"] == 1
    assert naive_results.json()["items"][0]["timestamp_is_aware"] is False
