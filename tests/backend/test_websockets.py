"""Workspace isolation and lifecycle checks for WebSocket updates."""

from dataclasses import replace
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from logsentry.backend.models import SecurityEvent
from tests.backend.conftest import (
    alert_payload,
    event_payload,
    register_collector,
    register_workspace,
)


def test_workspace_websocket_receives_only_persisted_events(
    api_client: TestClient,
) -> None:
    owner = register_workspace(api_client)
    workspace_id = owner["workspace"]["id"]
    collector = register_collector(api_client, owner, owner["access_token"])
    url = f"/api/v1/ws/workspaces/{workspace_id}"

    with api_client.websocket_connect(
        url, headers={"Authorization": f"Bearer {owner['access_token']}"}
    ) as websocket:
        assert websocket.receive_json() == {"type": "connection.ready"}
        response = api_client.post(
            "/api/v1/collectors/events/batch",
            headers={"Authorization": f"Bearer {collector['credential']}"},
            json={"events": [event_payload()]},
        )
        assert response.status_code == 202
        message = websocket.receive_json()
        assert message["type"] == "event.created"
        session = api_client.app.state.session_factory()
        try:
            assert session.get(SecurityEvent, UUID(message["data"]["id"])) is not None
        finally:
            session.close()


def test_websocket_receives_persisted_alert_and_collector_status(
    api_client: TestClient,
) -> None:
    owner = register_workspace(api_client)
    workspace_id = owner["workspace"]["id"]
    user_headers = {"Authorization": f"Bearer {owner['access_token']}"}
    collector = register_collector(api_client, owner, owner["access_token"])
    collector_headers = {"Authorization": f"Bearer {collector['credential']}"}

    with api_client.websocket_connect(
        f"/api/v1/ws/workspaces/{workspace_id}", headers=user_headers
    ) as websocket:
        assert websocket.receive_json()["type"] == "connection.ready"
        heartbeat = api_client.post(
            "/api/v1/collectors/heartbeat",
            headers=collector_headers,
            json={"agent_version": "test"},
        )
        assert heartbeat.status_code == 200
        assert websocket.receive_json()["type"] == "collector.status"

        created = api_client.post(
            "/api/v1/collectors/alerts/batch",
            headers=collector_headers,
            json={"alerts": [alert_payload()]},
        )
        assert created.status_code == 202
        alert_message = websocket.receive_json()
        assert alert_message["type"] == "alert.created"
        alert_id = alert_message["data"]["id"]

        acknowledged = api_client.post(
            f"/api/v1/workspaces/{workspace_id}/alerts/{alert_id}/acknowledge",
            headers=user_headers,
        )
        assert acknowledged.status_code == 200
        update = websocket.receive_json()
        assert update["type"] == "alert.updated"
        assert update["data"]["status"] == "acknowledged"

        revoked = api_client.post(
            f"/api/v1/workspaces/{workspace_id}/collectors/"
            f"{collector['collector']['id']}/revoke",
            headers=user_headers,
        )
        assert revoked.status_code == 200
        status_message = websocket.receive_json()
        assert status_message["type"] == "collector.status"
        assert status_message["data"]["status"] == "revoked"


def test_websocket_rejects_missing_or_cross_workspace_credentials(
    api_client: TestClient,
) -> None:
    owner = register_workspace(api_client)
    other = register_workspace(
        api_client, email="other@example.test", workspace_name="Other"
    )
    url = f"/api/v1/ws/workspaces/{owner['workspace']['id']}"

    with pytest.raises(WebSocketDisconnect) as unauthenticated:
        with api_client.websocket_connect(url):
            pass
    assert unauthenticated.value.code == 4401

    with api_client.websocket_connect(
        url,
        subprotocols=[f"logsentry.bearer.{owner['access_token']}", "logsentry"],
    ) as websocket:
        assert websocket.accepted_subprotocol == "logsentry"
        assert websocket.receive_json() == {"type": "connection.ready"}

    with pytest.raises(WebSocketDisconnect) as forbidden:
        with api_client.websocket_connect(
            url, headers={"Authorization": f"Bearer {other['access_token']}"}
        ):
            pass
    assert forbidden.value.code == 4403

    with pytest.raises(WebSocketDisconnect) as bad_origin:
        with api_client.websocket_connect(
            url,
            headers={
                "Authorization": f"Bearer {owner['access_token']}",
                "Origin": "https://untrusted.test",
            },
        ):
            pass
    assert bad_origin.value.code == 4403

    api_client.app.state.settings = replace(
        api_client.app.state.settings, cors_origins=()
    )
    with pytest.raises(WebSocketDisconnect) as no_allowlist:
        with api_client.websocket_connect(
            url,
            headers={
                "Authorization": f"Bearer {owner['access_token']}",
                "Origin": "http://frontend.test",
            },
        ):
            pass
    assert no_allowlist.value.code == 4403
