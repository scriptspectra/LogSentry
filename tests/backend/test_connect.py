"""Unit tests for the interactive Linux consent and pairing CLI workflow."""

import io
import json
import os
from pathlib import Path

from fastapi.testclient import TestClient

from logsentry.connect import run_connect

from .conftest import register_workspace


def test_connect_cancels_when_local_permission_is_refused(tmp_path: Path) -> None:
    """Refusing local consent exits nonzero without contacting the server."""
    called = False

    def fake_post(
        url: str, payload: dict[str, object]
    ) -> tuple[int, dict[str, object]]:
        nonlocal called
        called = True
        return 500, {}

    out = io.StringIO()
    err = io.StringIO()
    code = run_connect(
        server_url="https://api.example.test",
        log_path=tmp_path / "auth.log",
        state_dir=tmp_path / "state",
        stdin=io.StringIO("no\n"),
        stdout=out,
        stderr=err,
        http_post=fake_post,
    )
    assert code == 1
    assert called is False
    assert "Permission not granted" in out.getvalue()
    assert not (tmp_path / "state" / "collector.env").exists()


def test_connect_end_to_end_saves_private_credentials_after_approval(
    api_client: TestClient, tmp_path: Path
) -> None:
    """Local YES + browser approval saves chmod-600 collector.env and consent.json."""
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    user_headers = {"Authorization": f"Bearer {registration['access_token']}"}
    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")
    state_dir = tmp_path / "state"

    captured_user_code: list[str] = []
    poll_count = 0

    def bridged_post(
        url: str, payload: dict[str, object]
    ) -> tuple[int, dict[str, object]]:
        nonlocal poll_count
        path = url.split("https://api.example.test", 1)[1]
        if path == "/api/v1/collectors/pair/start":
            resp = api_client.post(path, json=payload)
            body = resp.json()
            captured_user_code.append(body["user_code"])
            return resp.status_code, body
        if path == "/api/v1/collectors/pair/poll":
            poll_count += 1
            if poll_count == 2:
                # Simulate user clicking Approve in the web dashboard.
                approve = api_client.post(
                    f"/api/v1/workspaces/{workspace_id}/collectors/pair/approve",
                    headers=user_headers,
                    json={
                        "user_code": captured_user_code[0],
                        "permission_granted": True,
                    },
                )
                assert approve.status_code == 200
            resp = api_client.post(path, json=payload)
            return resp.status_code, resp.json()
        raise AssertionError(f"Unexpected path: {path}")

    out = io.StringIO()
    err = io.StringIO()
    code = run_connect(
        server_url="https://api.example.test",
        collector_name="dev-linux",
        log_path=log_file,
        state_dir=state_dir,
        stdin=io.StringIO("YES\n"),
        stdout=out,
        stderr=err,
        http_post=bridged_post,
        sleep_fn=lambda _: None,
    )
    assert code == 0, err.getvalue()
    assert poll_count == 2

    env_file = state_dir / "collector.env"
    consent_file = state_dir / "consent.json"
    assert env_file.exists()
    assert consent_file.exists()
    assert (os.stat(env_file).st_mode & 0o777) == 0o600
    env_text = env_file.read_text(encoding="utf-8")
    assert "LOGSENTRY_BACKEND_URL=https://api.example.test" in env_text
    assert "LOGSENTRY_COLLECTOR_TOKEN=ls_col_" in env_text

    consent_data = json.loads(consent_file.read_text(encoding="utf-8"))
    assert consent_data["consented"] is True
    assert consent_data["workspace_id"] == workspace_id
    assert consent_data["collector"]["name"] == "dev-linux"


def test_connect_exits_cleanly_when_browser_denies_permission(
    api_client: TestClient, tmp_path: Path
) -> None:
    """Browser denial stops pairing without creating collector.env."""
    registration = register_workspace(api_client)
    workspace_id = registration["workspace"]["id"]
    user_headers = {"Authorization": f"Bearer {registration['access_token']}"}
    state_dir = tmp_path / "state"
    captured_user_code: list[str] = []

    def bridged_post(
        url: str, payload: dict[str, object]
    ) -> tuple[int, dict[str, object]]:
        path = url.split("https://api.example.test", 1)[1]
        if path == "/api/v1/collectors/pair/start":
            resp = api_client.post(path, json=payload)
            body = resp.json()
            captured_user_code.append(body["user_code"])
            return resp.status_code, body
        if path == "/api/v1/collectors/pair/poll":
            deny = api_client.post(
                f"/api/v1/workspaces/{workspace_id}/collectors/pair/deny",
                headers=user_headers,
                json={"user_code": captured_user_code[0], "reason": "Not my laptop"},
            )
            assert deny.status_code == 200
            resp = api_client.post(path, json=payload)
            return resp.status_code, resp.json()
        raise AssertionError(f"Unexpected path: {path}")

    out = io.StringIO()
    err = io.StringIO()
    code = run_connect(
        server_url="https://api.example.test",
        collector_name="untrusted-host",
        log_path=tmp_path / "auth.log",
        state_dir=state_dir,
        yes_i_consent=True,
        stdout=out,
        stderr=err,
        http_post=bridged_post,
        sleep_fn=lambda _: None,
    )
    assert code == 1
    assert "Permission was denied" in out.getvalue()
    assert not (state_dir / "collector.env").exists()
