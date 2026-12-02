"""Authenticated workspace event WebSocket."""

from uuid import UUID

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from logsentry.backend.models import User, WorkspaceMembership
from logsentry.backend.security import verify_user_token

router = APIRouter(tags=["realtime"])


def _websocket_token(websocket: WebSocket) -> str | None:
    """Read a bearer token from an Authorization header or offered protocol."""
    authorization = websocket.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    for protocol in websocket.headers.get("sec-websocket-protocol", "").split(","):
        candidate = protocol.strip()
        if candidate.startswith("logsentry.bearer."):
            return candidate.removeprefix("logsentry.bearer.")
    return None


@router.websocket("/api/v1/ws/workspaces/{workspace_id}")
async def workspace_events(websocket: WebSocket, workspace_id: UUID) -> None:
    """Authenticate workspace membership before joining its update stream."""
    settings = websocket.app.state.settings
    origin = websocket.headers.get("origin")
    if origin and origin not in settings.cors_origins:
        await websocket.close(code=4403, reason="Origin not allowed")
        return
    token = _websocket_token(websocket)
    user_id = verify_user_token(token, settings) if token else None
    if user_id is None:
        await websocket.close(code=4401, reason="Authentication required")
        return

    session = websocket.app.state.session_factory()
    try:
        user = session.get(User, user_id)
        membership = session.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.user_id == user_id,
                WorkspaceMembership.workspace_id == workspace_id,
            )
        )
        if user is None or not user.is_active or membership is None:
            await websocket.close(code=4403, reason="Workspace access denied")
            return
    finally:
        session.close()

    hub = websocket.app.state.websocket_hub
    offered_protocols = {
        protocol.strip()
        for protocol in websocket.headers.get("sec-websocket-protocol", "").split(",")
    }
    accepted_protocol = "logsentry" if "logsentry" in offered_protocols else None
    await hub.connect(workspace_id, websocket, accepted_protocol)
    try:
        await websocket.send_json({"type": "connection.ready"})
        while True:
            message = await websocket.receive_text()
            if message == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect(workspace_id, websocket)
