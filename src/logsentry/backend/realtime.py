"""In-process workspace-scoped WebSocket connection manager."""

import asyncio
from collections import defaultdict
from uuid import UUID

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect


class WorkspaceWebSocketHub:
    """Track authenticated sockets and broadcast only within one workspace."""

    def __init__(self) -> None:
        self._connections: dict[UUID, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(
        self, workspace_id: UUID, websocket: WebSocket, subprotocol: str | None = None
    ) -> None:
        """Accept and register an already authenticated connection."""
        await websocket.accept(subprotocol=subprotocol)
        async with self._lock:
            self._connections[workspace_id].add(websocket)

    async def disconnect(self, workspace_id: UUID, websocket: WebSocket) -> None:
        """Remove a socket and release empty workspace buckets."""
        async with self._lock:
            connections = self._connections.get(workspace_id)
            if connections is None:
                return
            connections.discard(websocket)
            if not connections:
                self._connections.pop(workspace_id, None)

    async def broadcast(self, workspace_id: UUID, message: dict[str, object]) -> None:
        """Send a persisted event to current workspace listeners."""
        async with self._lock:
            connections = tuple(self._connections.get(workspace_id, ()))
        stale: list[WebSocket] = []
        for websocket in connections:
            try:
                await websocket.send_json(message)
            except (RuntimeError, WebSocketDisconnect, OSError):
                stale.append(websocket)
        for websocket in stale:
            await self.disconnect(workspace_id, websocket)

    async def connection_count(self, workspace_id: UUID) -> int:
        """Return the number of registered connections for diagnostics/tests."""
        async with self._lock:
            return len(self._connections.get(workspace_id, ()))
