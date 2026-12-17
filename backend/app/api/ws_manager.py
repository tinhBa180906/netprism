"""WebSocket connection manager for real-time flow prediction broadcasts."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("netprism.backend.api.ws_manager")


class ConnectionManager:
    """Manages active WebSocket clients and safe JSON broadcasting."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    @property
    def active_count(self) -> int:
        """Return number of currently connected WebSocket clients."""
        return len(self._connections)

    async def connect(self, websocket: WebSocket) -> None:
        """Accept and register a WebSocket client."""
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        """Unregister a WebSocket client safely."""
        self._connections.discard(websocket)

    async def broadcast_json(self, message: dict[str, Any]) -> None:
        """Broadcast a JSON payload to all active clients, pruning dead sockets."""
        if not self._connections:
            return

        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(message)
            except Exception as exc:
                logger.debug("Removing disconnected WebSocket client: %s", exc)
                dead.append(ws)

        for ws in dead:
            self._connections.discard(ws)
