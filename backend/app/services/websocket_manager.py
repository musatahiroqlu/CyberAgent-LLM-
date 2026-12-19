"""WebSocket connection manager for live scan progress and log streaming."""
from __future__ import annotations

import asyncio
from typing import Any, Dict, Set

from fastapi import WebSocket

from app.core.logging_utils import logger


class ScanWebSocketManager:
    """Tracks active WebSocket subscribers globally and per scan ID."""

    def __init__(self) -> None:
        self._global_clients: Set[WebSocket] = set()
        self._scan_clients: Dict[int, Set[WebSocket]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket, scan_id: int | None = None) -> None:
        await websocket.accept()
        if scan_id is None:
            self._global_clients.add(websocket)
        else:
            self._scan_clients.setdefault(scan_id, set()).add(websocket)

    def disconnect(self, websocket: WebSocket, scan_id: int | None = None) -> None:
        if scan_id is None:
            self._global_clients.discard(websocket)
        else:
            clients = self._scan_clients.get(scan_id)
            if clients:
                clients.discard(websocket)
                if not clients:
                    self._scan_clients.pop(scan_id, None)

    async def broadcast(self, event: Dict[str, Any], scan_id: int | None = None) -> None:
        targets: Set[WebSocket] = set(self._global_clients)
        if scan_id is not None and scan_id in self._scan_clients:
            targets.update(self._scan_clients[scan_id])

        dead: list[tuple[WebSocket, int | None]] = []
        for ws in list(targets):
            try:
                await ws.send_json(event)
            except Exception:
                if ws in self._global_clients:
                    dead.append((ws, None))
                if scan_id is not None and ws in self._scan_clients.get(scan_id, set()):
                    dead.append((ws, scan_id))

        for ws, sid in dead:
            self.disconnect(ws, sid)

    def emit_from_thread(self, event: Dict[str, Any], scan_id: int | None = None) -> None:
        """Schedule a WebSocket broadcast safely from a background worker thread."""
        if self._loop is None or self._loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(self.broadcast(event, scan_id), self._loop)
        except Exception as exc:
            logger.debug("WebSocket emit skipped: %s", exc)


ws_manager = ScanWebSocketManager()
