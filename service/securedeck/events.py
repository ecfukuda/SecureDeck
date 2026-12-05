"""Broker de eventos em tempo real (WebSocket).

Todos os módulos publicam eventos aqui; o broker repassa para cada cliente
conectado em /ws. Formato: {"type": "<tipo>", "data": {...}}.
Threads fora do event loop (servidor DNS) usam publish_threadsafe().
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import WebSocket


class EventBroker:
    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    @property
    def client_count(self) -> int:
        return len(self._clients)

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def publish(self, event_type: str, data: Any) -> None:
        if not self._clients:
            return
        message = json.dumps({"type": event_type, "data": data})
        for ws in list(self._clients):
            try:
                await ws.send_text(message)
            except Exception:
                self._clients.discard(ws)

    def publish_threadsafe(self, event_type: str, data: Any) -> None:
        loop = self._loop
        if loop is None or loop.is_closed() or not self._clients:
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            loop.create_task(self.publish(event_type, data))
        else:
            asyncio.run_coroutine_threadsafe(self.publish(event_type, data), loop)


broker = EventBroker()
