"""``/ws/live``: the single real-time channel to the dashboard.

The server never forwards the raw packet stream: only per-second aggregates,
a rate-limited sample of packet summaries and lifecycle/alert events.

Server → client messages::

    {"type": "hello", "protocol": 2, "api_version": "...", "server_time": "...", "heartbeat_seconds": 5.0,
     "capture": {"active": bool, "session_id": int | null}}
    {"type": "heartbeat", "server_time": "..."}
    {"type": "pong", "server_time": "..."}
    {"type": "capture_state", "session_id": 1, "status": "starting|running|completed|stopped|failed", ...}
    {"type": "stats", "session_id": 1, "ts": 1765000000, "packets": 10, "bytes": 1234, "protocols": {...}, ...}
    {"type": "capture_progress", "session_id": 1, "packets": 1000, "bytes": 123456, "packet_time": 1765000000}
    {"type": "packets", "session_id": 1, "items": [...]}
    {"type": "alert", "id": 1, "severity": "high", "title": "...", ...}
    {"type": "error", "code": "invalid_json" | "unsupported_message" | "binary_not_supported", "message": "..."}

Client → server messages::

    {"type": "ping"}
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.core.config import API_VERSION

log = logging.getLogger("netscope.ws")

router = APIRouter()

WS_PROTOCOL_VERSION = 2


def _now() -> str:
    return datetime.now(UTC).isoformat()


@router.websocket("/ws/live")
async def live(websocket: WebSocket) -> None:
    app_state = websocket.app.state
    settings = app_state.settings

    # Browsers do not apply CORS to WebSockets, so check Origin explicitly to
    # stop other websites from opening a socket to this local API.
    origin = websocket.headers.get("origin")
    if origin is not None and origin not in settings.cors_origins:
        log.warning("rejected websocket from origin %r", origin)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Connection limit (audit P3-3). 1013 = "try again later".
    if app_state.ws_connections >= settings.ws_max_connections:
        log.warning("rejected websocket: %d connections open", app_state.ws_connections)
        await websocket.close(code=1013)
        return

    app_state.ws_connections += 1
    bus = app_state.event_bus
    manager = app_state.capture_manager
    subscription = bus.subscribe()
    try:
        await websocket.accept()
        active = manager.active
        await websocket.send_json(
            {
                "type": "hello",
                "protocol": WS_PROTOCOL_VERSION,
                "api_version": API_VERSION,
                "server_time": _now(),
                "heartbeat_seconds": settings.ws_heartbeat_seconds,
                "capture": {"active": active is not None, "session_id": active.session_id if active else None},
            }
        )

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(settings.ws_heartbeat_seconds)
                await websocket.send_json({"type": "heartbeat", "server_time": _now()})

        async def forward() -> None:
            while True:
                await websocket.send_json(await subscription.get())

        tasks = [asyncio.create_task(heartbeat()), asyncio.create_task(forward())]
        try:
            await _receive_loop(websocket, settings.ws_max_message_bytes)
        finally:
            for t in tasks:
                t.cancel()
            for t in tasks:
                # RuntimeError / WebSocketDisconnect: a send raced with the socket closing.
                with contextlib.suppress(asyncio.CancelledError, WebSocketDisconnect, RuntimeError):
                    await t
    except WebSocketDisconnect:
        pass
    finally:
        subscription.close()
        app_state.ws_connections -= 1


async def _receive_loop(websocket: WebSocket, max_bytes: int) -> None:
    while True:
        # receive() instead of receive_text(): receive_text() raises
        # KeyError('text') on a binary frame (audit P2-2).
        frame = await websocket.receive()
        if frame["type"] == "websocket.disconnect":
            return
        raw = frame.get("text")
        if raw is None:
            await websocket.send_json(
                {"type": "error", "code": "binary_not_supported", "message": "Send JSON text frames only."}
            )
            continue
        if len(raw) > max_bytes:
            await websocket.close(code=status.WS_1009_MESSAGE_TOO_BIG)
            return
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            await websocket.send_json(
                {"type": "error", "code": "invalid_json", "message": "Message is not valid JSON."}
            )
            continue
        if isinstance(message, dict) and message.get("type") == "ping":
            await websocket.send_json({"type": "pong", "server_time": _now()})
        else:
            await websocket.send_json(
                {"type": "error", "code": "unsupported_message", "message": "Supported client messages: ping."}
            )
