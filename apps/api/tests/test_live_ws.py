from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


def test_hello_then_ping_pong(client: TestClient) -> None:
    with client.websocket_connect("/ws/live", headers={"Origin": "http://localhost:3000"}) as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        assert hello["protocol"] == 2
        assert hello["capture"] == {"active": False, "session_id": None}
        assert hello["heartbeat_seconds"] == 0.5

        ws.send_json({"type": "ping"})
        msg = ws.receive_json()
        # A heartbeat may arrive before the pong.
        while msg["type"] == "heartbeat":
            msg = ws.receive_json()
        assert msg["type"] == "pong"


def test_heartbeat_is_sent(client: TestClient) -> None:
    with client.websocket_connect("/ws/live") as ws:
        assert ws.receive_json()["type"] == "hello"
        assert ws.receive_json()["type"] == "heartbeat"


def test_invalid_and_unsupported_messages_get_errors(client: TestClient) -> None:
    with client.websocket_connect("/ws/live") as ws:
        ws.receive_json()
        ws.send_text("{not json")
        msg = ws.receive_json()
        while msg["type"] == "heartbeat":
            msg = ws.receive_json()
        assert msg == {"type": "error", "code": "invalid_json", "message": "Message is not valid JSON."}

        ws.send_json({"type": "start_capture", "interface": "eth0"})
        msg = ws.receive_json()
        while msg["type"] == "heartbeat":
            msg = ws.receive_json()
        assert msg["code"] == "unsupported_message"


def test_foreign_origin_is_rejected(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect("/ws/live", headers={"Origin": "https://evil.example"}) as ws:
            ws.receive_json()
    assert exc.value.code == 1008
