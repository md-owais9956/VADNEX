"""Regression tests for audit findings P2-2 (binary frames) and P2-3 (DNS rebinding)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.websockets import WebSocketDisconnect

from app.core.config import Settings


def test_unknown_host_header_is_rejected(client: TestClient) -> None:
    resp = client.get("/api/v1/health", headers={"Host": "attacker.example:8000"})
    assert resp.status_code == 400


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:8000", "testserver"])
def test_allowed_host_headers_pass(client: TestClient, host: str) -> None:
    assert client.get("/api/v1/health", headers={"Host": host}).status_code == 200


def test_unknown_host_cannot_open_websocket(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/live", headers={"Host": "attacker.example"}) as ws:
            ws.receive_json()


@pytest.mark.parametrize("hosts", [["*"], ["*.example.com"], []])
def test_wildcard_or_empty_allowed_hosts_rejected(hosts: list[str]) -> None:
    with pytest.raises(ValidationError):
        Settings(allowed_hosts=hosts, _env_file=None)


def test_binary_frame_gets_error_and_connection_survives(client: TestClient) -> None:
    with client.websocket_connect("/ws/live") as ws:
        assert ws.receive_json()["type"] == "hello"
        ws.send_bytes(b"\x00\x01binary")
        msg = ws.receive_json()
        while msg["type"] == "heartbeat":
            msg = ws.receive_json()
        assert msg["code"] == "binary_not_supported"

        # The connection is still usable afterwards.
        ws.send_json({"type": "ping"})
        msg = ws.receive_json()
        while msg["type"] == "heartbeat":
            msg = ws.receive_json()
        assert msg["type"] == "pong"
