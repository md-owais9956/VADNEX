"""Security and validation of the Milestone 3-6 endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.config import Settings
from tests.conftest import FIXTURES


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("post", "/api/v1/capture/stop"),
        ("post", "/api/v1/alerts/acknowledge-all"),
        ("put", "/api/v1/settings"),
        ("delete", "/api/v1/sessions/1"),
    ],
)
def test_cross_site_writes_are_rejected(client: TestClient, method: str, path: str) -> None:
    resp = client.request(method, path, headers={"Origin": "https://evil.example"}, json={})
    assert resp.status_code == 403
    assert resp.json() == {"detail": "Cross-site request rejected."}


def test_same_origin_and_non_browser_writes_pass(client: TestClient) -> None:
    ok = client.post("/api/v1/alerts/acknowledge-all", headers={"Origin": "http://localhost:3000"})
    assert ok.status_code == 200
    assert client.post("/api/v1/alerts/acknowledge-all").status_code == 200  # no Origin: curl, scripts


def test_reads_from_other_origins_are_not_blocked_but_not_shared(client: TestClient) -> None:
    resp = client.get("/api/v1/alerts", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 200
    assert "access-control-allow-origin" not in resp.headers  # the browser hides the body


def test_import_requires_binary_content_type(client: TestClient) -> None:
    data = (FIXTURES / "mixed.pcap").read_bytes()
    for ctype in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"):
        resp = client.post("/api/v1/capture/import", content=data, headers={"Content-Type": ctype})
        assert resp.status_code == 415, ctype


def test_import_rejects_non_capture_and_empty_files(client: TestClient, settings: Settings) -> None:
    headers = {"Content-Type": "application/octet-stream"}
    resp = client.post("/api/v1/capture/import", content=b"MZ\x90\x00 this is an exe", headers=headers)
    assert resp.status_code == 415
    assert client.post("/api/v1/capture/import", content=b"", headers=headers).status_code == 400
    # Rejected uploads leave nothing behind.
    assert not settings.uploads_dir.exists() or list(settings.uploads_dir.iterdir()) == []


def test_import_size_limit(settings: Settings, make_client) -> None:
    c = make_client(settings, max_upload_bytes=1024)
    resp = c.post(
        "/api/v1/capture/import",
        content=(FIXTURES / "mixed.pcap").read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 413
    # Rejected from Content-Length before anything is written.
    assert not settings.uploads_dir.exists() or list(settings.uploads_dir.iterdir()) == []


def test_import_without_engine_is_503_and_cleans_up(client: TestClient, settings: Settings) -> None:
    resp = client.post(
        "/api/v1/capture/import",
        params={"filename": "../../etc/passwd.pcap"},
        content=(FIXTURES / "mixed.pcap").read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 503
    assert resp.json()["detail"]["code"] == "engine_unavailable"
    assert not settings.uploads_dir.exists() or list(settings.uploads_dir.iterdir()) == []


def test_websocket_connection_limit(settings: Settings, make_client) -> None:
    c = make_client(settings, ws_max_connections=2)
    with c.websocket_connect("/ws/live") as a, c.websocket_connect("/ws/live") as b:
        assert a.receive_json()["type"] == "hello"
        assert b.receive_json()["type"] == "hello"
        with pytest.raises(WebSocketDisconnect) as exc:
            with c.websocket_connect("/ws/live") as third:
                third.receive_json()
        assert exc.value.code == 1013
    # Slots are released when clients leave.
    with c.websocket_connect("/ws/live") as again:
        assert again.receive_json()["type"] == "hello"


def test_settings_roundtrip_and_validation(client: TestClient) -> None:
    current = client.get("/api/v1/settings").json()
    assert current["packet_rate_live"] == 200
    assert current["detection"]["port_scan_ports"] == 50

    current["retention_packet_hours"] = 48
    current["detection"]["port_scan_ports"] = 100
    saved = client.put("/api/v1/settings", json=current)
    assert saved.status_code == 200
    assert client.get("/api/v1/settings").json()["detection"]["port_scan_ports"] == 100

    bad = {**current, "retention_packet_hours": 0}
    assert client.put("/api/v1/settings", json=bad).status_code == 422
    unknown = {**current, "surprise": True}
    assert client.put("/api/v1/settings", json=unknown).status_code == 422
    too_sensitive = {**current, "detection": {**current["detection"], "port_scan_ports": 1}}
    assert client.put("/api/v1/settings", json=too_sensitive).status_code == 422


def test_empty_database_endpoints(client: TestClient) -> None:
    assert client.get("/api/v1/sessions").json() == {"items": [], "total": 0}
    assert client.get("/api/v1/packets").json()["items"] == []
    assert client.get("/api/v1/traffic/summary").json()["session"] is None
    assert client.get("/api/v1/traffic/history").json()["points"] == []
    assert client.get("/api/v1/protocols").json()["application"] == []
    assert client.get("/api/v1/devices").json()["total"] == 0
    assert client.get("/api/v1/endpoints").json()["total"] == 0
    assert client.get("/api/v1/alerts").json()["open_by_severity"] == {"high": 0, "medium": 0, "low": 0, "info": 0}
    assert client.get("/api/v1/sessions/999").status_code == 404
    assert client.get("/api/v1/packets/999").status_code == 404
    assert client.get("/api/v1/reports/sessions/999").status_code == 404
    assert client.get("/api/v1/packets", params={"session_id": 999}).status_code == 404
    status = client.get("/api/v1/capture/status").json()
    assert status["active"] is False
    assert status["live_capture_available"] is False
    interfaces = client.get("/api/v1/interfaces").json()
    assert interfaces["available"] is False and "not found" in interfaces["detail"]


def test_like_wildcards_in_search_are_literal(client: TestClient) -> None:
    # '%' and '_' must not act as SQL wildcards (and must not error).
    assert client.get("/api/v1/devices", params={"q": "%"}).json()["total"] == 0
    assert client.get("/api/v1/endpoints", params={"q": "_"}).json()["total"] == 0


def test_openapi_documents_every_area(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    for p in (
        "/api/v1/interfaces",
        "/api/v1/capture/start",
        "/api/v1/capture/import",
        "/api/v1/packets",
        "/api/v1/traffic/history",
        "/api/v1/devices",
        "/api/v1/endpoints",
        "/api/v1/alerts/{alert_id}/acknowledge",
        "/api/v1/reports/sessions/{session_id}",
        "/api/v1/settings",
    ):
        assert p in paths, p
