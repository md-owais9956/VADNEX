from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import API_VERSION, Settings
from app.main import create_app


def test_health_reports_degraded_when_engine_missing(client: TestClient) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["environment"] == "test"
    assert body["components"]["api"] == {"status": "ok", "version": API_VERSION}
    assert body["components"]["database"]["status"] == "ok"
    assert body["components"]["database"]["dialect"] == "sqlite"
    engine = body["components"]["engine"]
    assert engine["status"] == "unavailable"
    assert engine["info"] is None
    assert "NETSCOPE_ENGINE_PATH" in engine["detail"]


def test_health_does_not_leak_filesystem_paths(client: TestClient, settings: Settings) -> None:
    text = client.get("/api/v1/health").text
    assert str(settings.engine_path) not in text
    assert "test.db" not in text


def test_health_returns_503_when_database_unreachable(settings: Settings, tmp_path) -> None:
    # A directory cannot be opened as a SQLite database file.
    bad_dir = tmp_path / "db-is-a-directory"
    bad_dir.mkdir()
    broken = settings.model_copy(update={"database_url": f"sqlite:///{bad_dir.as_posix()}"})
    with TestClient(create_app(broken)) as c:
        resp = c.get("/api/v1/health")
    assert resp.status_code == 503
    assert resp.json()["status"] == "error"
    assert resp.json()["components"]["database"]["status"] == "error"


def test_cors_allows_configured_origin_only(client: TestClient) -> None:
    ok = client.get("/api/v1/health", headers={"Origin": "http://localhost:3000"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    evil = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers


def test_unknown_route_is_404(client: TestClient) -> None:
    assert client.get("/api/v1/does-not-exist").status_code == 404


def test_openapi_documents_health(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert "/api/v1/health" in spec["paths"]
