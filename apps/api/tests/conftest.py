from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

import app.models  # noqa: F401  (registers tables)
from app.core.config import REPO_ROOT, Settings, get_settings
from app.db.base import Base
from app.main import create_app
from app.services.engine_probe import locate_engine

FIXTURES = REPO_ROOT / "tests" / "fixtures" / "pcap"


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Tests must not depend on NETSCOPE_* variables in the developer's shell (audit P3-6)."""
    for name in list(os.environ):
        if name.startswith("NETSCOPE_"):
            monkeypatch.delenv(name)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        # Point at a path that does not exist so tests never depend on whether
        # the developer has built the engine. Engine-present cases use a fake
        # or the real_engine fixture.
        engine_path=tmp_path / "no-engine-here",
        engine_probe_cache_seconds=0,
        ws_heartbeat_seconds=0.5,
        cors_origins=["http://localhost:3000"],
        # Starlette's TestClient sends "Host: testserver".
        allowed_hosts=["testserver", "127.0.0.1", "localhost"],
        uploads_dir=tmp_path / "uploads",
        db_flush_seconds=0.2,
        engine_stop_timeout_seconds=5,
        _env_file=None,
    )


def create_schema(settings: Settings) -> None:
    engine = create_engine(settings.database_url)
    Base.metadata.create_all(engine)
    engine.dispose()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    create_schema(settings)
    with TestClient(create_app(settings)) as c:
        yield c


@pytest.fixture
def make_client(tmp_path: Path) -> Iterator[Callable[..., TestClient]]:
    """Builds a client with settings overrides (e.g. a different engine)."""
    opened: list[TestClient] = []

    def factory(base: Settings, **overrides: Any) -> TestClient:
        s = base.model_copy(update=overrides)
        create_schema(s)
        c = TestClient(create_app(s))
        c.__enter__()
        opened.append(c)
        return c

    yield factory
    for c in opened:
        c.__exit__(None, None, None)


@pytest.fixture
def real_engine() -> Path:
    binary = locate_engine(None)
    if binary is None:
        pytest.skip("netscope-engine not built; run scripts/build-engine.ps1")
    return binary


def make_fake_engine(tmp_path: Path, body: str, name: str = "fake_engine") -> Path:
    """Wraps a Python script so it can be executed directly like the engine."""
    script = tmp_path / f"{name}.py"
    script.write_text(body, encoding="utf-8")
    if sys.platform == "win32":
        launcher = tmp_path / f"{name}.cmd"
        launcher.write_text(f'@"{sys.executable}" -u "{script}" %*\r\n', encoding="ascii")
    else:
        launcher = tmp_path / name
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" -u "{script}" "$@"\n', encoding="ascii")
        launcher.chmod(0o755)
    return launcher


def wait_for_idle(client: TestClient, timeout: float = 60.0) -> dict[str, Any]:
    """Polls until no capture session is running; returns the last status."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = client.get("/api/v1/capture/status").json()
        if not status["active"]:
            return status
        time.sleep(0.1)
    raise AssertionError("capture session did not finish in time")


def import_fixture(client: TestClient, name: str, **params: str) -> dict[str, Any]:
    data = (FIXTURES / name).read_bytes()
    resp = client.post(
        "/api/v1/capture/import",
        params={"filename": name, **params},
        content=data,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 202, resp.text
    return resp.json()
