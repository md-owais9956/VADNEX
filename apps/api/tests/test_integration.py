"""Tests that exercise real artifacts instead of fakes (audit finding P3-8)."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.core.config import API_ROOT
from app.services.engine_probe import locate_engine, probe_engine


def test_alembic_upgrade_head_on_fresh_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "migrated.db"
    monkeypatch.setenv("NETSCOPE_DATABASE_URL", f"sqlite:///{db.as_posix()}")
    monkeypatch.chdir(API_ROOT)

    command.upgrade(Config(str(API_ROOT / "alembic.ini")), "head")

    assert db.is_file()
    tables = set(inspect(create_engine(f"sqlite:///{db.as_posix()}")).get_table_names())
    assert {
        "alembic_version",
        "capture_sessions",
        "packets",
        "traffic_samples",
        "devices",
        "endpoints",
        "alerts",
        "settings",
        "session_endpoints",
        "session_names",
        "session_conversations",
    } <= tables


def test_migrations_match_models(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The migration chain must produce exactly the schema the ORM models describe."""
    from alembic.autogenerate import compare_metadata
    from alembic.runtime.migration import MigrationContext

    import app.models  # noqa: F401
    from app.db.base import Base

    db = tmp_path / "compare.db"
    monkeypatch.setenv("NETSCOPE_DATABASE_URL", f"sqlite:///{db.as_posix()}")
    monkeypatch.chdir(API_ROOT)
    command.upgrade(Config(str(API_ROOT / "alembic.ini")), "head")
    with create_engine(f"sqlite:///{db.as_posix()}").connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], diff


def test_real_engine_binary_satisfies_health_contract() -> None:
    """Runs the C++ engine built by scripts/build-engine.ps1, if present."""
    binary = locate_engine(None)
    if binary is None:
        pytest.skip("netscope-engine not built; run scripts/build-engine.ps1")

    result = probe_engine(binary, timeout=30)

    assert result.status == "ok", result.detail
    assert result.info is not None
    assert result.info.build.cxx_standard >= 202002
    assert result.info.ipc_protocol_version == 2
    caps = result.info.capabilities
    assert caps.offline_capture is True  # built-in reader, no dependency
    # Audit P1-1: live capture is claimed only when the capture library loaded,
    # and an unavailable capability explains itself.
    if caps.live_capture:
        assert caps.pcap_backend != "none"
    else:
        assert caps.pcap_backend == "none"
        assert caps.live_capture_detail
