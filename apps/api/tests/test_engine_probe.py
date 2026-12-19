"""Engine probe tests use a tiny fake engine (a Python script wrapped so it is
directly executable) to cover success, bad output, failure and timeout paths
without needing the real C++ build."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.engine_probe import CachedEngineProbe, probe_engine
from tests.conftest import make_fake_engine

VALID = {
    "name": "netscope-engine",
    "version": "0.1.0",
    "ipc_protocol_version": 2,
    "build": {
        "compiler": "clang 20",
        "platform": "windows",
        "architecture": "x86_64",
        "cxx_standard": 202002,
        "build_type": "debug",
    },
    "capabilities": {
        "pcap_backend": "none",
        "pcap_version": None,
        "live_capture": False,
        "live_capture_detail": "Npcap is not installed",
        "offline_capture": True,
    },
}


def test_missing_binary_is_unavailable(tmp_path: Path) -> None:
    result = probe_engine(tmp_path / "missing", timeout=5)
    assert result.status == "unavailable"
    assert result.info is None


def test_valid_engine_output_is_parsed(tmp_path: Path) -> None:
    exe = make_fake_engine(tmp_path, f"import sys; assert sys.argv[1:] == ['--health']; print({json.dumps(VALID)!r})")
    result = probe_engine(exe, timeout=10)
    assert result.status == "ok", result.detail
    assert result.info is not None
    assert result.info.capabilities.pcap_backend == "none"
    assert result.binary == exe.name


@pytest.mark.parametrize(
    "body",
    [
        "print('not json')",
        'print(\'{"name": "something-else"}\')',
        "import sys; sys.exit(3)",
    ],
    ids=["garbage", "wrong-schema", "nonzero-exit"],
)
def test_bad_engine_is_reported_as_error(tmp_path: Path, body: str) -> None:
    result = probe_engine(make_fake_engine(tmp_path, body), timeout=10)
    assert result.status == "error"
    assert result.info is None
    assert result.detail


def test_hanging_engine_times_out(tmp_path: Path) -> None:
    exe = make_fake_engine(tmp_path, "import time; time.sleep(30)")
    result = probe_engine(exe, timeout=1)
    assert result.status == "error"
    assert "timed out" in (result.detail or "")


def test_cached_probe_reuses_result(tmp_path: Path) -> None:
    counter = tmp_path / "count.txt"
    exe = make_fake_engine(
        tmp_path,
        "import pathlib, json\n"
        f"p = pathlib.Path({str(counter)!r})\n"
        "p.write_text(str(int(p.read_text()) + 1) if p.exists() else '1')\n"
        f"print({json.dumps(VALID)!r})\n",
    )
    probe = CachedEngineProbe(exe, timeout=10, ttl=3600)
    assert probe.get().status == "ok"
    assert probe.get().status == "ok"
    assert counter.read_text() == "1"
