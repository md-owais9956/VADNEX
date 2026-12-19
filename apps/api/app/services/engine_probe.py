"""Locates the netscope-engine binary and asks it for build/capability info.

The engine is executed with an argument vector (never through a shell), with a
timeout, and its output is validated before use.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from app.core.config import REPO_ROOT
from app.schemas.health import EngineInfo

log = logging.getLogger("netscope.engine")

_EXE = "netscope-engine.exe" if sys.platform == "win32" else "netscope-engine"

# Default CMake preset output locations, most specific first.
DEFAULT_SEARCH_PATHS: tuple[Path, ...] = tuple(
    REPO_ROOT / "engine" / "build" / rel / _EXE
    for rel in (
        "windows-msvc/Release",
        "windows-msvc/Debug",
        "windows-zig-release",
        "windows-zig",
        "linux",
        "linux-asan",
    )
)

_MAX_OUTPUT_BYTES = 64 * 1024


@dataclass(frozen=True)
class EngineProbeResult:
    status: Literal["ok", "unavailable", "error"]
    binary: str | None = None
    detail: str | None = None
    info: EngineInfo | None = None


def locate_engine(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for candidate in DEFAULT_SEARCH_PATHS:
        if candidate.is_file():
            return candidate
    return None


def probe_engine(explicit: Path | None, timeout: float) -> EngineProbeResult:
    """Run ``netscope-engine --health``. Never raises."""
    path = locate_engine(explicit)
    if path is None:
        where = str(explicit) if explicit is not None else "default engine/build directories"
        log.info("engine binary not found (searched %s)", where)
        return EngineProbeResult(
            status="unavailable",
            detail="Engine binary not found. Build it with scripts/build-engine.ps1 or set NETSCOPE_ENGINE_PATH.",
        )

    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [str(path), "--health"],
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        log.warning("engine --health timed out after %.1fs (%s)", timeout, path)
        return EngineProbeResult(status="error", binary=path.name, detail="Engine health check timed out.")
    except OSError as exc:
        log.warning("could not execute engine %s: %s", path, exc)
        return EngineProbeResult(status="error", binary=path.name, detail=f"Could not start engine: {exc.strerror}")

    if completed.returncode != 0:
        log.warning("engine --health exited with %s: %s", completed.returncode, completed.stderr[:500])
        return EngineProbeResult(
            status="error", binary=path.name, detail=f"Engine exited with code {completed.returncode}."
        )

    raw = completed.stdout[:_MAX_OUTPUT_BYTES]
    try:
        info = EngineInfo.model_validate(json.loads(raw))
    except (json.JSONDecodeError, UnicodeDecodeError, ValidationError) as exc:
        log.warning("engine --health returned invalid output: %s", exc)
        return EngineProbeResult(status="error", binary=path.name, detail="Engine returned invalid health data.")

    log.debug("engine probe ok: %s %s", path, info.version)
    return EngineProbeResult(status="ok", binary=path.name, info=info)


class CachedEngineProbe:
    """Caches probe results so health polling does not spawn a process per request."""

    def __init__(self, explicit: Path | None, timeout: float, ttl: float) -> None:
        self._explicit = explicit
        self._timeout = timeout
        self._ttl = ttl
        self._lock = threading.Lock()
        self._result: EngineProbeResult | None = None
        self._at = 0.0

    def get(self) -> EngineProbeResult:
        with self._lock:
            now = time.monotonic()
            if self._result is None or now - self._at >= self._ttl:
                self._result = probe_engine(self._explicit, self._timeout)
                self._at = now
            return self._result
