"""Capture session lifecycle (Milestone 3).

One session at a time: a live capture on an interface, or the analysis of an
uploaded capture file. The manager starts the engine as a child process,
feeds its events to a SessionIngestor, flushes to the database in batches and
records how the session ended.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anyio import to_thread
from pydantic import ValidationError
from sqlalchemy import update
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.models import CaptureSession
from app.schemas.engine_events import (
    ByeEvent,
    ErrorEvent,
    HelloEvent,
    InterfaceList,
    PacketsEvent,
    PongEvent,
    StatsEvent,
    engine_event_adapter,
)
from app.services.bus import EventBus
from app.services.engine_probe import locate_engine
from app.services.engine_process import EngineProcess, run_engine_json
from app.services.ingest import SessionIngestor, device_baseline_exists
from app.services.settings_store import SettingsStore

log = logging.getLogger("netscope.capture")

INTERFACE_CACHE_SECONDS = 10.0


class CaptureError(Exception):
    """A request that cannot be fulfilled; `status` maps to an HTTP code."""

    def __init__(self, message: str, status: int = 400, code: str = "invalid_request") -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code


@dataclass
class ActiveCapture:
    session_id: int
    kind: str
    source: str
    process: EngineProcess
    ingestor: SessionIngestor
    task: asyncio.Task[None] | None = None
    upload_path: Path | None = None
    stop_requested: bool = False
    started_monotonic: float = 0.0


class CaptureManager:
    def __init__(
        self,
        settings: Settings,
        factory: sessionmaker[Session],
        bus: EventBus,
        settings_store: SettingsStore,
    ) -> None:
        self._settings = settings
        self._factory = factory
        self._bus = bus
        self._store = settings_store
        self._active: ActiveCapture | None = None
        self._lock = asyncio.Lock()
        self._iface_cache: tuple[float, InterfaceList | None, str | None] | None = None

    # ------------------------------------------------------------------ queries

    @property
    def active(self) -> ActiveCapture | None:
        return self._active

    def engine_path(self) -> Path:
        path = locate_engine(self._settings.engine_path)
        if path is None:
            raise CaptureError(
                "Capture engine not found. Build it with scripts/build-engine.ps1 or set NETSCOPE_ENGINE_PATH.",
                503,
                "engine_unavailable",
            )
        return path

    async def interfaces(self, refresh: bool = False) -> tuple[InterfaceList | None, str | None]:
        """Returns (interface list, None) or (None, reason live capture is unavailable)."""
        now = time.monotonic()
        if not refresh and self._iface_cache and now - self._iface_cache[0] < INTERFACE_CACHE_SECONDS:
            return self._iface_cache[1], self._iface_cache[2]
        try:
            engine = self.engine_path()
        except CaptureError as exc:
            return None, exc.message

        def run() -> tuple[InterfaceList | None, str | None]:
            try:
                code, out = run_engine_json([engine, "--list-interfaces"], timeout=15)
            except (OSError, TimeoutError) as exc:
                return None, f"Could not run the engine: {exc}"
            try:
                data = json.loads(out)
            except (json.JSONDecodeError, UnicodeDecodeError):
                return None, f"Engine returned invalid interface data (exit code {code})."
            if code != 0 or "error" in data:
                message = data.get("error", {}).get("message") if isinstance(data, dict) else None
                return None, str(message or f"Engine exited with code {code}.")[:1000]
            try:
                return InterfaceList.model_validate(data), None
            except ValidationError:
                return None, "Engine returned invalid interface data."

        result = await to_thread.run_sync(run)
        self._iface_cache = (now, *result)
        return result

    # ------------------------------------------------------------------ control

    async def start_live(
        self, interface: str, capture_filter: str | None, promiscuous: bool, duration_seconds: int | None
    ) -> int:
        ifaces, reason = await self.interfaces(refresh=True)
        if ifaces is None:
            raise CaptureError(f"Live capture is unavailable: {reason}", 503, "capture_unavailable")
        match = next((i for i in ifaces.interfaces if i.name == interface), None)
        if match is None:
            raise CaptureError("Unknown interface. Pick one from GET /api/v1/interfaces.", 400, "unknown_interface")
        runtime = self._store.get()
        args = ["--capture", interface, "--packet-rate", str(runtime.packet_rate_live)]
        if capture_filter:
            args += ["--filter", capture_filter]
        if promiscuous:
            args.append("--promisc")
        if duration_seconds:
            args += ["--duration", str(duration_seconds)]
        return await self._start("live", interface, match.description or None, capture_filter, args, upload_path=None)

    async def start_file(self, path: Path, display_name: str, capture_filter: str | None) -> int:
        runtime = self._store.get()
        args = ["--read", str(path), "--packet-rate", str(runtime.packet_rate_file)]
        if capture_filter:
            args += ["--filter", capture_filter]
        try:
            return await self._start("file", display_name, None, capture_filter, args, upload_path=path)
        except BaseException:
            await to_thread.run_sync(lambda: path.unlink(missing_ok=True))
            raise

    async def _start(
        self,
        kind: str,
        source: str,
        label: str | None,
        capture_filter: str | None,
        args: list[str],
        upload_path: Path | None,
    ) -> int:
        async with self._lock:
            if self._active is not None:
                raise CaptureError("A capture session is already running. Stop it first.", 409, "capture_running")
            engine = self.engine_path()
            runtime = self._store.get()

            def create_row() -> tuple[int, bool]:
                with self._factory() as db:
                    baseline = device_baseline_exists(db)
                    row = CaptureSession(
                        kind=kind,
                        source=source[:512],
                        source_label=(label or "")[:512] or None,
                        filter=capture_filter,
                        status="starting",
                        started_at=datetime.now(UTC),
                    )
                    db.add(row)
                    db.commit()
                    return row.id, baseline

            session_id, baseline = await to_thread.run_sync(create_row)
            loop = asyncio.get_running_loop()
            process = EngineProcess([str(engine), *args], loop)
            ingestor = SessionIngestor(
                session_id,
                kind,
                runtime,
                self._factory,
                self._bus,
                self._settings.ws_packets_per_second,
                baseline,
            )
            active = ActiveCapture(
                session_id,
                kind,
                source,
                process,
                ingestor,
                upload_path=upload_path,
                started_monotonic=time.monotonic(),
            )
            try:
                process.start()
            except OSError as exc:
                await self._finish_row(session_id, "failed", None, f"Could not start the engine: {exc.strerror}")
                raise CaptureError(f"Could not start the engine: {exc.strerror}", 500, "engine_failed") from exc
            self._active = active
            active.task = asyncio.create_task(self._consume(active), name=f"capture-{session_id}")
            self._bus.publish(
                {
                    "type": "capture_state",
                    "session_id": session_id,
                    "status": "starting",
                    "kind": kind,
                    "source": source,
                }
            )
            log.info("capture session %s started (%s %s)", session_id, kind, source)
            return session_id

    async def stop(self) -> int:
        active = self._active
        if active is None:
            raise CaptureError("No capture session is running.", 409, "no_capture")
        active.stop_requested = True
        active.process.request_stop()
        if active.task is not None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(active.task), timeout=self._settings.engine_stop_timeout_seconds * 3
                )
            except TimeoutError:
                log.warning("capture session %s did not end in time; terminating engine", active.session_id)
                await to_thread.run_sync(active.process.terminate, self._settings.engine_stop_timeout_seconds)
                with contextlib.suppress(TimeoutError, asyncio.CancelledError):
                    await asyncio.wait_for(asyncio.shield(active.task), timeout=10)
        return active.session_id

    async def shutdown(self) -> None:
        if self._active is not None:
            with contextlib.suppress(CaptureError):
                await self.stop()

    # ------------------------------------------------------------------ consumer

    async def _consume(self, active: ActiveCapture) -> None:
        ing = active.ingestor
        proc = active.process
        flush_every = self._settings.db_flush_seconds
        flush_rows = self._settings.db_flush_rows
        try:
            while True:
                try:
                    line = await asyncio.wait_for(proc.lines.get(), timeout=flush_every)
                except TimeoutError:
                    line = None
                if line == b"":
                    break  # engine stdout closed
                if line is not None:
                    self._dispatch(ing, line)
                if ing.pending_rows >= flush_rows or time.monotonic() - ing.last_flush >= flush_every:
                    await self._flush(ing)
        except asyncio.CancelledError:
            proc.terminate(self._settings.engine_stop_timeout_seconds)
            raise
        except Exception:
            log.exception("capture session %s: consumer failed", active.session_id)
            ing.handle_error("Internal error while processing engine output; see the API log.")
            await to_thread.run_sync(proc.terminate, self._settings.engine_stop_timeout_seconds)
        finally:
            code = await to_thread.run_sync(proc.wait, self._settings.engine_stop_timeout_seconds)
            if code is None:
                code = await to_thread.run_sync(proc.terminate, self._settings.engine_stop_timeout_seconds)
            await self._finalize(active, code)

    def _dispatch(self, ing: SessionIngestor, line: bytes) -> None:
        try:
            event = engine_event_adapter.validate_json(line)
        except ValidationError as exc:
            ing.invalid_events += 1
            if ing.invalid_events <= 5:
                log.warning("invalid engine event ignored: %s", exc.errors(include_url=False)[:2])
            return
        if isinstance(event, StatsEvent):
            ing.handle_stats(event)
        elif isinstance(event, PacketsEvent):
            ing.handle_packets(event)
        elif isinstance(event, HelloEvent):
            ing.handle_hello(event)
            self._mark_running(ing.session_id)
        elif isinstance(event, ByeEvent):
            ing.handle_bye(event)
        elif isinstance(event, ErrorEvent):
            ing.handle_error(event.message)
        elif isinstance(event, PongEvent):
            pass

    def _mark_running(self, session_id: int) -> None:
        def run() -> None:
            with self._factory() as db:
                db.execute(
                    update(CaptureSession)
                    .where(CaptureSession.id == session_id, CaptureSession.status == "starting")
                    .values(status="running")
                )
                db.commit()

        # Fire-and-forget is fine: the final status is written by _finalize.
        asyncio.get_running_loop().run_in_executor(None, run)

    async def _flush(self, ing: SessionIngestor, final: bool = False) -> None:
        batch = ing.take_batch(final=final)
        try:
            alerts = await to_thread.run_sync(ing.write_batch, batch)
        except Exception:
            log.exception("database write failed for session %s; batch dropped", ing.session_id)
            return
        for alert in alerts:
            self._bus.publish({"type": "alert", **alert})

    async def _finalize(self, active: ActiveCapture, exit_code: int | None) -> None:
        ing = active.ingestor
        await self._flush(ing, final=True)
        bye = ing.bye
        if bye is None:
            status = "failed"
            reason = "engine_exit"
            error = (
                ing.engine_error
                or (
                    f"The engine exited unexpectedly (code {exit_code}). "
                    + (" ".join(active.process.stderr_tail[-3:]) if active.process.stderr_tail else "")
                ).strip()
            )
        elif bye.reason == "error":
            status, reason, error = "failed", "error", ing.engine_error or "The engine reported an error."
        elif active.kind == "file" and bye.reason == "end_of_input":
            status, reason, error = "completed", bye.reason, None
        else:
            status, reason, error = ("stopped" if active.stop_requested else "completed"), bye.reason, None
        await self._finish_row(active.session_id, status, reason, error)
        if active.upload_path is not None:
            with contextlib.suppress(OSError):
                active.upload_path.unlink(missing_ok=True)
        self._active = None
        self._bus.publish(
            {
                "type": "capture_state",
                "session_id": active.session_id,
                "status": status,
                "kind": active.kind,
                "source": active.source,
                "error": error,
            }
        )
        log.info("capture session %s ended: %s (%s)", active.session_id, status, reason)

    async def _finish_row(self, session_id: int, status: str, reason: str | None, error: str | None) -> None:
        def run() -> None:
            with self._factory() as db:
                row = db.get(CaptureSession, session_id)
                if row is not None:
                    row.status = status
                    row.end_reason = reason
                    row.error = error
                    row.ended_at = datetime.now(UTC)
                    db.commit()

        await to_thread.run_sync(run)

    def live_status(self) -> dict[str, Any] | None:
        a = self._active
        if a is None:
            return None
        t = a.ingestor.totals
        return {
            "session_id": a.session_id,
            "kind": a.kind,
            "source": a.source,
            "elapsed_seconds": round(time.monotonic() - a.started_monotonic, 1),
            "packets": t.packets,
            "bytes": t.bytes,
            "dropped_kernel": t.dropped_kernel,
            "dropped_queue": t.dropped_queue,
            "packets_stored": t.packets_stored,
            "last_window_packets": t.last_window_packets,
            "last_window_bytes": t.last_window_bytes,
            "stop_requested": a.stop_requested,
        }


def recover_interrupted_sessions(factory: sessionmaker[Session]) -> int:
    """Marks sessions left running by a crashed or killed API as failed."""
    with factory() as db:
        result = db.execute(
            update(CaptureSession)
            .where(CaptureSession.status.in_(("starting", "running")))
            .values(
                status="failed",
                end_reason="api_restart",
                error="The API stopped while this session was running.",
                ended_at=datetime.now(UTC),
            )
        )
        db.commit()
        return result.rowcount or 0
