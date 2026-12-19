"""NetScope API application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from anyio import to_thread
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import API_VERSION, Settings, get_settings
from app.core.logging import configure_logging
from app.db.session import create_db_engine, create_session_factory
from app.services.bus import EventBus
from app.services.capture_manager import CaptureManager, recover_interrupted_sessions
from app.services.engine_probe import CachedEngineProbe
from app.services.retention import apply_retention
from app.services.settings_store import SettingsStore
from app.websocket.live import router as ws_router

log = logging.getLogger("netscope.api")

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


async def _retention_loop(app: FastAPI, interval: float) -> None:
    while True:
        try:
            await to_thread.run_sync(apply_retention, app.state.session_factory, app.state.settings_store.get())
        except Exception:
            log.exception("retention job failed")
        await asyncio.sleep(interval)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.started_monotonic = time.monotonic()
        app.state.db_engine = create_db_engine(settings.database_url)
        app.state.session_factory = create_session_factory(app.state.db_engine)
        app.state.engine_probe = CachedEngineProbe(
            settings.engine_path,
            timeout=settings.engine_probe_timeout_seconds,
            ttl=settings.engine_probe_cache_seconds,
        )
        app.state.event_bus = EventBus()
        app.state.ws_connections = 0
        app.state.settings_store = SettingsStore(app.state.session_factory)
        app.state.capture_manager = CaptureManager(
            settings, app.state.session_factory, app.state.event_bus, app.state.settings_store
        )
        retention_task: asyncio.Task[None] | None = None
        try:
            recovered = await to_thread.run_sync(recover_interrupted_sessions, app.state.session_factory)
            if recovered:
                log.warning("marked %d interrupted capture session(s) as failed", recovered)
            retention_task = asyncio.create_task(_retention_loop(app, settings.retention_interval_seconds))
        except Exception:
            # The schema may be missing (migrations not applied). Health
            # reports the database state; capture endpoints will fail loudly.
            log.exception("startup database tasks failed; did you run 'alembic upgrade head'?")
        log.info("NetScope API %s starting (%s)", API_VERSION, settings.environment)
        try:
            yield
        finally:
            await app.state.capture_manager.shutdown()
            if retention_task is not None:
                retention_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await retention_task
            app.state.db_engine.dispose()
            log.info("NetScope API stopped")

    app = FastAPI(
        title="NetScope API",
        version=API_VERSION,
        description="Network intelligence and monitoring platform. Understand Your Network. See Every Connection.",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def reject_cross_site_writes(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # CORS stops other websites from READING responses, but a "simple"
        # cross-site POST (form, text/plain) is still delivered. Browsers send
        # Origin on such requests, so state-changing requests from an origin
        # that is not the dashboard are refused (CSRF). Non-browser clients
        # (curl, scripts on this machine) send no Origin and are unaffected.
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None and origin not in settings.cors_origins:
                return JSONResponse({"detail": "Cross-site request rejected."}, status_code=403)
        return await call_next(request)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
        allow_headers=["Content-Type"],
    )
    # Added last so it runs first: reject unexpected Host headers (DNS
    # rebinding) before anything else sees the request, HTTP and WebSocket.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    app.include_router(api_router)
    app.include_router(ws_router)
    return app
