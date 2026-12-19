from __future__ import annotations

import time
from datetime import UTC, datetime

from fastapi import APIRouter, Request, Response, status
from fastapi.concurrency import run_in_threadpool

from app.core.config import API_VERSION
from app.db.session import check_database
from app.schemas.health import (
    ApiComponent,
    DatabaseComponent,
    EngineComponent,
    HealthComponents,
    HealthResponse,
)

router = APIRouter(tags=["system"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health of the API, database and capture engine",
    responses={503: {"model": HealthResponse, "description": "Database unreachable"}},
)
async def health(request: Request, response: Response) -> HealthResponse:
    state = request.app.state
    db = await run_in_threadpool(check_database, state.db_engine)
    probe = await run_in_threadpool(state.engine_probe.get)

    if not db.ok:
        overall = "error"
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    elif probe.status != "ok":
        overall = "degraded"
    else:
        overall = "ok"

    return HealthResponse(
        status=overall,
        environment=state.settings.environment,
        server_time=datetime.now(UTC),
        uptime_seconds=round(time.monotonic() - state.started_monotonic, 3),
        components=HealthComponents(
            api=ApiComponent(status="ok", version=API_VERSION),
            database=DatabaseComponent(status="ok" if db.ok else "error", dialect=db.dialect, detail=db.detail),
            engine=EngineComponent(status=probe.status, binary=probe.binary, detail=probe.detail, info=probe.info),
        ),
    )
