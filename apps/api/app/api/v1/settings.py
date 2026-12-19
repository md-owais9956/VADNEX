from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool

from app.api.deps import get_store
from app.schemas.settings import RuntimeSettings
from app.services.settings_store import SettingsStore

router = APIRouter(tags=["settings"])


@router.get("/settings", response_model=RuntimeSettings, summary="Runtime settings")
async def get_settings(store: Annotated[SettingsStore, Depends(get_store)]) -> RuntimeSettings:
    return await run_in_threadpool(store.get)


@router.put(
    "/settings",
    response_model=RuntimeSettings,
    summary="Replace runtime settings",
    description="Detection thresholds and packet rates apply to the next capture session.",
)
async def put_settings(body: RuntimeSettings, store: Annotated[SettingsStore, Depends(get_store)]) -> RuntimeSettings:
    return await run_in_threadpool(store.save, body)
