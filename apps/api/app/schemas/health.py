from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class EngineBuild(BaseModel):
    model_config = ConfigDict(extra="ignore")

    compiler: str = Field(max_length=200)
    platform: str = Field(max_length=50)
    architecture: str = Field(max_length=50)
    cxx_standard: int
    build_type: str = Field(max_length=50)


class EngineCapabilities(BaseModel):
    model_config = ConfigDict(extra="ignore")

    pcap_backend: Literal["npcap", "libpcap", "none"] = Field(
        description="Capture library loaded at runtime by the engine"
    )
    pcap_version: str | None = Field(default=None, max_length=256)
    live_capture: bool
    live_capture_detail: str | None = Field(default=None, max_length=1000, description="Why live capture is off")
    offline_capture: bool


class EngineInfo(BaseModel):
    """Validated output of ``netscope-engine --health``."""

    model_config = ConfigDict(extra="ignore")

    name: Literal["netscope-engine"]
    version: str = Field(max_length=50)
    ipc_protocol_version: int
    build: EngineBuild
    capabilities: EngineCapabilities


class ApiComponent(BaseModel):
    status: Literal["ok"]
    version: str


class DatabaseComponent(BaseModel):
    status: Literal["ok", "error"]
    dialect: str
    detail: str | None = None


class EngineComponent(BaseModel):
    status: Literal["ok", "unavailable", "error"]
    binary: str | None = None
    detail: str | None = None
    info: EngineInfo | None = None


class HealthComponents(BaseModel):
    api: ApiComponent
    database: DatabaseComponent
    engine: EngineComponent


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded", "error"] = Field(
        description="ok: all components healthy. degraded: API and database work but the "
        "engine is unavailable. error: the database is unreachable."
    )
    environment: str
    server_time: datetime
    uptime_seconds: float
    components: HealthComponents
