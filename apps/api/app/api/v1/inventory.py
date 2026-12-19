"""Devices (passive discovery) and endpoints (Milestone 5)."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models import Device, Endpoint
from app.schemas.api import DeviceList, DeviceOut, EndpointList, EndpointOut

router = APIRouter(tags=["inventory"])

Search = Annotated[str | None, Query(max_length=200)]


def _like(text: str) -> str:
    return "%" + text.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("/devices", response_model=DeviceList, summary="Devices discovered passively on the local network")
def list_devices(
    db: Annotated[Session, Depends(get_db)],
    q: Search = None,
    sort: Literal["last_seen", "first_seen", "packets", "hostname", "ip"] = "last_seen",
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DeviceList:
    stmt = select(Device)
    count = select(func.count()).select_from(Device)
    if q:
        cond = or_(
            Device.mac.ilike(_like(q), escape="\\"),
            Device.hostname.ilike(_like(q), escape="\\"),
            Device.ipv4.ilike(_like(q), escape="\\"),
            Device.ipv6.ilike(_like(q), escape="\\"),
        )
        stmt = stmt.where(cond)
        count = count.where(cond)
    order = {
        "last_seen": Device.last_seen.desc(),
        "first_seen": Device.first_seen.desc(),
        "packets": Device.packets.desc(),
        "hostname": Device.hostname.asc(),
        "ip": Device.ipv4.asc(),
    }[sort]
    rows = db.scalars(stmt.order_by(order, Device.id).limit(limit).offset(offset)).all()
    return DeviceList(items=[DeviceOut.model_validate(r) for r in rows], total=db.scalar(count) or 0)


@router.get("/devices/{device_id}", response_model=DeviceOut)
def get_device(device_id: int, db: Annotated[Session, Depends(get_db)]) -> DeviceOut:
    row = db.get(Device, device_id)
    if row is None:
        raise HTTPException(404, detail="Device not found")
    return DeviceOut.model_validate(row)


@router.get("/endpoints", response_model=EndpointList, summary="IP endpoints seen in traffic, across sessions")
def list_endpoints(
    db: Annotated[Session, Depends(get_db)],
    q: Search = None,
    scope: Literal["all", "local", "remote"] = "all",
    sort: Literal["bytes", "packets", "last_seen", "first_seen", "ip"] = "bytes",
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EndpointList:
    stmt = select(Endpoint)
    count = select(func.count()).select_from(Endpoint)
    conds = []
    if q:
        conds.append(
            or_(
                Endpoint.ip.ilike(_like(q), escape="\\"),
                Endpoint.hostname.ilike(_like(q), escape="\\"),
                Endpoint.mac.ilike(_like(q), escape="\\"),
            )
        )
    if scope != "all":
        conds.append(Endpoint.is_local.is_(scope == "local"))
    for c in conds:
        stmt = stmt.where(c)
        count = count.where(c)
    order = {
        "bytes": (Endpoint.bytes_in + Endpoint.bytes_out).desc(),
        "packets": (Endpoint.packets_in + Endpoint.packets_out).desc(),
        "last_seen": Endpoint.last_seen.desc(),
        "first_seen": Endpoint.first_seen.desc(),
        "ip": Endpoint.ip.asc(),
    }[sort]
    rows = db.scalars(stmt.order_by(order, Endpoint.id).limit(limit).offset(offset)).all()
    return EndpointList(items=[EndpointOut.model_validate(r) for r in rows], total=db.scalar(count) or 0)
