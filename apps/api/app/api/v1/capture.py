"""Capture control: interfaces, start/stop, capture-file import, status."""

from __future__ import annotations

import re
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_manager
from app.models import CaptureSession
from app.schemas.api import (
    CaptureStatus,
    InterfaceOut,
    InterfacesResponse,
    LiveCounters,
    SessionOut,
    StartCaptureRequest,
)
from app.services.capture_manager import CaptureError, CaptureManager

router = APIRouter(tags=["capture"])

CAPTURE_MAGICS = {
    bytes.fromhex("d4c3b2a1"),  # pcap, microseconds, little-endian
    bytes.fromhex("a1b2c3d4"),  # pcap, microseconds, big-endian
    bytes.fromhex("4d3cb2a1"),  # pcap, nanoseconds, little-endian
    bytes.fromhex("a1b23c4d"),  # pcap, nanoseconds, big-endian
    bytes.fromhex("0a0d0d0a"),  # pcapng section header
}
UPLOAD_CONTENT_TYPES = {"application/octet-stream", "application/vnd.tcpdump.pcap", "application/x-pcapng"}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ ()-]+")


def _raise(exc: CaptureError) -> None:
    raise HTTPException(status_code=exc.status, detail={"code": exc.code, "message": exc.message}) from exc


@router.get("/interfaces", response_model=InterfacesResponse, summary="Capture interfaces on this machine")
async def interfaces(
    manager: Annotated[CaptureManager, Depends(get_manager)], refresh: bool = False
) -> InterfacesResponse:
    data, reason = await manager.interfaces(refresh=refresh)
    if data is None:
        return InterfacesResponse(available=False, detail=reason, pcap_backend=None, pcap_version=None, interfaces=[])
    return InterfacesResponse(
        available=True,
        detail=None,
        pcap_backend=data.pcap_backend,
        pcap_version=data.pcap_version,
        interfaces=[InterfaceOut.model_validate(i.model_dump()) for i in data.interfaces],
    )


@router.get("/capture/status", response_model=CaptureStatus, summary="Current capture session and live counters")
async def capture_status(request: Request, manager: Annotated[CaptureManager, Depends(get_manager)]) -> CaptureStatus:
    active = manager.active
    session_out: SessionOut | None = None
    if active is not None:
        factory = request.app.state.session_factory

        def load() -> SessionOut | None:
            with factory() as db:
                row = db.get(CaptureSession, active.session_id)
                return SessionOut.model_validate(row) if row else None

        session_out = await run_in_threadpool(load)
    probe = await run_in_threadpool(request.app.state.engine_probe.get)
    caps = probe.info.capabilities if probe.info else None
    live = manager.live_status()
    return CaptureStatus(
        active=active is not None,
        session=session_out,
        live=LiveCounters(**live) if live else None,
        live_capture_available=bool(caps and caps.live_capture),
        live_capture_detail=(caps.live_capture_detail if caps else probe.detail),
        offline_capture_available=bool(caps and caps.offline_capture),
    )


@router.post(
    "/capture/start",
    response_model=SessionOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start a live capture on an interface",
    responses={409: {"description": "A session is already running"}, 503: {"description": "Live capture unavailable"}},
)
async def start_capture(
    body: StartCaptureRequest,
    manager: Annotated[CaptureManager, Depends(get_manager)],
    db: Annotated[Session, Depends(get_db)],
) -> SessionOut:
    try:
        session_id = await manager.start_live(body.interface, body.filter, body.promiscuous, body.duration_seconds)
    except CaptureError as exc:
        _raise(exc)
    return SessionOut.model_validate(await run_in_threadpool(db.get, CaptureSession, session_id))


@router.post("/capture/stop", response_model=SessionOut, summary="Stop the running capture session")
async def stop_capture(
    manager: Annotated[CaptureManager, Depends(get_manager)], db: Annotated[Session, Depends(get_db)]
) -> SessionOut:
    try:
        session_id = await manager.stop()
    except CaptureError as exc:
        _raise(exc)

    def load() -> CaptureSession | None:
        db.expire_all()
        return db.get(CaptureSession, session_id)

    return SessionOut.model_validate(await run_in_threadpool(load))


@router.post(
    "/capture/import",
    response_model=SessionOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Upload a .pcap/.pcapng file and analyze it",
    description="Send the file as the raw request body with Content-Type application/octet-stream. "
    "The file is deleted after analysis; only metadata is kept.",
)
async def import_capture(
    request: Request,
    manager: Annotated[CaptureManager, Depends(get_manager)],
    db: Annotated[Session, Depends(get_db)],
    filename: Annotated[str, Query(min_length=1, max_length=200)] = "capture.pcap",
    filter: Annotated[str | None, Query(max_length=1024)] = None,
) -> SessionOut:
    settings = request.app.state.settings
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type not in UPLOAD_CONTENT_TYPES:
        # Requiring a non-"simple" content type also forces a CORS preflight,
        # so other websites cannot submit uploads (CSRF).
        raise HTTPException(415, detail="Send the capture file as application/octet-stream.")
    if manager.active is not None:
        raise HTTPException(409, detail={"code": "capture_running", "message": "A capture session is already running."})
    if filter is not None and any(ord(c) < 0x20 for c in filter):
        raise HTTPException(422, detail="filter must not contain control characters")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > settings.max_upload_bytes:
        raise HTTPException(
            413, detail=f"File is larger than the {settings.max_upload_bytes // (1024 * 1024)} MiB limit."
        )

    upload_dir = settings.uploads_dir
    upload_dir.mkdir(parents=True, exist_ok=True)
    path = upload_dir / f"{uuid.uuid4().hex}.cap"  # never derived from the client's file name
    size = 0
    head = b""
    try:
        with path.open("wb") as out:
            async for chunk in request.stream():
                if len(head) < 4:
                    head += chunk[: 4 - len(head)]
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise HTTPException(
                        413, detail=f"File is larger than the {settings.max_upload_bytes // (1024 * 1024)} MiB limit."
                    )
                await run_in_threadpool(out.write, chunk)
        if size == 0:
            raise HTTPException(400, detail="The uploaded file is empty.")
        if head not in CAPTURE_MAGICS:
            raise HTTPException(415, detail="Not a .pcap or .pcapng capture file.")
    except BaseException:
        path.unlink(missing_ok=True)
        raise

    display = _SAFE_NAME.sub("_", filename).strip() or "capture.pcap"
    try:
        session_id = await manager.start_file(path, display, filter or None)
    except CaptureError as exc:
        _raise(exc)
    return SessionOut.model_validate(await run_in_threadpool(db.get, CaptureSession, session_id))
