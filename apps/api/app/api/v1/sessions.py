from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models import CaptureSession
from app.schemas.api import SessionList, SessionOut
from app.services.retention import delete_orphans, delete_session_data

router = APIRouter(tags=["sessions"])


@router.get("/sessions", response_model=SessionList, summary="Capture sessions, newest first")
def list_sessions(
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    kind: Annotated[str | None, Query(pattern="^(live|file)$")] = None,
) -> SessionList:
    q = select(CaptureSession)
    count = select(func.count()).select_from(CaptureSession)
    if kind:
        q = q.where(CaptureSession.kind == kind)
        count = count.where(CaptureSession.kind == kind)
    rows = db.scalars(q.order_by(CaptureSession.id.desc()).limit(limit).offset(offset)).all()
    return SessionList(items=[SessionOut.model_validate(r) for r in rows], total=db.scalar(count) or 0)


@router.get("/sessions/{session_id}", response_model=SessionOut)
def get_session(session_id: int, db: Annotated[Session, Depends(get_db)]) -> SessionOut:
    row = db.get(CaptureSession, session_id)
    if row is None:
        raise HTTPException(404, detail="Session not found")
    return SessionOut.model_validate(row)


@router.delete(
    "/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a session and all data collected in it",
)
def delete_session(session_id: int, request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    row = db.get(CaptureSession, session_id)
    if row is None:
        raise HTTPException(404, detail="Session not found")
    active = request.app.state.capture_manager.active
    if active is not None and active.session_id == session_id:
        raise HTTPException(409, detail="Stop the session before deleting it.")
    delete_session_data(db, [session_id])
    delete_orphans(db)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
