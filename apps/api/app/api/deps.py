from __future__ import annotations

from collections.abc import Iterator

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CaptureSession
from app.services.capture_manager import CaptureManager
from app.services.settings_store import SettingsStore


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as db:
        yield db


def get_manager(request: Request) -> CaptureManager:
    return request.app.state.capture_manager


def get_store(request: Request) -> SettingsStore:
    return request.app.state.settings_store


def resolve_session(db: Session, session_id: int | None) -> CaptureSession | None:
    """The requested session, or the most recent one when no id is given."""
    if session_id is not None:
        row = db.get(CaptureSession, session_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Session not found")
        return row
    return db.scalars(select(CaptureSession).order_by(CaptureSession.id.desc()).limit(1)).first()
