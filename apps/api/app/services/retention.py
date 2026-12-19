"""Retention (architecture.md §3.5, docs/security.md).

* Packet metadata is deleted `retention_packet_hours` after its session
  started; the session keeps its statistics.
* Whole sessions (statistics, top tables, alerts) are deleted
  `retention_session_days` after they started.
* Devices and endpoints are deleted once the last session that saw them is
  deleted.

Retention is based on when data was collected (session start), not on packet
timestamps, so an imported capture file from last year is not deleted the
moment it is analyzed.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.models import (
    Alert,
    CaptureSession,
    Device,
    Endpoint,
    PacketRecord,
    SessionConversation,
    SessionEndpoint,
    SessionName,
    TrafficSample,
)
from app.schemas.settings import RuntimeSettings

log = logging.getLogger("netscope.retention")

FINISHED = ("completed", "stopped", "failed")


@dataclass
class RetentionResult:
    packets_deleted: int = 0
    sessions_deleted: int = 0
    devices_deleted: int = 0
    endpoints_deleted: int = 0


def delete_session_data(db: Session, session_ids: list[int]) -> None:
    """Deletes sessions and everything that belongs to them (no reliance on
    database-level cascades, which SQLite only honours with foreign_keys=ON)."""
    if not session_ids:
        return
    for model in (PacketRecord, TrafficSample, SessionEndpoint, SessionName, SessionConversation, Alert):
        db.execute(delete(model).where(model.session_id.in_(session_ids)))
    db.execute(delete(CaptureSession).where(CaptureSession.id.in_(session_ids)))


def delete_orphans(db: Session) -> tuple[int, int]:
    """Deletes devices and endpoints whose last session no longer exists."""
    alive = select(CaptureSession.id)
    devices = db.execute(
        delete(Device).where(Device.last_session_id.is_not(None), Device.last_session_id.not_in(alive))
    ).rowcount
    endpoints = db.execute(
        delete(Endpoint).where(Endpoint.last_session_id.is_not(None), Endpoint.last_session_id.not_in(alive))
    ).rowcount
    return devices or 0, endpoints or 0


def apply_retention(
    factory: sessionmaker[Session], runtime: RuntimeSettings, now: datetime | None = None
) -> RetentionResult:
    now = now or datetime.now(UTC)
    result = RetentionResult()
    packet_cutoff = now - timedelta(hours=runtime.retention_packet_hours)
    session_cutoff = now - timedelta(days=runtime.retention_session_days)
    with factory() as db:
        old_sessions = list(
            db.scalars(
                select(CaptureSession.id).where(
                    CaptureSession.started_at < session_cutoff, CaptureSession.status.in_(FINISHED)
                )
            )
        )
        delete_session_data(db, old_sessions)
        result.sessions_deleted = len(old_sessions)

        purge = list(
            db.scalars(
                select(CaptureSession.id).where(
                    CaptureSession.started_at < packet_cutoff,
                    CaptureSession.status.in_(FINISHED),
                    CaptureSession.packets_purged.is_(False),
                )
            )
        )
        if purge:
            res = db.execute(delete(PacketRecord).where(PacketRecord.session_id.in_(purge)))
            result.packets_deleted = res.rowcount or 0
            db.execute(update(CaptureSession).where(CaptureSession.id.in_(purge)).values(packets_purged=True))

        result.devices_deleted, result.endpoints_deleted = delete_orphans(db)
        db.commit()
    if any(vars(result).values()):
        log.info("retention: %s", result)
    return result
