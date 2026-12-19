from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app.core.config import Settings
from app.db.session import create_db_engine, create_session_factory
from app.models import Alert, CaptureSession, Device, PacketRecord, TrafficSample
from app.schemas.settings import RuntimeSettings
from app.services.retention import apply_retention
from tests.conftest import create_schema

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


def seed(factory, started: datetime, status: str = "completed") -> int:
    with factory() as db:
        s = CaptureSession(
            kind="file",
            source="x.pcap",
            status=status,
            started_at=started,
            packets=1,
            bytes=1,
            dropped_kernel=0,
            dropped_queue=0,
            packets_stored=1,
            packets_suppressed=0,
            malformed=0,
            packets_purged=False,
        )
        db.add(s)
        db.flush()
        # Packet timestamps from a year-old capture file: retention must not use them.
        old = datetime(2025, 1, 1, tzinfo=UTC)
        db.add(PacketRecord(session_id=s.id, ts=old, length=60, caplen=60, proto="DNS", info="q", truncated=False))
        db.add(
            TrafficSample(
                session_id=s.id, ts=old, duration=1, packets=1, bytes=60, protocols={}, transport={}, dropped=0
            )
        )
        db.add(
            Alert(
                session_id=s.id,
                rule="port_scan",
                severity="high",
                subject="x",
                title="t",
                description="d",
                evidence={},
                created_at=started,
                first_seen=old,
                last_seen=old,
                count=1,
                status="open",
            )
        )
        db.add(
            Device(
                mac=f"02:00:00:00:00:{s.id:02x}",
                addresses=[],
                sources=["arp"],
                locally_administered=True,
                first_seen=old,
                last_seen=old,
                last_session_id=s.id,
                packets=1,
            )
        )
        db.commit()
        return s.id


def counts(factory, session_id: int) -> tuple[int, int, int]:
    with factory() as db:
        return (
            db.scalar(select(func.count()).select_from(PacketRecord).where(PacketRecord.session_id == session_id)),
            db.scalar(select(func.count()).select_from(TrafficSample).where(TrafficSample.session_id == session_id)),
            db.scalar(select(func.count()).select_from(CaptureSession).where(CaptureSession.id == session_id)),
        )


def test_retention_is_based_on_collection_time(settings: Settings) -> None:
    create_schema(settings)
    factory = create_session_factory(create_db_engine(settings.database_url))
    fresh = seed(factory, NOW - timedelta(hours=1))
    packets_expired = seed(factory, NOW - timedelta(hours=30))
    session_expired = seed(factory, NOW - timedelta(days=40))
    running_old = seed(factory, NOW - timedelta(days=40), status="running")

    result = apply_retention(factory, RuntimeSettings(retention_packet_hours=24, retention_session_days=30), NOW)

    assert counts(factory, fresh) == (1, 1, 1)  # old packet timestamps, but collected an hour ago
    assert counts(factory, packets_expired) == (0, 1, 1)  # packets gone, statistics kept
    assert counts(factory, session_expired) == (0, 0, 0)  # everything gone
    assert counts(factory, running_old) == (1, 1, 1)  # a running session is never touched
    assert result.sessions_deleted == 1
    assert result.packets_deleted == 1
    assert result.devices_deleted == 1  # only the device whose last session was deleted
    with factory() as db:
        assert db.get(CaptureSession, packets_expired).packets_purged is True
        assert db.scalar(select(func.count()).select_from(Alert)) == 3

    # Idempotent.
    again = apply_retention(factory, RuntimeSettings(retention_packet_hours=24, retention_session_days=30), NOW)
    assert again.packets_deleted == again.sessions_deleted == 0
