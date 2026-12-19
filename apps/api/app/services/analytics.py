"""Read-side analytics over stored traffic samples (Milestones 4-5)."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CaptureSession, TrafficSample
from app.schemas.api import HistoryPoint, ProtocolStat, SessionOut, TrafficHistory, TrafficSummary

NICE_BUCKETS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400)
MAX_POINTS = 360
TOP_PROTOCOL_SERIES = 6


def _samples(db: Session, session_id: int) -> list[TrafficSample]:
    return list(
        db.scalars(select(TrafficSample).where(TrafficSample.session_id == session_id).order_by(TrafficSample.ts)).all()
    )


def protocol_stats(totals: dict[str, list[int]]) -> list[ProtocolStat]:
    all_bytes = sum(v[1] for v in totals.values()) or 1
    all_packets = sum(v[0] for v in totals.values()) or 1
    return [
        ProtocolStat(
            name=name,
            packets=p,
            bytes=b,
            share_bytes=round(b / all_bytes, 4),
            share_packets=round(p / all_packets, 4),
        )
        for name, (p, b) in sorted(totals.items(), key=lambda kv: (-kv[1][1], kv[0]))
    ]


def aggregate_protocols(samples: list[TrafficSample], field: str = "protocols") -> dict[str, list[int]]:
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for s in samples:
        for name, c in (getattr(s, field) or {}).items():
            totals[name][0] += int(c.get("packets", 0))
            totals[name][1] += int(c.get("bytes", 0))
    return dict(totals)


def session_duration(session: CaptureSession, samples: list[TrafficSample]) -> float:
    if session.kind == "file":
        if session.first_packet_at and session.last_packet_at:
            return (session.last_packet_at - session.first_packet_at).total_seconds() + 1
        return float(len(samples))
    end = session.ended_at or datetime.now(UTC)
    return max(0.0, (end - session.started_at).total_seconds())


def summary(db: Session, session: CaptureSession | None) -> TrafficSummary:
    if session is None:
        return TrafficSummary(
            session=None,
            packets=0,
            bytes=0,
            duration_seconds=0,
            avg_bytes_per_second=0,
            avg_packets_per_second=0,
            peak_bytes_per_second=0,
            protocols=[],
        )
    samples = _samples(db, session.id)
    duration = session_duration(session, samples)
    peak = max((round(s.bytes / s.duration) if s.duration > 0 else s.bytes for s in samples), default=0)
    return TrafficSummary(
        session=SessionOut.model_validate(session),
        packets=session.packets,
        bytes=session.bytes,
        duration_seconds=round(duration, 3),
        avg_bytes_per_second=round(session.bytes / duration, 1) if duration > 0 else 0,
        avg_packets_per_second=round(session.packets / duration, 2) if duration > 0 else 0,
        peak_bytes_per_second=int(peak),
        protocols=protocol_stats(aggregate_protocols(samples)),
    )


def pick_bucket(span_seconds: float, requested: int | None) -> int:
    if requested:
        return requested
    for b in NICE_BUCKETS:
        if span_seconds / b <= MAX_POINTS:
            return b
    return NICE_BUCKETS[-1]


def history(
    db: Session, session: CaptureSession | None, bucket_seconds: int | None, last_seconds: int | None
) -> TrafficHistory:
    if session is None:
        return TrafficHistory(
            session_id=None, bucket_seconds=bucket_seconds or 1, points=[], protocols=[], protocol_series={}
        )
    samples = _samples(db, session.id)
    if last_seconds and samples:
        cutoff = samples[-1].ts - timedelta(seconds=last_seconds - 1)
        samples = [s for s in samples if s.ts >= cutoff]
    if not samples:
        return TrafficHistory(
            session_id=session.id, bucket_seconds=bucket_seconds or 1, points=[], protocols=[], protocol_series={}
        )

    start = samples[0].ts
    span = (samples[-1].ts - start).total_seconds() + 1
    bucket = pick_bucket(span, bucket_seconds)
    epoch0 = math.floor(start.timestamp() / bucket) * bucket
    n = math.floor((samples[-1].ts.timestamp() - epoch0) / bucket) + 1
    n = min(n, 100_000)

    packets = [0] * n
    nbytes = [0] * n
    dropped = [0] * n
    proto_totals = aggregate_protocols(samples)
    top = [name for name, _ in sorted(proto_totals.items(), key=lambda kv: -kv[1][1])[:TOP_PROTOCOL_SERIES]]
    series: dict[str, list[int]] = {name: [0] * n for name in top}
    prev_drop = 0
    for s in samples:
        i = min(n - 1, int((s.ts.timestamp() - epoch0) // bucket))
        packets[i] += s.packets
        nbytes[i] += s.bytes
        # `dropped` is cumulative in each sample: store the increase.
        dropped[i] += max(0, s.dropped - prev_drop)
        prev_drop = max(prev_drop, s.dropped)
        for name in top:
            c = (s.protocols or {}).get(name)
            if c:
                series[name][i] += int(c.get("bytes", 0))

    points = [
        HistoryPoint(
            ts=datetime.fromtimestamp(epoch0 + i * bucket, UTC), packets=packets[i], bytes=nbytes[i], dropped=dropped[i]
        )
        for i in range(n)
    ]
    return TrafficHistory(
        session_id=session.id,
        bucket_seconds=bucket,
        points=points,
        protocols=[name for name, _ in sorted(proto_totals.items(), key=lambda kv: -kv[1][1])],
        protocol_series=series,
    )
