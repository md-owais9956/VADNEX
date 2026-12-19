"""Historical reports: one self-contained summary per capture session."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models import (
    Alert,
    CaptureSession,
    Device,
    Endpoint,
    SessionConversation,
    SessionEndpoint,
    SessionName,
    TrafficSample,
)
from app.schemas.api import (
    AlertOut,
    ConversationOut,
    DeviceOut,
    NameStat,
    SessionOut,
    SessionReport,
    TalkerOut,
)
from app.services import analytics
from app.services.ingest import is_local_ip

router = APIRouter(tags=["reports"])

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 2: "IGMP", 47: "GRE", 50: "ESP", 132: "SCTP"}
WELL_KNOWN = {
    (6, 22): "SSH", (6, 25): "SMTP", (6, 53): "DNS", (6, 80): "HTTP", (6, 443): "HTTPS", (6, 445): "SMB",
    (6, 3389): "RDP", (6, 8080): "HTTP", (6, 993): "IMAPS", (6, 587): "SMTP", (17, 53): "DNS", (17, 67): "DHCP",
    (17, 123): "NTP", (17, 443): "QUIC", (17, 5353): "mDNS", (17, 1900): "SSDP", (17, 137): "NetBIOS",
}  # fmt: skip


def build_report(db: Session, session: CaptureSession, top: int) -> SessionReport:
    samples = list(db.scalars(select(TrafficSample).where(TrafficSample.session_id == session.id)).all())
    summary = analytics.summary(db, session)

    talkers_rows = db.scalars(select(SessionEndpoint).where(SessionEndpoint.session_id == session.id)).all()
    talkers_rows = sorted(talkers_rows, key=lambda r: r.bytes_in + r.bytes_out, reverse=True)[:top]
    hostnames = {
        e.ip: e.hostname
        for e in db.scalars(select(Endpoint).where(Endpoint.ip.in_([t.ip for t in talkers_rows]))).all()
    }
    talkers = [
        TalkerOut(
            ip=t.ip,
            hostname=hostnames.get(t.ip),
            is_local=is_local_ip(t.ip),
            bytes_in=t.bytes_in,
            bytes_out=t.bytes_out,
            packets_in=t.packets_in,
            packets_out=t.packets_out,
        )
        for t in talkers_rows
    ]

    name_counts: dict[str, int] = defaultdict(int)
    name_sources: dict[str, set[str]] = defaultdict(set)
    for n in db.scalars(select(SessionName).where(SessionName.session_id == session.id)).all():
        name_counts[n.name] += n.count
        name_sources[n.name].add(n.kind)
    domains = [
        NameStat(name=name, count=count, sources=sorted(name_sources[name]))
        for name, count in sorted(name_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
    ]

    convs = db.scalars(
        select(SessionConversation)
        .where(SessionConversation.session_id == session.id)
        .order_by(SessionConversation.bytes.desc())
        .limit(top)
    ).all()
    conversations = [
        ConversationOut(
            client=c.client,
            server=c.server,
            proto=IP_PROTOCOLS.get(c.proto, str(c.proto)),
            port=c.port,
            service=WELL_KNOWN.get((c.proto, c.port)),
            packets=c.packets,
            bytes=c.bytes,
        )
        for c in convs
    ]

    devices = db.scalars(
        select(Device).where(Device.last_session_id == session.id).order_by(Device.last_seen.desc()).limit(top)
    ).all()
    alerts = db.scalars(
        select(Alert).where(Alert.session_id == session.id).order_by(Alert.created_at.desc()).limit(500)
    ).all()

    notes: list[str] = []
    if session.packets_purged:
        notes.append("Packet-level records of this session were removed by the retention policy; statistics remain.")
    if session.dropped_kernel or session.dropped_queue:
        notes.append(
            f"{session.dropped_kernel + session.dropped_queue} packets were dropped before analysis, so totals "
            "undercount the real traffic."
        )
    if session.packets_suppressed:
        notes.append(
            f"{session.packets_suppressed} packets were counted in statistics but not stored individually "
            "(per-second packet sampling limit)."
        )
    notes.append("Endpoint and conversation totals include the busiest endpoints of each second (top 100 per second).")

    return SessionReport(
        generated_at=datetime.now(UTC),
        session=SessionOut.model_validate(session),
        summary=summary,
        transport=analytics.protocol_stats(analytics.aggregate_protocols(samples, "transport")),
        top_talkers=talkers,
        top_domains=domains,
        conversations=conversations,
        devices=[DeviceOut.model_validate(d) for d in devices],
        alerts=[AlertOut.model_validate(a) for a in alerts],
        notes=notes,
    )


@router.get("/reports/sessions/{session_id}", response_model=SessionReport, summary="Report for one capture session")
def session_report(
    session_id: int,
    db: Annotated[Session, Depends(get_db)],
    top: Annotated[int, Query(ge=1, le=500)] = 20,
    download: bool = False,
) -> SessionReport | JSONResponse:
    session = db.get(CaptureSession, session_id)
    if session is None:
        raise HTTPException(404, detail="Session not found")
    report = build_report(db, session, top)
    if download:
        return JSONResponse(
            report.model_dump(mode="json"),
            headers={"Content-Disposition": f'attachment; filename="netscope-session-{session_id}-report.json"'},
        )
    return report
