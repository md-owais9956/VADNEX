"""Packet explorer: paginated, filterable packet metadata (no payloads exist)."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_db, resolve_session
from app.models import PacketRecord
from app.schemas.api import PacketOut, PacketPage

router = APIRouter(tags=["packets"])

CSV_COLUMNS = [
    "id", "ts", "length", "proto", "transport", "src", "sport", "dst", "dport", "src_mac", "dst_mac",
    "ttl", "flags", "vlan", "name", "info", "malformed", "truncated",
]  # fmt: skip


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _filtered(
    session_id: int,
    protocol: str | None,
    ip: str | None,
    port: int | None,
    q: str | None,
    malformed: bool | None,
) -> Select[tuple[PacketRecord]]:
    stmt = select(PacketRecord).where(PacketRecord.session_id == session_id)
    if protocol:
        # Case-insensitive: "dns" finds DNS. Protocol names are ASCII.
        p = protocol.strip().lower()
        stmt = stmt.where(
            or_(
                func.lower(PacketRecord.proto) == p,
                func.lower(PacketRecord.transport) == p,
                func.lower(PacketRecord.app) == p,
                func.lower(PacketRecord.network) == p,
            )
        )
    if ip:
        stmt = stmt.where(or_(PacketRecord.src == ip.strip(), PacketRecord.dst == ip.strip()))
    if port is not None:
        stmt = stmt.where(or_(PacketRecord.sport == port, PacketRecord.dport == port))
    if malformed is not None:
        stmt = stmt.where(PacketRecord.malformed.is_not(None) if malformed else PacketRecord.malformed.is_(None))
    if q:
        like = f"%{_escape_like(q.strip())}%"
        stmt = stmt.where(
            or_(
                PacketRecord.info.ilike(like, escape="\\"),
                PacketRecord.name.ilike(like, escape="\\"),
                PacketRecord.src.ilike(like, escape="\\"),
                PacketRecord.dst.ilike(like, escape="\\"),
                PacketRecord.src_mac.ilike(like, escape="\\"),
                PacketRecord.dst_mac.ilike(like, escape="\\"),
            )
        )
    return stmt


ProtocolQ = Annotated[str | None, Query(max_length=32, description="Protocol at any layer, e.g. DNS, TCP, ARP")]
IpQ = Annotated[str | None, Query(max_length=64, description="Source or destination address")]
PortQ = Annotated[int | None, Query(ge=0, le=65535)]
SearchQ = Annotated[str | None, Query(max_length=200, description="Substring of info, name, address or MAC")]


@router.get("/packets", response_model=PacketPage, summary="Stored packet metadata, newest first")
def list_packets(
    db: Annotated[Session, Depends(get_db)],
    session_id: int | None = None,
    protocol: ProtocolQ = None,
    ip: IpQ = None,
    port: PortQ = None,
    q: SearchQ = None,
    malformed: bool | None = None,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> PacketPage:
    session = resolve_session(db, session_id)
    if session is None:
        return PacketPage(items=[], next_before_id=None, total_estimate=0)
    stmt = _filtered(session.id, protocol, ip, port, q, malformed)
    if before_id is not None:
        stmt = stmt.where(PacketRecord.id < before_id)
    rows = db.scalars(stmt.order_by(PacketRecord.id.desc()).limit(limit + 1)).all()
    more = len(rows) > limit
    rows = rows[:limit]
    unfiltered = not any((protocol, ip, port is not None, q, malformed is not None))
    return PacketPage(
        items=[PacketOut.model_validate(r) for r in rows],
        next_before_id=rows[-1].id if more and rows else None,
        total_estimate=session.packets_stored if unfiltered and not session.packets_purged else None,
    )


@router.get("/packets/export.csv", summary="Export filtered packet metadata as CSV")
def export_packets(
    request: Request,
    session_id: int,
    protocol: ProtocolQ = None,
    ip: IpQ = None,
    port: PortQ = None,
    q: SearchQ = None,
    malformed: bool | None = None,
) -> StreamingResponse:
    factory = request.app.state.session_factory
    with factory() as db:
        if resolve_session(db, session_id) is None:
            raise HTTPException(404, detail="Session not found")

    def rows() -> Iterator[str]:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(CSV_COLUMNS)
        last_id = 0
        with factory() as db:
            while True:
                stmt = _filtered(session_id, protocol, ip, port, q, malformed).where(and_(PacketRecord.id > last_id))
                chunk = db.scalars(stmt.order_by(PacketRecord.id).limit(2000)).all()
                if not chunk:
                    break
                for r in chunk:
                    values = [getattr(r, c) for c in CSV_COLUMNS]
                    values[1] = r.ts.isoformat()
                    # Neutralize spreadsheet formulas in text fields (CSV injection).
                    writer.writerow([f"'{v}" if isinstance(v, str) and v[:1] in "=+-@" else v for v in values])
                last_id = chunk[-1].id
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()

    return StreamingResponse(
        rows(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="netscope-session-{session_id}-packets.csv"'},
    )


@router.get("/packets/{packet_id}", response_model=PacketOut)
def get_packet(packet_id: int, db: Annotated[Session, Depends(get_db)]) -> PacketOut:
    row = db.get(PacketRecord, packet_id)
    if row is None:
        raise HTTPException(404, detail="Packet not found")
    return PacketOut.model_validate(row)
