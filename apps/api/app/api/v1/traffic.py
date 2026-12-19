from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, resolve_session
from app.models import TrafficSample
from app.schemas.api import ProtocolsResponse, TrafficHistory, TrafficSummary
from app.services import analytics

router = APIRouter(tags=["traffic"])

SessionQ = Annotated[int | None, Query(description="Session id; defaults to the most recent session")]


@router.get("/traffic/summary", response_model=TrafficSummary, summary="Totals, rates and protocols of a session")
def traffic_summary(db: Annotated[Session, Depends(get_db)], session_id: SessionQ = None) -> TrafficSummary:
    return analytics.summary(db, resolve_session(db, session_id))


@router.get("/traffic/history", response_model=TrafficHistory, summary="Throughput over time, bucketed")
def traffic_history(
    db: Annotated[Session, Depends(get_db)],
    session_id: SessionQ = None,
    bucket_seconds: Annotated[int | None, Query(ge=1, le=86_400)] = None,
    last_seconds: Annotated[
        int | None, Query(ge=1, le=7 * 86_400, description="Only the most recent N seconds")
    ] = None,
) -> TrafficHistory:
    return analytics.history(db, resolve_session(db, session_id), bucket_seconds, last_seconds)


@router.get("/protocols", response_model=ProtocolsResponse, summary="Protocol distribution of a session")
def protocols(db: Annotated[Session, Depends(get_db)], session_id: SessionQ = None) -> ProtocolsResponse:
    session = resolve_session(db, session_id)
    if session is None:
        return ProtocolsResponse(session_id=None, application=[], transport=[])
    samples = list(db.scalars(select(TrafficSample).where(TrafficSample.session_id == session.id)).all())
    return ProtocolsResponse(
        session_id=session.id,
        application=analytics.protocol_stats(analytics.aggregate_protocols(samples, "protocols")),
        transport=analytics.protocol_stats(analytics.aggregate_protocols(samples, "transport")),
    )
