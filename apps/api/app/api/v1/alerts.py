"""Alerts produced by the rule-based detector (Milestone 6)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models import Alert
from app.schemas.api import AlertList, AlertOut

router = APIRouter(tags=["alerts"])

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@router.get("/alerts", response_model=AlertList, summary="Alerts, newest first")
def list_alerts(
    db: Annotated[Session, Depends(get_db)],
    status: Literal["open", "acknowledged", "all"] = "all",
    severity: Literal["info", "low", "medium", "high"] | None = None,
    session_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertList:
    stmt = select(Alert)
    count = select(func.count()).select_from(Alert)
    conds = []
    if status != "all":
        conds.append(Alert.status == status)
    if severity:
        conds.append(Alert.severity == severity)
    if session_id is not None:
        conds.append(Alert.session_id == session_id)
    for c in conds:
        stmt = stmt.where(c)
        count = count.where(c)
    rows = db.scalars(stmt.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit).offset(offset)).all()
    open_counts = dict(
        db.execute(select(Alert.severity, func.count()).where(Alert.status == "open").group_by(Alert.severity)).all()
    )
    return AlertList(
        items=[AlertOut.model_validate(r) for r in rows],
        total=db.scalar(count) or 0,
        open_by_severity={s: int(open_counts.get(s, 0)) for s in SEVERITY_ORDER},
    )


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Annotated[Session, Depends(get_db)]) -> AlertOut:
    row = db.get(Alert, alert_id)
    if row is None:
        raise HTTPException(404, detail="Alert not found")
    return AlertOut.model_validate(row)


@router.patch("/alerts/{alert_id}/acknowledge", response_model=AlertOut, summary="Acknowledge an alert")
def acknowledge(alert_id: int, db: Annotated[Session, Depends(get_db)]) -> AlertOut:
    row = db.get(Alert, alert_id)
    if row is None:
        raise HTTPException(404, detail="Alert not found")
    if row.status != "acknowledged":
        row.status = "acknowledged"
        row.acknowledged_at = datetime.now(UTC)
        db.commit()
    return AlertOut.model_validate(row)


@router.patch("/alerts/{alert_id}/reopen", response_model=AlertOut, summary="Reopen an acknowledged alert")
def reopen(alert_id: int, db: Annotated[Session, Depends(get_db)]) -> AlertOut:
    row = db.get(Alert, alert_id)
    if row is None:
        raise HTTPException(404, detail="Alert not found")
    row.status = "open"
    row.acknowledged_at = None
    db.commit()
    return AlertOut.model_validate(row)


@router.post("/alerts/acknowledge-all", summary="Acknowledge every open alert")
def acknowledge_all(db: Annotated[Session, Depends(get_db)]) -> dict[str, int]:
    result = db.execute(
        update(Alert).where(Alert.status == "open").values(status="acknowledged", acknowledged_at=datetime.now(UTC))
    )
    db.commit()
    return {"acknowledged": result.rowcount or 0}
