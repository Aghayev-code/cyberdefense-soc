"""Shift management and handover endpoints (Phase 6)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.api.routes.alerts import _user_ref
from app.core.permissions import Permission, has_permission
from app.core.time import utcnow
from app.db.session import get_db
from app.db.workspace_scope import same_workspace
from app.models import Shift, User
from app.schemas.common import StrictModel
from app.services import audit
from app.services import shifts as svc

router = APIRouter(tags=["shifts"])


def _shift_out(s: Shift) -> dict[str, Any]:
    return {"public_id": s.public_id, "analyst": _user_ref(s.analyst), "status": s.status, "started_at": s.started_at,
            "planned_end_at": s.planned_end_at, "ended_at": s.ended_at, "handover_notes": s.handover_notes, "summary": s.summary,
            "handover_to": _user_ref(s.handover_to), "acknowledged_at": s.acknowledged_at, "acknowledged_by": _user_ref(s.acknowledged_by)}


def _fail(e: svc.ShiftError):
    return api_error(e.status, e.code, e.message)


@router.get("/shifts/current")
def current(user: User = Depends(require_permission(Permission.SHIFTS_HANDOVER)), db: Session = Depends(get_db)):
    s = svc.active_shift(db, user)
    handover = svc.latest_handover(db, user)
    return {"shift": _shift_out(s) if s else None,
            "live": svc.live_stats(db, user, s.started_at) if s else None,
            "handover": _shift_out(handover) if handover else None,
            "now": utcnow()}


class StartBody(StrictModel):
    hours: int = Field(svc.DEFAULT_HOURS, ge=1, le=12)


@router.post("/shifts/start", status_code=201)
def start(body: StartBody, request: Request, user: User = Depends(require_permission(Permission.SHIFTS_HANDOVER)),
          db: Session = Depends(get_db)):
    try:
        s = svc.start(db, user, body.hours)
    except svc.ShiftError as e:
        raise _fail(e)
    audit.record(db, action="shift.start", outcome="success", request=request, actor=user, target_type="shift", target_id=s.public_id,
                 details={"hours": body.hours})
    db.commit()
    return current(user, db)


class EndBody(StrictModel):
    handover_notes: str = Field(min_length=30, max_length=8000)
    handover_to: str | None = Field(None, max_length=32)


@router.post("/shifts/current/end")
def end(body: EndBody, request: Request, user: User = Depends(require_permission(Permission.SHIFTS_HANDOVER)),
        db: Session = Depends(get_db)):
    s = svc.active_shift(db, user)
    if s is None:
        raise api_error(409, "no_active_shift", "You have no active shift.")
    to = None
    if body.handover_to:
        to = db.scalar(select(User).where(User.public_id == body.handover_to, same_workspace(db, User.workspace_id)))
        if to is None or not to.is_active or to.id == user.id:
            raise api_error(422, "invalid_recipient", "Choose another active analyst for the handover.")
    try:
        svc.end(db, s, user, body.handover_notes, to)
    except svc.ShiftError as e:
        raise _fail(e)
    audit.record(db, action="shift.end", outcome="success", request=request, actor=user, target_type="shift", target_id=s.public_id,
                 details={"handover_to": body.handover_to})
    db.commit()
    return _shift_out(s)


@router.post("/shifts/{public_id}/acknowledge")
def acknowledge(public_id: str, request: Request, user: User = Depends(require_permission(Permission.SHIFTS_HANDOVER)),
                db: Session = Depends(get_db)):
    s = db.scalar(select(Shift).where(Shift.public_id == public_id))
    if s is None:
        raise api_error(404, "not_found", "Shift not found.")
    try:
        svc.acknowledge(db, s, user)
    except svc.ShiftError as e:
        raise _fail(e)
    audit.record(db, action="shift.handover_ack", outcome="success", request=request, actor=user, target_type="shift", target_id=public_id,
                 details={})
    db.commit()
    return _shift_out(s)


@router.get("/shifts")
def history(scope: str = Query("mine", pattern="^(mine|all)$"), user: User = Depends(require_permission(Permission.SHIFTS_HANDOVER)),
            db: Session = Depends(get_db)):
    stmt = select(Shift)
    if scope == "mine" or not has_permission(user.role, Permission.ALERTS_ASSIGN):
        stmt = stmt.where((Shift.analyst_id == user.id) | (Shift.handover_to_id == user.id) | (Shift.acknowledged_by_id == user.id))
    return {"items": [_shift_out(s) for s in db.scalars(stmt.order_by(Shift.started_at.desc()).limit(100))]}
