"""Shift management and handover (Phase 6).

An analyst starts a shift (default length 8 hours), works the queue, and ends it with handover notes.
The shift summary is computed from stored records for the shift window, never entered by hand. The
next analyst sees the latest handover and acknowledges it.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.enums import AlertStatus, InvestigationStatus
from app.core.time import utcnow
from app.models import Alert, AlertActivity, Incident, Investigation, Report, Shift, User
from app.services import alerts as alert_svc

DEFAULT_HOURS = 8


class ShiftError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def active_shift(db: Session, user: User) -> Shift | None:
    return db.scalar(select(Shift).where(Shift.analyst_id == user.id, Shift.status == "active"))


def latest_handover(db: Session, user: User) -> Shift | None:
    """The most recent handover written by someone else."""
    return db.scalar(select(Shift).where(Shift.status == "ended", Shift.analyst_id != user.id, Shift.handover_notes.is_not(None))
                     .order_by(Shift.ended_at.desc()).limit(1))


def start(db: Session, user: User, hours: int = DEFAULT_HOURS) -> Shift:
    if active_shift(db, user):
        raise ShiftError("shift_active", "You already have an active shift.")
    now = utcnow()
    shift = Shift(analyst_id=user.id, status="active", started_at=now, planned_end_at=now + timedelta(hours=hours))
    db.add(shift)
    db.flush()
    return shift


def live_stats(db: Session, user: User, since: datetime, until: datetime | None = None) -> dict[str, Any]:
    until = until or utcnow()
    open_values = [s.value for s in alert_svc.OPEN_STATUSES]

    def acts(action: str) -> int:
        return db.scalar(select(func.count(AlertActivity.id)).where(AlertActivity.actor_id == user.id, AlertActivity.action == action,
                                                                    AlertActivity.created_at >= since, AlertActivity.created_at <= until)) or 0

    submitted = list(db.scalars(select(Investigation).where(Investigation.analyst_id == user.id, Investigation.submitted_at >= since,
                                                            Investigation.submitted_at <= until)))
    my_open = list(db.scalars(select(Alert).where(Alert.assigned_to_id == user.id, Alert.status.in_(open_values))
                              .order_by(Alert.priority_score.desc())))
    pending = list(db.scalars(select(Investigation).where(Investigation.analyst_id == user.id,
                                                          Investigation.status == InvestigationStatus.OPEN.value)))
    queue = list(db.scalars(select(Alert).where(Alert.status.in_(open_values))))
    now = utcnow()
    breached = sum(1 for a in queue if alert_svc.sla_state(a, now)["status"] == "breached")
    verdicts: dict[str, int] = {}
    for i in submitted:
        verdicts[i.verdict or "unknown"] = verdicts.get(i.verdict or "unknown", 0) + 1
    return {
        "window_start": since, "window_end": until,
        "alerts_acknowledged": acts("acknowledged"),
        "investigations_started": acts("investigation_started"),
        "investigations_submitted": len(submitted),
        "escalations": sum(1 for i in submitted if i.escalate),
        "verdicts": verdicts,
        "incidents_raised": db.scalar(select(func.count(Incident.id)).where(Incident.created_by_id == user.id, Incident.created_at >= since,
                                                                             Incident.created_at <= until)) or 0,
        "reports_finalized": db.scalar(select(func.count(Report.id)).where(Report.created_by_id == user.id, Report.finalized_at >= since,
                                                                           Report.finalized_at <= until)) or 0,
        "my_open_alerts": [{"public_id": a.public_id, "title": a.title, "priority": a.priority, "status": a.status,
                            "sla_status": alert_svc.sla_state(a, now)["status"]} for a in my_open[:25]],
        "pending_investigations": [{"public_id": i.public_id, "alert_id": i.alert.public_id, "title": i.alert.title,
                                    "opened_at": i.opened_at, "evidence": sum(1 for e in i.evidence if not e.retracted_at)} for i in pending],
        "queue": {"open": len(queue), "unassigned": sum(1 for a in queue if a.assigned_to_id is None), "sla_breached": breached,
                  "p1_open": sum(1 for a in queue if a.priority == "P1"),
                  "escalated": sum(1 for a in queue if a.status == AlertStatus.ESCALATED)},
    }


def end(db: Session, shift: Shift, user: User, notes: str, handover_to: User | None) -> None:
    if shift.status != "active":
        raise ShiftError("shift_ended", "This shift has already ended.")
    now = utcnow()
    stats = live_stats(db, user, shift.started_at, now)
    stats["window_start"], stats["window_end"] = shift.started_at.isoformat(), now.isoformat()
    for i in stats["pending_investigations"]:
        i["opened_at"] = i["opened_at"].isoformat()
    shift.summary = stats
    shift.status, shift.ended_at, shift.handover_notes = "ended", now, notes
    shift.handover_to_id = handover_to.id if handover_to else None


def acknowledge(db: Session, shift: Shift, user: User) -> None:
    if shift.status != "ended" or not shift.handover_notes:
        raise ShiftError("no_handover", "Only a completed handover can be acknowledged.")
    if shift.analyst_id == user.id:
        raise ShiftError("own_handover", "You cannot acknowledge your own handover.", 422)
    if shift.acknowledged_at:
        raise ShiftError("already_acknowledged", "This handover has already been acknowledged.")
    shift.acknowledged_at, shift.acknowledged_by_id = utcnow(), user.id
