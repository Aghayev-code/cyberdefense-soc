from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.permissions import Permission
from app.db.session import get_db
from app.models import Event, User
from app.reference.windows_events import DISCLAIMER, WINDOWS_EVENT_REFERENCE
from app.services.dashboard import build_dashboard

router = APIRouter(tags=["dashboard"])


def _event_out(e):
    return {
        "public_id": e.public_id, "timestamp": e.timestamp, "severity": e.severity, "category": e.category,
        "event_type": e.event_type, "action": e.action, "hostname": e.hostname, "username": e.username,
        "source_ip": e.source_ip, "message": e.message, "origin": e.origin,
    }


def _alert_out(a):
    return {"public_id": a.public_id, "title": a.title, "severity": a.severity, "status": a.status, "created_at": a.created_at}


@router.get("/dashboard")
def dashboard(
    range: Literal["24h", "7d", "30d", "all"] = Query("all"),
    _: User = Depends(require_permission(Permission.EVENTS_READ)),
    db: Session = Depends(get_db),
):
    data = build_dashboard(db, range)
    data["recent_events"] = [_event_out(e) for e in data["recent_events"]]
    data["recent_alerts"] = [_alert_out(a) for a in data["recent_alerts"]]
    return data


@router.get("/reference/windows-events")
def windows_event_reference(_: User = Depends(require_permission(Permission.EVENTS_READ)), db: Session = Depends(get_db)):
    ids = [str(e["event_id"]) for e in WINDOWS_EVENT_REFERENCE]
    observed = dict(db.execute(
        select(Event.event_code, func.count()).where(Event.category == "windows", Event.event_code.in_(ids)).group_by(Event.event_code)
    ).all())
    return {
        "disclaimer": DISCLAIMER,
        "events": [{**e, "observed_count": observed.get(str(e["event_id"]), 0)} for e in WINDOWS_EVENT_REFERENCE],
    }
