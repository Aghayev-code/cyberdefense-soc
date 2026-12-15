"""Alert queue: listing with priority/SLA, alert detail with context, lifecycle actions and SLA policy."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import api_error, require_permission
from app.core.enums import AlertStatus, Severity
from app.core.permissions import Permission, has_permission
from app.core.time import utcnow
from app.db.session import get_db
from app.db.workspace_scope import same_workspace
from app.detection import mitre
from app.detection.engine import logic_summary
from app.models import Alert, AlertActivity, Event, Investigation, User, alert_events
from app.schemas.common import StrictModel
from app.schemas.logs import EventSummary
from app.services import alerts as svc
from app.services import audit

router = APIRouter(tags=["alerts"])

EVENT_LIMIT = 200


class AlertAction:
    ACK = "alert.acknowledge"
    ASSIGN = "alert.assign"
    INVESTIGATE = "alert.investigate"
    NOTE = "alert.note"
    CLOSE = "alert.close"
    REOPEN = "alert.reopen"
    SLA_UPDATE = "sla.update"


# ---------------------------------------------------------------- serialization

def _user_ref(u: User | None) -> dict[str, Any] | None:
    return {"public_id": u.public_id, "full_name": u.full_name, "username": u.username} if u else None


def _open_investigations(db: Session, alert_ids: list[int]) -> dict[int, str]:
    if not alert_ids:
        return {}
    rows = db.execute(select(Investigation.alert_id, Investigation.public_id).where(
        Investigation.alert_id.in_(alert_ids)).order_by(Investigation.opened_at)).all()
    return {a: p for a, p in rows}  # latest wins


def _summary(a: Alert, now: datetime, inv: dict[int, str]) -> dict[str, Any]:
    sla = svc.sla_state(a, now)
    return {
        "public_id": a.public_id, "title": a.title, "severity": a.severity, "priority": a.priority,
        "priority_score": a.priority_score, "status": a.status, "rule_id": a.rule_id,
        "rule_title": a.rule.title if a.rule else None, "category": a.category, "confidence": a.confidence,
        "mitre": list(a.mitre or []), "entity_user": a.entity_user, "entity_host": a.entity_host,
        "entity_src_ip": a.entity_src_ip, "entity_dst_ip": a.entity_dst_ip, "event_count": a.event_count,
        "created_at": a.created_at, "first_event_at": a.first_event_at, "last_event_at": a.last_event_at,
        "assigned_to": _user_ref(a.assignee), "sla": sla, "attention": svc.needs_attention(a, sla),
        "investigation_id": inv.get(a.id), "resolution": a.resolution,
    }


def _get_alert(db: Session, public_id: str) -> Alert:
    a = db.scalar(select(Alert).where(Alert.public_id == public_id)
                  .options(selectinload(Alert.rule), selectinload(Alert.assignee))
                  .execution_options(populate_existing=True))
    if a is None:
        raise api_error(404, "not_found", "Alert not found.")
    return a


def _asset_out(role: str, a) -> dict[str, Any]:
    return {"role": role, "hostname": a.hostname, "ip_address": a.ip_address, "asset_type": a.asset_type, "os": a.os,
            "criticality": a.criticality, "business_function": a.business_function, "owner": a.owner,
            "location": a.location, "network_zone": a.network_zone, "notes": a.notes}


def _identity_out(i) -> dict[str, Any]:
    return {"username": i.username, "display_name": i.display_name, "department": i.department, "title": i.title,
            "account_type": i.account_type, "privileged": i.privileged, "primary_host": i.primary_host,
            "manager": i.manager, "notes": i.notes}


def detail_payload(db: Session, a: Alert, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    inv = _open_investigations(db, [a.id])
    out = _summary(a, now, inv)
    total_events = db.scalar(select(func.count()).select_from(alert_events).where(alert_events.c.alert_id == a.id)) or 0
    events = list(db.scalars(select(Event).join(alert_events, alert_events.c.event_id == Event.id)
                             .where(alert_events.c.alert_id == a.id).order_by(Event.timestamp).limit(EVENT_LIMIT)))
    activities = list(db.scalars(select(AlertActivity).where(AlertActivity.alert_id == a.id)
                                 .options(selectinload(AlertActivity.actor)).order_by(AlertActivity.created_at, AlertActivity.id)))
    entity_conds = [c for c in (
        Alert.entity_user == a.entity_user if a.entity_user else None,
        Alert.entity_host == a.entity_host if a.entity_host else None,
        Alert.entity_src_ip == a.entity_src_ip if a.entity_src_ip else None,
    ) if c is not None]
    related = []
    if entity_conds:
        anchor = a.first_event_at or a.created_at
        related = list(db.scalars(select(Alert).where(
            Alert.id != a.id, or_(*entity_conds), Alert.created_at >= anchor - timedelta(days=7),
        ).options(selectinload(Alert.rule), selectinload(Alert.assignee)).order_by(Alert.created_at.desc()).limit(10)))
    rel_inv = _open_investigations(db, [r.id for r in related])
    ident = svc.identity_for(db, a.entity_user)
    rule = a.rule
    out.update(
        description=a.description,
        rule=({"rule_id": rule.rule_id, "title": rule.title, "version_at_alert": a.rule_version, "current_version": rule.version,
               "logic": logic_summary(rule), "description": rule.description, "falsepositives": rule.falsepositives or [],
               "source": rule.source} if rule else None),
        aggregate_value=a.aggregate_value, group_key=a.group_key,
        priority_factors=a.priority_factors or [],
        acknowledged_at=a.acknowledged_at, escalated_at=a.escalated_at, resolved_at=a.resolved_at, closed_at=a.closed_at,
        assigned_at=a.assigned_at,
        events=[EventSummary.model_validate(e).model_dump() | {"has_warnings": bool(e.parse_warnings)} for e in events],
        events_total=total_events,
        assets=[_asset_out(role, x) for role, x in svc.alert_assets(db, a)],
        identity=_identity_out(ident) if ident else None,
        techniques=[mitre.serialize(t) for t in (mitre.technique(x) for x in a.mitre or []) if t],
        related_alerts=[_summary(r, now, rel_inv) for r in related],
        activity=[{"action": x.action, "from_status": x.from_status, "to_status": x.to_status, "note": x.note,
                   "details": x.details or {}, "created_at": x.created_at, "actor": _user_ref(x.actor)} for x in activities],
    )
    return out


# ---------------------------------------------------------------- queue

_SORTS = {
    "priority": (Alert.priority.asc(), Alert.sla_due_at.asc(), Alert.created_at.desc()),
    "sla": (Alert.sla_due_at.asc(), Alert.priority.asc()),
    "newest": (Alert.created_at.desc(),),
    "oldest": (Alert.created_at.asc(),),
}


@router.get("/alerts")
def list_alerts(
    view: Literal["open", "all", "closed"] = "open",
    status: list[AlertStatus] = Query(default_factory=list),
    priority: list[Literal["P1", "P2", "P3", "P4"]] = Query(default_factory=list),
    severity: list[Severity] = Query(default_factory=list),
    assigned: str | None = Query(None, max_length=20),
    sla: Literal["breached", "at_risk", "attention"] | None = None,
    rule: str | None = Query(None, max_length=64),
    q: str | None = Query(None, max_length=200),
    sort: Literal["priority", "sla", "newest", "oldest"] = "priority",
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(50, ge=1, le=100),
    user: User = Depends(require_permission(Permission.ALERTS_READ)),
    db: Session = Depends(get_db),
):
    now = utcnow()
    conds = []
    if status:
        conds.append(Alert.status.in_([s.value for s in status]))
    elif view == "open":
        conds.append(Alert.status.in_([s.value for s in svc.OPEN_STATUSES]))
    elif view == "closed":
        conds.append(Alert.status.in_([AlertStatus.RESOLVED.value, AlertStatus.CLOSED.value]))
    if priority:
        conds.append(Alert.priority.in_(priority))
    if severity:
        conds.append(Alert.severity.in_([s.value for s in severity]))
    if assigned == "me":
        conds.append(Alert.assigned_to_id == user.id)
    elif assigned == "unassigned":
        conds.append(Alert.assigned_to_id.is_(None))
    elif assigned:
        uid = db.scalar(select(User.id).where(User.public_id == assigned))
        conds.append(Alert.assigned_to_id == (uid if uid is not None else -1))
    if rule:
        conds.append(Alert.rule_id == rule)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        conds.append(or_(func.lower(Alert.title).like(like), func.lower(Alert.public_id).like(like),
                         func.lower(func.coalesce(Alert.entity_user, "")).like(like),
                         func.lower(func.coalesce(Alert.entity_host, "")).like(like),
                         Alert.entity_src_ip.like(like), Alert.entity_dst_ip.like(like)))
    base = select(Alert).where(*conds).options(selectinload(Alert.rule), selectinload(Alert.assignee)).order_by(*_SORTS[sort])
    if sla:
        # SLA state depends on the current time; evaluate it for the filtered set.
        rows = [a for a in db.scalars(base) if _sla_match(a, sla, now)]
        total, rows = len(rows), rows[(page - 1) * page_size: page * page_size]
    else:
        total = db.scalar(select(func.count(Alert.id)).where(*conds)) or 0
        rows = list(db.scalars(base.offset((page - 1) * page_size).limit(page_size)))
    inv = _open_investigations(db, [a.id for a in rows])
    return {"total": total, "page": page, "page_size": page_size, "items": [_summary(a, now, inv) for a in rows],
            "generated_at": now}


def _sla_match(a: Alert, mode: str, now: datetime) -> bool:
    s = svc.sla_state(a, now)
    if mode == "attention":
        return bool(svc.needs_attention(a, s))
    return s["status"] == mode


@router.get("/alerts/summary")
def alert_summary(user: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    return svc.queue_summary(db, user) | {"generated_at": utcnow()}


@router.get("/alerts/{public_id}")
def alert_detail(public_id: str, _: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    return detail_payload(db, _get_alert(db, public_id))


# ---------------------------------------------------------------- actions

class NoteBody(StrictModel):
    note: str = Field("", max_length=2000)


class RequiredNote(StrictModel):
    note: str = Field(min_length=5, max_length=2000)


class AssignBody(StrictModel):
    assignee: str | None = Field(None, max_length=20, description="User public id, or null to unassign")
    note: str = Field("", max_length=2000)


class BulkBody(StrictModel):
    action: Literal["acknowledge", "assign"]
    alert_ids: list[str] = Field(min_length=1, max_length=100)
    assignee: str | None = Field(None, max_length=20)
    note: str = Field("", max_length=2000)


def _fail(e: svc.TransitionError):
    return api_error(e.status, e.code, e.message)


def _audit(db: Session, request: Request, user: User, action: str, alert: Alert, details: dict[str, Any] | None = None):
    audit.record(db, action=action, outcome="success", request=request, actor=user, target_type="alert",
                 target_id=alert.public_id, details=details)


def _resolve_assignee(db: Session, public_id: str | None) -> User | None:
    if public_id is None:
        return None
    u = db.scalar(select(User).where(User.public_id == public_id, User.is_active.is_(True), User.is_system_account.is_(False),
                                     same_workspace(db, User.workspace_id)))
    if u is None or not has_permission(u.role, Permission.ALERTS_TRIAGE):
        raise api_error(422, "invalid_assignee", "The selected user cannot work alerts.")
    return u


@router.post("/alerts/{public_id}/acknowledge")
def acknowledge(public_id: str, body: NoteBody, request: Request,
                user: User = Depends(require_permission(Permission.ALERTS_TRIAGE)), db: Session = Depends(get_db)):
    a = _get_alert(db, public_id)
    try:
        svc.acknowledge(db, a, user, body.note)
    except svc.TransitionError as e:
        raise _fail(e)
    _audit(db, request, user, AlertAction.ACK, a)
    db.commit()
    return detail_payload(db, _get_alert(db, public_id))


@router.post("/alerts/{public_id}/assign")
def assign(public_id: str, body: AssignBody, request: Request,
           user: User = Depends(require_permission(Permission.ALERTS_TRIAGE)), db: Session = Depends(get_db)):
    a = _get_alert(db, public_id)
    assignee = _resolve_assignee(db, body.assignee)
    try:
        svc.assign(db, a, user, assignee, can_assign_others=has_permission(user.role, Permission.ALERTS_ASSIGN), note=body.note)
    except svc.TransitionError as e:
        raise _fail(e)
    _audit(db, request, user, AlertAction.ASSIGN, a, {"assignee": assignee.username if assignee else None})
    db.commit()
    return detail_payload(db, _get_alert(db, public_id))


@router.post("/alerts/{public_id}/investigate")
def investigate(public_id: str, request: Request,
                user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    a = _get_alert(db, public_id)
    try:
        inv = svc.start_investigation(db, a, user)
    except svc.TransitionError as e:
        raise _fail(e)
    _audit(db, request, user, AlertAction.INVESTIGATE, a, {"investigation": inv.public_id})
    db.commit()
    return {"investigation_id": inv.public_id, "alert": detail_payload(db, _get_alert(db, public_id))}


@router.post("/alerts/{public_id}/notes")
def add_note(public_id: str, body: RequiredNote, request: Request,
             user: User = Depends(require_permission(Permission.ALERTS_TRIAGE)), db: Session = Depends(get_db)):
    a = _get_alert(db, public_id)
    svc.add_note(db, a, user, body.note)
    _audit(db, request, user, AlertAction.NOTE, a)
    db.commit()
    return detail_payload(db, _get_alert(db, public_id))


@router.post("/alerts/{public_id}/close")
def close(public_id: str, body: RequiredNote, request: Request,
          user: User = Depends(require_permission(Permission.INVESTIGATIONS_REVIEW)), db: Session = Depends(get_db)):
    a = _get_alert(db, public_id)
    try:
        svc.close(db, a, user, body.note)
    except svc.TransitionError as e:
        raise _fail(e)
    _audit(db, request, user, AlertAction.CLOSE, a)
    db.commit()
    return detail_payload(db, _get_alert(db, public_id))


@router.post("/alerts/{public_id}/reopen")
def reopen(public_id: str, body: RequiredNote, request: Request,
           user: User = Depends(require_permission(Permission.INVESTIGATIONS_REVIEW)), db: Session = Depends(get_db)):
    a = _get_alert(db, public_id)
    try:
        svc.reopen(db, a, user, body.note)
    except svc.TransitionError as e:
        raise _fail(e)
    _audit(db, request, user, AlertAction.REOPEN, a)
    db.commit()
    return detail_payload(db, _get_alert(db, public_id))


@router.post("/alerts/bulk")
def bulk(body: BulkBody, request: Request, user: User = Depends(require_permission(Permission.ALERTS_TRIAGE)),
         db: Session = Depends(get_db)):
    alerts = list(db.scalars(select(Alert).where(Alert.public_id.in_(body.alert_ids)).options(selectinload(Alert.assignee))))
    if len(alerts) != len(set(body.alert_ids)):
        raise api_error(404, "not_found", "One or more alerts were not found.")
    assignee = None
    if body.action == "assign":
        assignee = _resolve_assignee(db, body.assignee)
    results = []
    can_others = has_permission(user.role, Permission.ALERTS_ASSIGN)
    for a in alerts:
        try:
            if body.action == "acknowledge":
                svc.acknowledge(db, a, user, body.note)
            else:
                svc.assign(db, a, user, assignee, can_assign_others=can_others, note=body.note)
            _audit(db, request, user, AlertAction.ACK if body.action == "acknowledge" else AlertAction.ASSIGN, a,
                   {"bulk": True, **({"assignee": assignee.username if assignee else None} if body.action == "assign" else {})})
            results.append({"alert_id": a.public_id, "ok": True, "message": "done"})
        except svc.TransitionError as e:
            results.append({"alert_id": a.public_id, "ok": False, "message": e.message})
    db.commit()
    return {"results": results, "succeeded": sum(r["ok"] for r in results), "failed": sum(not r["ok"] for r in results)}


# ---------------------------------------------------------------- analysts & SLA policy

@router.get("/analysts")
def analysts(_: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    users = [u for u in db.scalars(select(User).where(User.is_active.is_(True), User.is_system_account.is_(False),
                                                   same_workspace(db, User.workspace_id)).order_by(User.full_name))
             if has_permission(u.role, Permission.ALERTS_TRIAGE)]
    open_counts = dict(db.execute(select(Alert.assigned_to_id, func.count()).where(
        Alert.status.in_([s.value for s in svc.OPEN_STATUSES])).group_by(Alert.assigned_to_id)).all())
    return [{"public_id": u.public_id, "full_name": u.full_name, "username": u.username, "role": u.role,
             "job_title": u.job_title, "open_alerts": open_counts.get(u.id, 0)} for u in users]


def _policy_out(db: Session) -> dict[str, Any]:
    pol = svc.sla_policies(db)
    db.commit()
    rows = []
    for p in svc.PRIORITIES:
        x = pol[p]
        upd = db.get(User, x.updated_by_id) if x.updated_by_id else None
        rows.append({"priority": p, "acknowledge_minutes": x.acknowledge_minutes, "resolve_minutes": x.resolve_minutes,
                     "updated_at": x.updated_at, "updated_by": upd.full_name if upd else None})
    return {
        "policies": rows,
        "thresholds": [{"priority": p, "min_score": t} for p, t in svc.PRIORITY_THRESHOLDS],
        "at_risk_fraction": svc.AT_RISK_FRACTION,
        "factors": [
            {"factor": "severity", "label": "Severity", "max_points": 40, "scale": svc.SEVERITY_POINTS},
            {"factor": "confidence", "label": "Detection confidence", "max_points": 15, "scale": svc.CONFIDENCE_POINTS},
            {"factor": "asset", "label": "Asset importance", "max_points": 25, "scale": svc.CRITICALITY_POINTS | {"unknown": svc.UNKNOWN_ASSET_POINTS}},
            {"factor": "context", "label": "Context", "max_points": svc.CONTEXT_CAP,
             "scale": {"privileged account": 10, "executive account": 6, "external source": 5, "each related open alert (max 10)": 5}},
            {"factor": "impact", "label": "Business impact", "max_points": 10,
             "scale": {mitre.TACTIC_NAME[k]: v[0] for k, v in svc.TACTIC_IMPACT.items()}},
        ],
    }


@router.get("/sla-policy")
def get_sla_policy(_: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    return _policy_out(db)


class PolicyRow(StrictModel):
    priority: Literal["P1", "P2", "P3", "P4"]
    acknowledge_minutes: int = Field(ge=1, le=10_080)
    resolve_minutes: int = Field(ge=5, le=43_200)


class PolicyUpdate(StrictModel):
    policies: list[PolicyRow] = Field(min_length=1, max_length=4)
    reason: str = Field(min_length=5, max_length=500)


@router.put("/sla-policy")
def update_sla_policy(body: PolicyUpdate, request: Request, user: User = Depends(require_permission(Permission.SLA_MANAGE)),
                      db: Session = Depends(get_db)):
    pol = svc.sla_policies(db)
    changes, now = {}, utcnow()
    for row in body.policies:
        if row.acknowledge_minutes >= row.resolve_minutes:
            raise api_error(422, "invalid_policy", f"{row.priority}: the acknowledge target must be shorter than the response target.")
        x = pol[row.priority]
        if (x.acknowledge_minutes, x.resolve_minutes) != (row.acknowledge_minutes, row.resolve_minutes):
            changes[row.priority] = {"from": [x.acknowledge_minutes, x.resolve_minutes], "to": [row.acknowledge_minutes, row.resolve_minutes]}
            x.acknowledge_minutes, x.resolve_minutes, x.updated_at, x.updated_by_id = row.acknowledge_minutes, row.resolve_minutes, now, user.id
    if not changes:
        raise api_error(422, "no_change", "Nothing has changed.")
    # Deadlines of alerts whose clocks are still running follow the new policy.
    recalculated = 0
    for a in db.scalars(select(Alert).where(Alert.priority.in_(list(changes)), Alert.status.in_([s.value for s in svc.ACTIVE_STATUSES]))):
        x = pol[a.priority]
        a.ack_due_at = a.created_at + timedelta(minutes=x.acknowledge_minutes)
        a.sla_due_at = a.created_at + timedelta(minutes=x.resolve_minutes)
        recalculated += 1
    audit.record(db, action=AlertAction.SLA_UPDATE, outcome="success", request=request, actor=user, target_type="sla_policy",
                 details={"changes": changes, "reason": body.reason, "alerts_recalculated": recalculated})
    db.commit()
    return _policy_out(db) | {"alerts_recalculated": recalculated}
