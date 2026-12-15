"""Incidents and case management endpoints (Phase 6)."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import api_error, require_permission
from app.api.routes.alerts import _user_ref
from app.core.enums import IncidentStatus
from app.core.permissions import Permission, has_permission
from app.db.session import get_db
from app.db.workspace_scope import same_workspace
from app.detection import mitre
from app.models import Alert, Case, CaseEntry, Incident, Investigation, Report, User
from app.schemas.common import StrictModel
from app.services import audit
from app.services import incidents as svc

router = APIRouter(tags=["incidents", "cases"])

SeverityValue = Literal["informational", "low", "medium", "high", "critical"]


def _fail(e: svc.RecordError):
    return api_error(e.status, e.code, e.message)


def _audit(db: Session, request: Request, user: User, action: str, target_type: str, target: str, details: dict[str, Any]) -> None:
    audit.record(db, action=action, outcome="success", request=request, actor=user, target_type=target_type, target_id=target, details=details)


def _alert_ref(a: Alert) -> dict[str, Any]:
    return {"public_id": a.public_id, "title": a.title, "severity": a.severity, "priority": a.priority, "status": a.status,
            "rule_id": a.rule_id, "created_at": a.created_at, "resolution": a.resolution, "entity_user": a.entity_user,
            "entity_host": a.entity_host}


def _inv_ref(i: Investigation | None) -> dict[str, Any] | None:
    if i is None:
        return None
    return {"public_id": i.public_id, "analyst": _user_ref(i.analyst), "verdict": i.verdict if i.submitted_at else None,
            "escalated": bool(i.escalate) if i.submitted_at else None, "submitted_at": i.submitted_at, "status": i.status}


# ================================================================ incidents

def _incident_summary(i: Incident) -> dict[str, Any]:
    return {"public_id": i.public_id, "title": i.title, "severity": i.severity, "status": i.status, "detected_at": i.detected_at,
            "created_at": i.created_at, "contained_at": i.contained_at, "resolved_at": i.resolved_at, "closed_at": i.closed_at,
            "owner": _user_ref(i.owner), "alert_count": len(i.alerts), "affected_hosts": i.affected_hosts or [],
            "affected_users": i.affected_users or []}


def _incident_detail(db: Session, i: Incident) -> dict[str, Any]:
    cases = list(db.scalars(select(Case).join(Case.incidents).where(Incident.id == i.id)))
    reports = list(db.scalars(select(Report).where(Report.incident_id == i.id)))
    return {
        **_incident_summary(i),
        "description": i.description, "impact": i.impact, "resolution_summary": i.resolution_summary,
        "created_by": _user_ref(i.created_by), "techniques": [mitre.serialize(mitre.TECHNIQUES[t]) for t in (i.techniques or []) if t in mitre.TECHNIQUES],
        "investigation": _inv_ref(i.investigation),
        "alerts": [_alert_ref(a) for a in i.alerts],
        "updates": [{"kind": u.kind, "from_status": u.from_status, "to_status": u.to_status, "note": u.note, "details": u.details or {},
                     "created_at": u.created_at, "actor": _user_ref(u.actor)} for u in i.updates],
        "cases": [{"public_id": c.public_id, "title": c.title, "status": c.status} for c in cases],
        "reports": [{"public_id": r.public_id, "title": r.title, "status": r.status} for r in reports],
        "transitions": list(svc.INCIDENT_TRANSITIONS.get(i.status, ())),
    }


def _get_incident(db: Session, public_id: str) -> Incident:
    inc = db.scalar(select(Incident).where(Incident.public_id == public_id)
                    .options(selectinload(Incident.alerts), selectinload(Incident.updates)).execution_options(populate_existing=True))
    if inc is None:
        raise api_error(404, "not_found", "Incident not found.")
    return inc


@router.get("/incidents")
def list_incidents(status: Literal["open", "all", "active", "contained", "resolved", "closed"] = "open",
                   q: str | None = Query(None, max_length=200),
                   _: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    stmt = select(Incident).options(selectinload(Incident.alerts), selectinload(Incident.owner))
    if status == "open":
        stmt = stmt.where(Incident.status.in_([IncidentStatus.ACTIVE.value, IncidentStatus.CONTAINED.value]))
    elif status != "all":
        stmt = stmt.where(Incident.status == status)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(Incident.title).like(like), func.lower(Incident.public_id).like(like)))
    rows = list(db.scalars(stmt.order_by(Incident.created_at.desc()).limit(500)))
    counts = dict(db.execute(select(Incident.status, func.count()).group_by(Incident.status)).all())
    return {"items": [_incident_summary(i) for i in rows], "counts": {s.value: counts.get(s.value, 0) for s in IncidentStatus}}


@router.get("/incidents/{public_id}")
def get_incident(public_id: str, _: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    return _incident_detail(db, _get_incident(db, public_id))


class IncidentStatusBody(StrictModel):
    status: Literal["active", "contained", "resolved", "closed"]
    note: str = Field(min_length=10, max_length=4000)


@router.post("/incidents/{public_id}/status")
def incident_status(public_id: str, body: IncidentStatusBody, request: Request,
                    user: User = Depends(require_permission(Permission.INCIDENTS_MANAGE)), db: Session = Depends(get_db)):
    inc = _get_incident(db, public_id)
    if body.status == "resolved" and len(body.note) < 30:
        raise api_error(422, "resolution_too_short", "Describe how the incident was resolved (at least 30 characters).")
    prev = inc.status
    try:
        svc.change_incident_status(db, inc, user, body.status, body.note)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "incident.status", "incident", public_id, {"from": prev, "to": body.status})
    db.commit()
    return _incident_detail(db, _get_incident(db, public_id))


class IncidentNoteBody(StrictModel):
    kind: Literal["note", "containment"] = "note"
    text: str = Field(min_length=5, max_length=4000)


@router.post("/incidents/{public_id}/updates")
def incident_update(public_id: str, body: IncidentNoteBody, request: Request,
                    user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inc = _get_incident(db, public_id)
    if body.kind == "containment" and not has_permission(user.role, Permission.INCIDENTS_MANAGE):
        raise api_error(403, "forbidden", "Only the incident handler (senior analyst) records containment actions.")
    try:
        (svc.add_containment if body.kind == "containment" else svc.add_incident_note)(db, inc, user, body.text)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, f"incident.{body.kind}", "incident", public_id, {})
    db.commit()
    return _incident_detail(db, _get_incident(db, public_id))


class IncidentEditBody(StrictModel):
    severity: SeverityValue | None = None
    owner_id: str | None = None
    impact: str | None = Field(None, max_length=4000)
    description: str | None = Field(None, max_length=4000)
    affected_hosts: list[str] | None = Field(None, max_length=50)
    affected_users: list[str] | None = Field(None, max_length=50)


@router.patch("/incidents/{public_id}")
def edit_incident(public_id: str, body: IncidentEditBody, request: Request,
                  user: User = Depends(require_permission(Permission.INCIDENTS_MANAGE)), db: Session = Depends(get_db)):
    inc = _get_incident(db, public_id)
    if inc.status == IncidentStatus.CLOSED:
        raise api_error(409, "incident_closed", "Closed incidents cannot be changed.")
    changed: list[str] = []
    data = body.model_dump(exclude_unset=True)
    if "owner_id" in data:
        owner = db.scalar(select(User).where(User.public_id == data.pop("owner_id"),
                                             same_workspace(db, User.workspace_id))) if body.owner_id else None
        if body.owner_id and (owner is None or not owner.is_active):
            raise api_error(404, "not_found", "Analyst not found.")
        if (owner.id if owner else None) != inc.owner_id:
            inc.owner_id = owner.id if owner else None
            svc._incident_update(db, inc, user, "owner", f"Owner: {owner.full_name if owner else 'none'}")
            changed.append("owner")
    for key, value in data.items():
        if value is None:
            continue
        if key in ("affected_hosts", "affected_users"):
            value = svc._uniq(v.strip()[:120] for v in value)
        if getattr(inc, key) != value:
            if key == "severity":
                svc._incident_update(db, inc, user, "note", f"Severity {inc.severity} → {value}")
            setattr(inc, key, value)
            changed.append(key)
    if not changed:
        raise api_error(422, "no_change", "Nothing to update.")
    _audit(db, request, user, "incident.update", "incident", public_id, {"fields": changed})
    db.commit()
    return _incident_detail(db, _get_incident(db, public_id))


# ================================================================ cases

def _get_case(db: Session, public_id: str) -> Case:
    case = db.scalar(select(Case).where(Case.public_id == public_id)
                     .options(selectinload(Case.alerts), selectinload(Case.incidents), selectinload(Case.evidence),
                              selectinload(Case.entries).selectinload(CaseEntry.actor)).execution_options(populate_existing=True))
    if case is None:
        raise api_error(404, "not_found", "Case not found.")
    return case


def _can_edit_case(case: Case, user: User) -> bool:
    return case.owner_id == user.id or has_permission(user.role, Permission.INCIDENTS_MANAGE)


def _case_summary(c: Case) -> dict[str, Any]:
    return {"public_id": c.public_id, "title": c.title, "severity": c.severity, "status": c.status, "owner": _user_ref(c.owner),
            "created_at": c.created_at, "updated_at": c.updated_at, "closed_at": c.closed_at, "alert_count": len(c.alerts),
            "incident_count": len(c.incidents), "evidence_count": len(c.evidence), "final_verdict": c.final_verdict}


def _case_detail(db: Session, c: Case, user: User) -> dict[str, Any]:
    invs = svc.case_investigations(db, c)
    evidence_ids = {e.id for e in c.evidence}
    available = [e for i in invs for e in i.evidence if not e.retracted_at and e.id not in evidence_ids]
    reports = list(db.scalars(select(Report).where(Report.case_id == c.id).order_by(Report.created_at)))
    return {
        **_case_summary(c),
        "description": c.description, "final_assessment": c.final_assessment, "created_by": _user_ref(c.created_by),
        "closed_by": _user_ref(c.closed_by),
        "alerts": [_alert_ref(a) for a in c.alerts],
        "incidents": [_incident_summary(i) for i in c.incidents],
        "investigations": [_inv_ref(i) for i in invs],
        "evidence": [{"public_id": e.public_id, "evidence_type": e.evidence_type, "description": e.description, "source": e.source,
                      "source_ref": e.source_ref, "collected_at": e.collected_at, "collected_by": _user_ref(e.collected_by),
                      "sha256": e.sha256, "investigation": e.investigation.public_id} for e in c.evidence],
        "available_evidence": [{"public_id": e.public_id, "evidence_type": e.evidence_type, "description": e.description,
                                "investigation": e.investigation.public_id} for e in available],
        "entries": [{"kind": e.kind, "text": e.text, "details": e.details or {}, "created_at": e.created_at, "actor": _user_ref(e.actor)}
                    for e in c.entries],
        "reports": [{"public_id": r.public_id, "title": r.title, "status": r.status, "quality_score": r.quality_score} for r in reports],
        "can_edit": _can_edit_case(c, user) and c.status != "closed",
        "can_reopen": c.status == "closed" and has_permission(user.role, Permission.INCIDENTS_MANAGE),
    }


@router.get("/cases")
def list_cases(status: Literal["open", "closed", "all"] = "open", mine: bool = False, q: str | None = Query(None, max_length=200),
               user: User = Depends(require_permission(Permission.CASES_MANAGE)), db: Session = Depends(get_db)):
    stmt = select(Case).options(selectinload(Case.alerts), selectinload(Case.incidents), selectinload(Case.evidence), selectinload(Case.owner))
    if status == "open":
        stmt = stmt.where(Case.status != "closed")
    elif status == "closed":
        stmt = stmt.where(Case.status == "closed")
    if mine:
        stmt = stmt.where(Case.owner_id == user.id)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(Case.title).like(like), func.lower(Case.public_id).like(like)))
    rows = list(db.scalars(stmt.order_by(Case.updated_at.desc()).limit(500)))
    return {"items": [_case_summary(c) for c in rows]}


class CaseCreateBody(StrictModel):
    title: str = Field(min_length=5, max_length=200)
    description: str = Field(min_length=10, max_length=8000)
    severity: SeverityValue | None = None
    alert_ids: list[str] = Field(default_factory=list, max_length=100)
    incident_ids: list[str] = Field(default_factory=list, max_length=50)


@router.post("/cases", status_code=201)
def create_case(body: CaseCreateBody, request: Request, user: User = Depends(require_permission(Permission.CASES_MANAGE)),
                db: Session = Depends(get_db)):
    try:
        case = svc.create_case(db, user, title=body.title, description=body.description, severity=body.severity,
                               alert_ids=body.alert_ids, incident_ids=body.incident_ids)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.create", "case", case.public_id, {"alerts": body.alert_ids, "incidents": body.incident_ids})
    db.commit()
    return _case_detail(db, _get_case(db, case.public_id), user)


@router.get("/cases/{public_id}")
def get_case(public_id: str, user: User = Depends(require_permission(Permission.CASES_MANAGE)), db: Session = Depends(get_db)):
    return _case_detail(db, _get_case(db, public_id), user)


def _editable(db: Session, public_id: str, user: User) -> Case:
    case = _get_case(db, public_id)
    if not _can_edit_case(case, user):
        raise api_error(403, "forbidden", "Only the case owner or a senior analyst can change this case.")
    return case


class CaseEditBody(StrictModel):
    title: str | None = Field(None, min_length=5, max_length=200)
    description: str | None = Field(None, min_length=10, max_length=8000)
    severity: SeverityValue | None = None
    status: Literal["open", "in_progress", "pending_review"] | None = None


@router.patch("/cases/{public_id}")
def edit_case(public_id: str, body: CaseEditBody, request: Request, user: User = Depends(require_permission(Permission.CASES_MANAGE)),
              db: Session = Depends(get_db)):
    case = _editable(db, public_id, user)
    try:
        svc.update_case(db, case, user, body.model_dump(exclude_unset=True))
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.update", "case", public_id, {"fields": list(body.model_dump(exclude_unset=True))})
    db.commit()
    return _case_detail(db, _get_case(db, public_id), user)


class CaseLinkBody(StrictModel):
    alert_ids: list[str] = Field(default_factory=list, max_length=100)
    incident_ids: list[str] = Field(default_factory=list, max_length=50)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)


@router.post("/cases/{public_id}/links")
def link_case(public_id: str, body: CaseLinkBody, request: Request, user: User = Depends(require_permission(Permission.CASES_MANAGE)),
              db: Session = Depends(get_db)):
    case = _editable(db, public_id, user)
    if not (body.alert_ids or body.incident_ids or body.evidence_ids):
        raise api_error(422, "no_change", "Nothing to link.")
    try:
        svc.link_case(db, case, user, alert_ids=body.alert_ids, incident_ids=body.incident_ids, evidence_ids=body.evidence_ids)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.link", "case", public_id, body.model_dump())
    db.commit()
    return _case_detail(db, _get_case(db, public_id), user)


class CaseUnlinkBody(StrictModel):
    kind: Literal["alert", "incident", "evidence"]
    public_id: str = Field(max_length=32)
    reason: str = Field(min_length=5, max_length=500)


@router.post("/cases/{public_id}/unlink")
def unlink_case(public_id: str, body: CaseUnlinkBody, request: Request, user: User = Depends(require_permission(Permission.CASES_MANAGE)),
                db: Session = Depends(get_db)):
    case = _editable(db, public_id, user)
    try:
        svc.unlink_case(db, case, user, body.kind, body.public_id, body.reason)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.unlink", "case", public_id, body.model_dump())
    db.commit()
    return _case_detail(db, _get_case(db, public_id), user)


class CaseNoteBody(StrictModel):
    text: str = Field(min_length=5, max_length=8000)


@router.post("/cases/{public_id}/notes")
def case_note(public_id: str, body: CaseNoteBody, request: Request, user: User = Depends(require_permission(Permission.CASES_MANAGE)),
              db: Session = Depends(get_db)):
    case = _get_case(db, public_id)  # any analyst on the case board may add notes
    try:
        svc.add_case_note(db, case, user, body.text)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.note", "case", public_id, {})
    db.commit()
    return _case_detail(db, _get_case(db, public_id), user)


class CaseCloseBody(StrictModel):
    verdict: Literal["true_positive", "false_positive", "benign_positive", "inconclusive"]
    assessment: str = Field(min_length=50, max_length=8000)


@router.post("/cases/{public_id}/close")
def close_case(public_id: str, body: CaseCloseBody, request: Request, user: User = Depends(require_permission(Permission.CASES_MANAGE)),
               db: Session = Depends(get_db)):
    case = _editable(db, public_id, user)
    try:
        svc.close_case(db, case, user, body.verdict, body.assessment)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.close", "case", public_id, {"verdict": body.verdict})
    db.commit()
    return _case_detail(db, _get_case(db, public_id), user)


class ReasonBody(StrictModel):
    reason: str = Field(min_length=5, max_length=1000)


@router.post("/cases/{public_id}/reopen")
def reopen_case(public_id: str, body: ReasonBody, request: Request, user: User = Depends(require_permission(Permission.INCIDENTS_MANAGE)),
                db: Session = Depends(get_db)):
    case = _get_case(db, public_id)
    try:
        svc.reopen_case(db, case, user, body.reason)
    except svc.RecordError as e:
        raise _fail(e)
    _audit(db, request, user, "case.reopen", "case", public_id, {"reason": body.reason})
    db.commit()
    return _case_detail(db, _get_case(db, public_id), user)


@router.get("/cases-link-options")
def link_options(q: str | None = Query(None, max_length=100), _: User = Depends(require_permission(Permission.CASES_MANAGE)),
                 db: Session = Depends(get_db)):
    """Recent alerts and incidents to pick from when creating or linking a case."""
    a_stmt = select(Alert)
    i_stmt = select(Incident)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        a_stmt = a_stmt.where(or_(func.lower(Alert.title).like(like), func.lower(Alert.public_id).like(like)))
        i_stmt = i_stmt.where(or_(func.lower(Incident.title).like(like), func.lower(Incident.public_id).like(like)))
    alerts = list(db.scalars(a_stmt.order_by(Alert.created_at.desc()).limit(40)))
    incidents = list(db.scalars(i_stmt.order_by(Incident.created_at.desc()).limit(20)))
    return {"alerts": [_alert_ref(a) for a in alerts],
            "incidents": [{"public_id": i.public_id, "title": i.title, "severity": i.severity, "status": i.status} for i in incidents]}

