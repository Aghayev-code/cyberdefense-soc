"""Investigation workspace, evidence chain of custody, threat intelligence and playbooks."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field, StrictBool
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import api_error, require_permission
from app.api.routes.alerts import _get_alert, _user_ref, detail_payload
from app.core.enums import InvestigationStatus
from app.core.permissions import Permission, has_permission
from app.core.time import utcnow
from app.db.session import get_db
from app.detection import mitre
from app.investigation import correlation as corr
from app.investigation import decisions as dec
from app.investigation import skills as skill_eval
from app.investigation import intel, playbooks
from app.models import Alert, Event, EvidenceItem, Incident, Investigation, ScenarioRun, ThreatIndicator, User
from app.simulation.scenarios import BY_KEY as SCENARIO_BY_KEY
from app.schemas.common import StrictModel
from app.schemas.logs import EventSummary
from app.services import alerts as alert_svc
from app.services import audit
from app.services import incidents as incident_svc
from app.services import scenarios as scenario_svc
from app.services import investigations as svc

router = APIRouter(tags=["investigations"])


class Act:
    EVIDENCE_COLLECT = "evidence.collect"
    EVIDENCE_RETRACT = "evidence.retract"
    EVIDENCE_VERIFY = "evidence.verify"
    EVIDENCE_ANNOTATE = "evidence.annotate"
    FINDING_CHANGE = "investigation.finding"
    DECISION = "investigation.decision"
    DECISION_HINT = "investigation.decision_hint"
    SUBMIT = "investigation.submit"
    REVIEW = "investigation.review"
    UPDATE = "investigation.update"
    CORRELATION_JUDGE = "investigation.correlation_judge"
    INTEL_ADD = "intel.add"
    INTEL_UPDATE = "intel.update"


# ---------------------------------------------------------------- helpers

def _load(db: Session, public_id: str, user: User, *, write: bool = False) -> Investigation:
    inv = db.scalar(select(Investigation).where(Investigation.public_id == public_id)
                    .options(selectinload(Investigation.alert), selectinload(Investigation.analyst),
                             selectinload(Investigation.evidence).selectinload(EvidenceItem.custody),
                             selectinload(Investigation.evidence).selectinload(EvidenceItem.event))
                    .execution_options(populate_existing=True))
    if inv is None:
        raise api_error(404, "not_found", "Investigation not found.")
    own = inv.analyst_id == user.id
    if not own and not has_permission(user.role, Permission.INVESTIGATIONS_REVIEW):
        raise api_error(404, "not_found", "Investigation not found.")
    if write and not own:
        raise api_error(403, "forbidden", "Only the assigned analyst can work this investigation.")
    return inv


def _fail(e: svc.InvestigationError):
    return api_error(e.status, e.code, e.message)


def _evidence_out(e: EvidenceItem) -> dict[str, Any]:
    return {
        "public_id": e.public_id, "evidence_type": e.evidence_type, "source": e.source, "source_ref": e.source_ref,
        "content": e.content, "description": e.description, "related_finding": e.related_finding,
        "collected_at": e.collected_at, "collected_by": _user_ref(e.collected_by), "sha256": e.sha256,
        "retracted_at": e.retracted_at, "retraction_reason": e.retraction_reason,
        "relevance": e.relevance, "important": bool(e.important), "analyst_notes": e.analyst_notes or "",
        "finding_ids": list(e.finding_ids or []),
        "observed_at": e.event.timestamp if e.event else None,
        "username": e.event.username if e.event else None, "hostname": e.event.hostname if e.event else None,
        "custody": [{"action": c.action, "at": c.at, "actor": _user_ref(c.actor), "sha256": c.sha256, "details": c.details or {}}
                    for c in e.custody],
    }


def _endpoint(db: Session, *, ip: str | None = None, host: str | None = None) -> dict[str, Any] | None:
    if not ip and not host:
        return None
    asset = alert_svc.asset_for(db, host, ip)
    out: dict[str, Any] = {"ip": ip, "hostname": host, "internal": alert_svc.is_internal(ip) if ip else None,
                           "asset": ({"hostname": asset.hostname, "ip_address": asset.ip_address, "asset_type": asset.asset_type,
                                      "criticality": asset.criticality, "business_function": asset.business_function,
                                      "network_zone": asset.network_zone, "owner": asset.owner, "os": asset.os, "notes": asset.notes}
                                     if asset else None)}
    if ip:
        look = intel.lookup(db, ip)
        out["intel"] = {"matches": look["matches"], "summary": look["summary"], "sightings": look["sightings"]}
    return out


def _summary(inv: Investigation) -> dict[str, Any]:
    a = inv.alert
    out = {"public_id": inv.public_id, "status": inv.status, "opened_at": inv.opened_at, "submitted_at": inv.submitted_at,
           "analyst": _user_ref(inv.analyst), "alert": {"public_id": a.public_id, "title": a.title, "severity": a.severity,
                                                         "priority": a.priority, "status": a.status, "rule_id": a.rule_id},
           "verdict": None, "score_total": None, "outcome": None, "evidence_count": sum(1 for e in inv.evidence if not e.retracted_at),
           "duration_seconds": inv.duration_seconds}
    if inv.status != InvestigationStatus.OPEN:  # results only after submission
        out.update(verdict=inv.verdict, score_total=inv.score_total, outcome=inv.outcome, graded=inv.graded, escalated=inv.escalate)
    return out


def workspace(db: Session, inv: Investigation, user: User) -> dict[str, Any]:
    alert = inv.alert
    pb = playbooks.BY_KEY.get(inv.playbook_key or "")
    submitted = inv.status != InvestigationStatus.OPEN
    tl = []
    for r in svc.timeline(db, inv):
        if r["kind"] == "event":
            tl.append({"kind": "event", "at": r["at"], "in_alert": r["in_alert"], "evidence_id": r["evidence_id"],
                       "correlated": r["correlated"], "group": corr.activity_group(r["event"].event_type),
                       "event": EventSummary.model_validate(r["event"]).model_dump()})
        else:
            tl.append({"kind": r["kind"], "at": r["at"]})
    out = {
        **_summary(inv),
        "can_edit": inv.analyst_id == user.id and not submitted,
        "alert_detail": detail_payload(db, _get_alert(db, alert.public_id)),
        "playbook": playbooks.serialize(pb) if pb else None,
        "checklist": inv.checklist or {},
        "notes": inv.notes or "", "notes_updated_at": inv.notes_updated_at,
        "mitre_selected": list(inv.mitre_selected or []),
        "correlation_judgements": dict(inv.correlation_judgements or {}),
        "findings": list(inv.findings or []),
        "decisions": dec.serialize(svc.decision_family(db, inv), inv.decisions or {}),
        "conclusion": dict(inv.conclusion or {}),
        "conclusion_parts": [{"key": k, "label": label, "min": n} for k, label, n in skill_eval.CONCLUSION_PARTS],
        "mitre_catalog": [{"id": t.id, "name": t.name, "tactics": [mitre.TACTIC_NAME[x] for x in t.tactics]}
                          for t in sorted(mitre.TECHNIQUES.values(), key=lambda t: t.id)],
        "evidence": [_evidence_out(e) for e in inv.evidence],
        "timeline": tl,
        "source_info": _endpoint(db, ip=alert.entity_src_ip, host=None if alert.entity_src_ip else alert.entity_host),
        "destination_info": _endpoint(db, ip=alert.entity_dst_ip),
        "host_info": _endpoint(db, host=alert.entity_host),
        "submission": None, "evaluation": None, "review": None, "incident": None,
        "scenario": _scenario_ref(db, inv),
    }
    if submitted:
        out["submission"] = {"verdict": inv.verdict, "justification": inv.justification, "escalate": inv.escalate,
                             "escalation_reason": inv.escalation_reason, "submitted_at": inv.submitted_at,
                             "duration_seconds": inv.duration_seconds}
        out["evaluation"] = inv.evaluation
        inc = db.scalar(select(Incident).where(Incident.investigation_id == inv.id))
        out["incident"] = {"public_id": inc.public_id, "status": inc.status, "severity": inc.severity} if inc else None
        if inv.review_note:
            reviewer = db.get(User, inv.reviewed_by_id) if inv.reviewed_by_id else None
            out["review"] = {"note": inv.review_note, "at": inv.reviewed_at, "by": _user_ref(reviewer)}
    return out


# ---------------------------------------------------------------- investigations

def _scenario_ref(db: Session, inv: Investigation) -> dict[str, Any] | None:
    """The training scenario this investigation belongs to (public catalogue fields only)."""
    run = db.scalar(select(ScenarioRun).where(ScenarioRun.investigation_id == inv.id))
    if run is None or run.scenario_key not in SCENARIO_BY_KEY:
        return None
    s = SCENARIO_BY_KEY[run.scenario_key]
    return {"key": s.key, "title": s.title, "difficulty": s.difficulty, "run_id": run.public_id, "tasks": list(s.tasks)}


@router.get("/investigations")
def list_investigations(
    scope: Literal["mine", "all"] = "mine",
    status: Literal["open", "submitted", "all"] = "all",
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(50, ge=1, le=100),
    user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)),
    db: Session = Depends(get_db),
):
    conds = []
    if scope == "mine" or not has_permission(user.role, Permission.INVESTIGATIONS_REVIEW):
        conds.append(Investigation.analyst_id == user.id)
    if status == "open":
        conds.append(Investigation.status == InvestigationStatus.OPEN.value)
    elif status == "submitted":
        conds.append(Investigation.status != InvestigationStatus.OPEN.value)
    total = db.scalar(select(func.count(Investigation.id)).where(*conds)) or 0
    rows = list(db.scalars(select(Investigation).where(*conds).options(
        selectinload(Investigation.alert), selectinload(Investigation.analyst), selectinload(Investigation.evidence))
        .order_by(Investigation.opened_at.desc()).offset((page - 1) * page_size).limit(page_size)))
    return {"total": total, "page": page, "page_size": page_size, "items": [_summary(i) for i in rows]}


@router.get("/investigations/{public_id}")
def get_investigation(public_id: str, user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)),
                      db: Session = Depends(get_db)):
    return workspace(db, _load(db, public_id, user), user)


class ConclusionBody(StrictModel):
    alert_summary: str = Field("", max_length=4000)
    objective: str = Field("", max_length=4000)
    evidence_summary: str = Field("", max_length=4000)
    timeline_findings: str = Field("", max_length=4000)
    related_events: str = Field("", max_length=4000)
    reasoning: str = Field("", max_length=6000)
    next_steps: str = Field("", max_length=4000)


class WorkspaceUpdate(StrictModel):
    notes: str | None = Field(None, max_length=20_000)
    conclusion_draft: ConclusionBody | None = None
    checklist: dict[str, bool] | None = None
    mitre_selected: list[str] | None = Field(None, max_length=20)


@router.patch("/investigations/{public_id}")
def update_investigation(public_id: str, body: WorkspaceUpdate, user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)),
                         db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    if inv.status != InvestigationStatus.OPEN:
        raise api_error(409, "investigation_submitted", "This investigation has been submitted.")
    now = utcnow()
    if body.notes is not None:
        inv.notes, inv.notes_updated_at = body.notes, now
    if body.checklist is not None:
        pb = playbooks.BY_KEY.get(inv.playbook_key or "")
        valid = {c.id for c in pb.checks} if pb else set()
        unknown = set(body.checklist) - valid
        if unknown:
            raise api_error(422, "invalid_check", f"Unknown checklist item(s): {', '.join(sorted(unknown))}.")
        state = dict(inv.checklist or {})
        for k, done in body.checklist.items():
            state[k] = {"done": done, "at": now.isoformat()}
        inv.checklist = state
    if body.conclusion_draft is not None:
        inv.conclusion = body.conclusion_draft.model_dump()
    if body.mitre_selected is not None:
        unknown = [t for t in body.mitre_selected if t not in mitre.TECHNIQUES]
        if unknown:
            raise api_error(422, "invalid_technique", f"Unknown technique(s): {', '.join(unknown)}.")
        inv.mitre_selected = list(dict.fromkeys(body.mitre_selected))
    db.commit()
    return {"notes_updated_at": inv.notes_updated_at, "checklist": inv.checklist, "mitre_selected": inv.mitre_selected,
            "conclusion": inv.conclusion or {}}


@router.get("/investigations/{public_id}/correlation")
def correlation(public_id: str, field: Literal["username", "hostname", "source_ip", "destination_ip", "ip"],
                value: str = Query(min_length=1, max_length=255), minutes: int = Query(120, ge=5, le=1440),
                user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user)
    r = svc.correlate(db, inv.alert, field, value, minutes)
    collected = {e.event_id: e.public_id for e in inv.evidence if e.event_id and not e.retracted_at}
    r["events"] = [EventSummary.model_validate(e).model_dump() | {"in_alert": e.id in r["in_alert"], "evidence_id": collected.get(e.id)}
                   for e in r["events"]]
    r.pop("in_alert")
    return r


@router.get("/investigations/{public_id}/correlation/related")
def correlation_related(public_id: str, minutes: int = Query(120, ge=5, le=1440),
                        user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    """Events sharing an entity with the alert, each with the criteria that link it, a score and a confidence."""
    inv = _load(db, public_id, user)
    r = corr.related(db, inv.alert, minutes)
    collected = {e.event_id: e.public_id for e in inv.evidence if e.event_id and not e.retracted_at}
    judged = inv.correlation_judgements or {}
    items = [{"event": EventSummary.model_validate(x["event"]).model_dump(), "group": corr.activity_group(x["event"].event_type),
              "score": x["score"], "confidence": x["confidence"], "criteria": x["criteria"],
              "evidence_id": collected.get(x["event"].id), "judgement": judged.get(x["event"].public_id)} for x in r["items"]]
    return {"window_start": r["window_start"], "window_end": r["window_end"], "anchor_count": r["anchor_count"],
            "total": r["total"], "weights": corr.WEIGHTS, "time_points": [{"within_minutes": m, "points": p} for m, p in corr.TIME_POINTS],
            "thresholds": {"high": corr.HIGH, "medium": corr.MEDIUM}, "items": items}


@router.get("/investigations/{public_id}/correlation/explain")
def correlation_explain(public_id: str, a: str = Query(min_length=3, max_length=20), b: str = Query(min_length=3, max_length=20),
                        user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    """Why event b is, or is not, correlated with event a: every criterion, matched or not."""
    _load(db, public_id, user)
    ea = db.scalar(select(Event).where(Event.public_id == a))
    eb = db.scalar(select(Event).where(Event.public_id == b))
    if ea is None or eb is None:
        raise api_error(404, "not_found", "Event not found.")
    if ea.id == eb.id:
        raise api_error(422, "same_event", "Choose two different events.")
    return {"a": EventSummary.model_validate(ea).model_dump(), "b": EventSummary.model_validate(eb).model_dump(), **corr.explain_pair(ea, eb, db)}


class JudgementBody(StrictModel):
    meaningful: StrictBool | None
    note: str = Field("", max_length=500)


@router.put("/investigations/{public_id}/correlation/judgements/{event_id}")
def correlation_judge(public_id: str, event_id: str, body: JudgementBody, request: Request,
                      user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    """Record whether the analyst considers a correlated event meaningful (null clears the judgement)."""
    inv = _load(db, public_id, user, write=True)
    if inv.status != InvestigationStatus.OPEN:
        raise api_error(409, "investigation_closed", "This investigation has been submitted and can no longer be changed.")
    if db.scalar(select(Event.id).where(Event.public_id == event_id)) is None:
        raise api_error(404, "not_found", "Event not found.")
    judged = dict(inv.correlation_judgements or {})
    if body.meaningful is None:
        judged.pop(event_id, None)
    else:
        if event_id not in judged and len(judged) >= 300:
            raise api_error(422, "too_many_judgements", "Too many judged events in one investigation.")
        judged[event_id] = {"meaningful": body.meaningful, "note": body.note.strip(), "at": utcnow().isoformat()}
    inv.correlation_judgements = judged
    audit.record(db, action=Act.CORRELATION_JUDGE, outcome="success", request=request, actor=user, target_type="investigation",
                 target_id=inv.public_id, details={"event": event_id, "meaningful": body.meaningful})
    db.commit()
    return {"correlation_judgements": judged}


@router.get("/investigations/{public_id}/intel")
def investigation_intel(public_id: str, value: str = Query(min_length=2, max_length=512),
                        user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    _load(db, public_id, user)
    r = intel.lookup(db, value)
    db.commit()
    return r


# ---------------------------------------------------------------- evidence

class EventEvidence(StrictModel):
    event_id: str = Field(max_length=20)
    description: str = Field(min_length=5, max_length=2000)
    related_finding: str = Field("", max_length=300)


class IntelEvidence(StrictModel):
    value: str = Field(min_length=2, max_length=512)
    description: str = Field(min_length=5, max_length=2000)
    related_finding: str = Field("", max_length=300)


class ContextEvidence(StrictModel):
    kind: Literal["asset", "identity"]
    key: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=5, max_length=2000)
    related_finding: str = Field("", max_length=300)


class ObservationEvidence(StrictModel):
    content: str = Field(min_length=5, max_length=5000)
    description: str = Field(min_length=5, max_length=2000)
    related_finding: str = Field("", max_length=300)


class RetractBody(StrictModel):
    reason: str = Field(min_length=5, max_length=1000)


def _audit(db: Session, request: Request, user: User, action: str, target: str, details: dict[str, Any] | None = None):
    audit.record(db, action=action, outcome="success", request=request, actor=user, target_type="investigation",
                 target_id=target, details=details)


def _respond(db: Session, inv_id: str, user: User):
    return workspace(db, _load(db, inv_id, user), user)


@router.post("/investigations/{public_id}/evidence/event")
def add_event_evidence(public_id: str, body: EventEvidence, request: Request,
                       user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    ev = db.scalar(select(Event).where(Event.public_id == body.event_id))
    if ev is None:
        raise api_error(404, "not_found", "Event not found.")
    try:
        item = svc.collect_event(db, inv, user, ev, body.description, body.related_finding)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.EVIDENCE_COLLECT, public_id, {"evidence": item.public_id, "type": "log_event", "event": ev.public_id})
    db.commit()
    return _respond(db, public_id, user)


@router.post("/investigations/{public_id}/evidence/intel")
def add_intel_evidence(public_id: str, body: IntelEvidence, request: Request,
                       user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    look = intel.lookup(db, body.value)
    content = {"value": look["value"], "type": look["type"], "summary": look["summary"],
               "matches": [{k: m[k] for k in ("public_id", "verdict", "confidence", "source", "description", "tags")} for m in look["matches"]],
               "internal_sightings": {"events": look["sightings"]["events"], "hosts": look["sightings"]["hosts"]},
               "looked_up_at": look["looked_up_at"].isoformat()}
    import json
    try:
        item = svc.collect_artifact(db, inv, user, "threat_intel", "Threat intelligence lookup", look["value"][:64],
                                    json.dumps(content, indent=1, default=str), body.description, body.related_finding)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.EVIDENCE_COLLECT, public_id, {"evidence": item.public_id, "type": "threat_intel"})
    db.commit()
    return _respond(db, public_id, user)


@router.post("/investigations/{public_id}/evidence/context")
def add_context_evidence(public_id: str, body: ContextEvidence, request: Request,
                         user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    import json

    inv = _load(db, public_id, user, write=True)
    if body.kind == "asset":
        rec = alert_svc.asset_for(db, body.key, body.key)
        if rec is None:
            raise api_error(404, "not_found", "No asset inventory record for that host or address.")
        content = {k: getattr(rec, k) for k in ("hostname", "ip_address", "asset_type", "os", "criticality", "business_function",
                                                 "owner", "location", "network_zone", "notes")}
        etype, source, ref = "asset_context", "Asset inventory (CMDB)", rec.hostname
    else:
        rec = alert_svc.identity_for(db, body.key)
        if rec is None:
            raise api_error(404, "not_found", "No directory record for that account.")
        content = {k: getattr(rec, k) for k in ("username", "display_name", "department", "title", "account_type", "privileged",
                                                 "primary_host", "manager", "notes")}
        etype, source, ref = "identity_context", "Identity directory", rec.username
    try:
        item = svc.collect_artifact(db, inv, user, etype, source, ref, json.dumps(content, indent=1), body.description, body.related_finding)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.EVIDENCE_COLLECT, public_id, {"evidence": item.public_id, "type": etype})
    db.commit()
    return _respond(db, public_id, user)


@router.post("/investigations/{public_id}/evidence/observation")
def add_observation(public_id: str, body: ObservationEvidence, request: Request,
                    user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    try:
        item = svc.collect_artifact(db, inv, user, "analyst_observation", f"Analyst observation ({user.full_name})", None,
                                    body.content, body.description, body.related_finding)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.EVIDENCE_COLLECT, public_id, {"evidence": item.public_id, "type": "analyst_observation"})
    db.commit()
    return _respond(db, public_id, user)


def _evidence(inv: Investigation, evidence_id: str) -> EvidenceItem:
    item = next((e for e in inv.evidence if e.public_id == evidence_id), None)
    if item is None:
        raise api_error(404, "not_found", "Evidence item not found in this investigation.")
    return item


@router.post("/investigations/{public_id}/evidence/{evidence_id}/retract")
def retract_evidence(public_id: str, evidence_id: str, body: RetractBody, request: Request,
                     user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    item = _evidence(inv, evidence_id)
    try:
        svc.retract(db, inv, item, user, body.reason)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.EVIDENCE_RETRACT, public_id, {"evidence": evidence_id, "reason": body.reason})
    db.commit()
    return _respond(db, public_id, user)


@router.post("/investigations/{public_id}/evidence/{evidence_id}/verify")
def verify_evidence(public_id: str, evidence_id: str, request: Request,
                    user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user)
    item = _evidence(inv, evidence_id)
    ok = svc.verify(db, item, user)
    _audit(db, request, user, Act.EVIDENCE_VERIFY, public_id, {"evidence": evidence_id, "result": "intact" if ok else "mismatch"})
    db.commit()
    return {"evidence_id": evidence_id, "intact": ok, "sha256": item.sha256}


class AnnotateBody(StrictModel):
    relevance: Literal["confirmed", "supporting", "unverified", "irrelevant", "none"] | None = None
    important: StrictBool | None = None
    notes: str | None = Field(None, max_length=2000)
    finding_ids: list[Annotated[str, Field(max_length=8)]] | None = Field(None, max_length=20)


@router.patch("/investigations/{public_id}/evidence/{evidence_id}")
def annotate_evidence(public_id: str, evidence_id: str, body: AnnotateBody, request: Request,
                      user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    """Classify relevance, flag as important, keep notes and link the item to findings. The snapshot is untouched."""
    inv = _load(db, public_id, user, write=True)
    item = _evidence(inv, evidence_id)
    try:
        changes = svc.annotate(db, inv, item, user, relevance=None if body.relevance == "none" else body.relevance,
                               clear_relevance=body.relevance == "none", important=body.important, notes=body.notes,
                               finding_ids=body.finding_ids)
    except svc.InvestigationError as e:
        raise _fail(e)
    if changes:
        _audit(db, request, user, Act.EVIDENCE_ANNOTATE, public_id, {"evidence": evidence_id, "fields": sorted(changes)})
    db.commit()
    return _respond(db, public_id, user)


class FindingBody(StrictModel):
    text: str = Field(min_length=5, max_length=300)


@router.post("/investigations/{public_id}/findings", status_code=201)
def create_finding(public_id: str, body: FindingBody, request: Request,
                   user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    try:
        f = svc.add_finding(inv, body.text)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.FINDING_CHANGE, public_id, {"finding": f["id"], "op": "add"})
    db.commit()
    return _respond(db, public_id, user)


@router.patch("/investigations/{public_id}/findings/{finding_id}")
def update_finding(public_id: str, finding_id: str, body: FindingBody, request: Request,
                   user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    try:
        svc.edit_finding(inv, finding_id, body.text)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.FINDING_CHANGE, public_id, {"finding": finding_id, "op": "edit"})
    db.commit()
    return _respond(db, public_id, user)


@router.delete("/investigations/{public_id}/findings/{finding_id}")
def remove_finding(public_id: str, finding_id: str, request: Request,
                   user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    try:
        svc.delete_finding(db, inv, finding_id, user)
    except svc.InvestigationError as e:
        raise _fail(e)
    _audit(db, request, user, Act.FINDING_CHANGE, public_id, {"finding": finding_id, "op": "delete"})
    db.commit()
    return _respond(db, public_id, user)


# ---------------------------------------------------------------- decision simulator

class DecisionBody(StrictModel):
    option: str = Field(min_length=1, max_length=4)


def _decision(db: Session, inv: Investigation, decision_id: str) -> dec.Decision:
    d = dec.find(svc.decision_family(db, inv), decision_id)
    if d is None:
        raise api_error(404, "not_found", "Decision point not found for this investigation.")
    if inv.status != InvestigationStatus.OPEN:
        raise api_error(409, "investigation_submitted", "This investigation has been submitted.")
    return d


@router.post("/investigations/{public_id}/decisions/{decision_id}")
def answer_decision(public_id: str, decision_id: str, body: DecisionBody, request: Request,
                    user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    """Record the analyst's choice at a decision point (first choice is final) and return process feedback."""
    inv = _load(db, public_id, user, write=True)
    d = _decision(db, inv, decision_id)
    state = dict(inv.decisions or {})
    st = dict(state.get(d.id) or {})
    if st.get("choice"):
        raise api_error(409, "already_answered", "This decision has already been made; its feedback is shown below it.")
    opt = next((o for o in d.options if o.id == body.option), None)
    if opt is None:
        raise api_error(422, "invalid_option", "Unknown option for this decision.")
    pts = max(0, dec.QUALITY_POINTS[opt.quality] - (dec.HINT_COST if st.get("hint_used") else 0))
    st.update(choice=opt.id, quality=opt.quality, points=pts, at=utcnow().isoformat())
    state[d.id] = st
    inv.decisions = state
    _audit(db, request, user, Act.DECISION, public_id, {"decision": d.id, "option": opt.id})
    db.commit()
    return {"decisions": dec.serialize(svc.decision_family(db, inv), state)}


@router.post("/investigations/{public_id}/decisions/{decision_id}/hint")
def decision_hint(public_id: str, decision_id: str, request: Request,
                  user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    """Reveal the mentor's hint for a decision point; costs one point of that decision."""
    inv = _load(db, public_id, user, write=True)
    d = _decision(db, inv, decision_id)
    state = dict(inv.decisions or {})
    st = dict(state.get(d.id) or {})
    if st.get("choice"):
        raise api_error(409, "already_answered", "This decision has already been made.")
    if not st.get("hint_used"):
        st["hint_used"] = True
        state[d.id] = st
        inv.decisions = state
        _audit(db, request, user, Act.DECISION_HINT, public_id, {"decision": d.id})
        db.commit()
    return {"decisions": dec.serialize(svc.decision_family(db, inv), state)}


# ---------------------------------------------------------------- submission & review

class SubmitBody(StrictModel):
    verdict: Literal["true_positive", "false_positive", "benign_positive", "inconclusive"]
    justification: str | None = Field(None, max_length=10_000)
    conclusion: ConclusionBody | None = None
    escalate: bool
    escalation_reason: str | None = Field(None, max_length=5000)


@router.post("/investigations/{public_id}/submit")
def submit(public_id: str, body: SubmitBody, request: Request,
           user: User = Depends(require_permission(Permission.INVESTIGATIONS_WORK)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user, write=True)
    try:
        ev = svc.submit(db, inv, user, verdict=body.verdict, justification=body.justification, escalate=body.escalate,
                        escalation_reason=body.escalation_reason,
                        conclusion=body.conclusion.model_dump() if body.conclusion else None)
    except (svc.InvestigationError, alert_svc.TransitionError) as e:
        raise api_error(e.status, e.code, e.message)
    _audit(db, request, user, Act.SUBMIT, public_id, {"verdict": body.verdict, "escalate": body.escalate, "score": ev["total"],
                                                       "outcome": ev["outcome"]})
    run = scenario_svc.on_investigation_submitted(db, inv)
    if run is not None:
        audit.record(db, action="scenario.complete", outcome="success", request=request, actor=user, target_type="scenario_run",
                     target_id=run.public_id, details={"scenario": run.scenario_key, "investigation": public_id})
    incident = incident_svc.on_investigation_submitted(db, inv, user)
    if incident is not None:
        audit.record(db, action="incident.create", outcome="success", request=request, actor=user, target_type="incident",
                     target_id=incident.public_id, details={"investigation": public_id, "severity": incident.severity})
    db.commit()
    return _respond(db, public_id, user)


class ReviewBody(StrictModel):
    note: str = Field(min_length=5, max_length=5000)


@router.post("/investigations/{public_id}/review")
def review(public_id: str, body: ReviewBody, request: Request,
           user: User = Depends(require_permission(Permission.INVESTIGATIONS_REVIEW)), db: Session = Depends(get_db)):
    inv = _load(db, public_id, user)
    if inv.status == InvestigationStatus.OPEN:
        raise api_error(409, "not_submitted", "Only submitted investigations can be reviewed.")
    inv.review_note, inv.reviewed_by_id, inv.reviewed_at = body.note, user.id, utcnow()
    _audit(db, request, user, Act.REVIEW, public_id)
    db.commit()
    return _respond(db, public_id, user)


# ---------------------------------------------------------------- threat intelligence

@router.get("/threat-intel/indicators")
def list_indicators(q: str | None = Query(None, max_length=200), indicator_type: str | None = Query(None, max_length=16),
                    verdict: str | None = Query(None, max_length=16),
                    _: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    intel.sync_intel(db)
    db.commit()
    conds = []
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        conds.append(func.lower(ThreatIndicator.value).like(like) | func.lower(ThreatIndicator.description).like(like))
    if indicator_type:
        conds.append(ThreatIndicator.indicator_type == indicator_type)
    if verdict:
        conds.append(ThreatIndicator.verdict == verdict)
    rows = list(db.scalars(select(ThreatIndicator).where(*conds).order_by(ThreatIndicator.verdict, ThreatIndicator.value)))
    sightings = {}
    for r in rows:
        if r.indicator_type == "ip":
            sightings[r.public_id] = db.scalar(select(func.count(Event.id)).where(
                (Event.source_ip == r.value) | (Event.destination_ip == r.value))) or 0
    return [intel.serialize(r) | {"sightings": sightings.get(r.public_id)} for r in rows]


@router.get("/threat-intel/lookup")
def lookup(value: str = Query(min_length=2, max_length=512), _: User = Depends(require_permission(Permission.ALERTS_READ)),
           db: Session = Depends(get_db)):
    r = intel.lookup(db, value)
    db.commit()
    return r


class IndicatorBody(StrictModel):
    value: str = Field(min_length=2, max_length=512)
    verdict: Literal["malicious", "suspicious", "benign", "unknown"]
    confidence: Literal["low", "medium", "high"]
    description: str = Field(min_length=5, max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=10)
    techniques: list[str] = Field(default_factory=list, max_length=10)


@router.post("/threat-intel/indicators", status_code=201)
def add_indicator(body: IndicatorBody, request: Request, user: User = Depends(require_permission(Permission.INTEL_MANAGE)),
                  db: Session = Depends(get_db)):
    kind = intel.detect_type(body.value)
    if kind is None:
        raise api_error(422, "invalid_indicator", "The value is not a recognised IP address, domain, URL or SHA-256 hash.")
    unknown = [t for t in body.techniques if t not in mitre.TECHNIQUES]
    if unknown:
        raise api_error(422, "invalid_technique", f"Unknown technique(s): {', '.join(unknown)}.")
    exists = db.scalar(select(ThreatIndicator).where(func.lower(ThreatIndicator.value) == body.value.strip().lower()))
    if exists:
        raise api_error(409, "duplicate_indicator", f"This value is already in the store as {exists.public_id}.")
    t = ThreatIndicator(public_id=intel.new_public_id(), indicator_type=kind, value=body.value.strip(), verdict=body.verdict,
                        confidence=body.confidence, source=f"Internal ({user.full_name})", description=body.description,
                        tags=[x.strip()[:32] for x in body.tags if x.strip()], techniques=body.techniques, created_by_id=user.id,
                        first_seen=utcnow())
    db.add(t)
    audit.record(db, action=Act.INTEL_ADD, outcome="success", request=request, actor=user, target_type="indicator",
                 target_id=t.public_id, details={"value": t.value, "verdict": t.verdict})
    db.commit()
    return intel.serialize(t)


class IndicatorUpdate(StrictModel):
    active: bool
    reason: str = Field(min_length=5, max_length=500)


@router.patch("/threat-intel/indicators/{public_id}")
def update_indicator(public_id: str, body: IndicatorUpdate, request: Request,
                     user: User = Depends(require_permission(Permission.INTEL_MANAGE)), db: Session = Depends(get_db)):
    t = db.scalar(select(ThreatIndicator).where(ThreatIndicator.public_id == public_id))
    if t is None:
        raise api_error(404, "not_found", "Indicator not found.")
    t.active = body.active
    audit.record(db, action=Act.INTEL_UPDATE, outcome="success", request=request, actor=user, target_type="indicator",
                 target_id=public_id, details={"active": body.active, "reason": body.reason})
    db.commit()
    return intel.serialize(t)


# ---------------------------------------------------------------- playbooks

@router.get("/playbooks")
def list_playbooks(_: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Investigation.playbook_key, func.count()).group_by(Investigation.playbook_key)).all())
    open_alerts = dict(db.execute(select(Alert.rule_id, func.count()).where(
        Alert.status.in_([s.value for s in alert_svc.OPEN_STATUSES])).group_by(Alert.rule_id)).all())
    return [playbooks.serialize(p) | {"investigations": counts.get(p.key, 0),
                                      "open_alerts": sum(open_alerts.get(r, 0) for r in p.triggers)} for p in playbooks.PLAYBOOKS]
