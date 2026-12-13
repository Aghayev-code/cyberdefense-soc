"""Incident and case management (Phase 6).

Incidents are raised automatically when an investigation is submitted with an escalation. Their
lifecycle is Active -> Contained -> Resolved -> Closed. Resolving an incident resolves the escalated
alerts behind it. Cases group alerts, incidents and evidence for documentation and reporting.
"""
from __future__ import annotations

from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import AlertStatus, IncidentStatus, Severity
from app.core.time import utcnow
from app.models import Alert, AlertActivity, Case, CaseEntry, EvidenceItem, Incident, IncidentUpdate, Investigation, User

SEVERITY_ORDER = [s.value for s in (Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)]

INCIDENT_TRANSITIONS: dict[str, tuple[str, ...]] = {
    IncidentStatus.ACTIVE: (IncidentStatus.CONTAINED, IncidentStatus.RESOLVED),
    IncidentStatus.CONTAINED: (IncidentStatus.ACTIVE, IncidentStatus.RESOLVED),
    IncidentStatus.RESOLVED: (IncidentStatus.CLOSED, IncidentStatus.ACTIVE),
    IncidentStatus.CLOSED: (),
}

CASE_STATUSES = ("open", "in_progress", "pending_review", "closed")
CASE_VERDICTS = ("true_positive", "false_positive", "benign_positive", "inconclusive")


class RecordError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def max_severity(values: Iterable[str]) -> str:
    vals = [v for v in values if v in SEVERITY_ORDER]
    return max(vals, key=SEVERITY_ORDER.index) if vals else Severity.MEDIUM.value


def _uniq(values: Iterable[str | None]) -> list[str]:
    out: list[str] = []
    for v in values:
        if v and v not in out:
            out.append(v)
    return out


# ---------------------------------------------------------------- incidents

def _incident_update(db: Session, inc: Incident, actor: User | None, kind: str, note: str = "", *,
                     from_status: str | None = None, details: dict[str, Any] | None = None) -> IncidentUpdate:
    u = IncidentUpdate(incident_id=inc.id, actor_id=actor.id if actor else None, kind=kind, note=note,
                       from_status=from_status, to_status=inc.status if from_status is not None else None, details=details or {})
    db.add(u)
    return u


def create_from_investigation(db: Session, inv: Investigation, user: User) -> Incident:
    existing = db.scalar(select(Incident).where(Incident.investigation_id == inv.id))
    if existing:
        return existing
    alert: Alert = inv.alert
    severity = alert.severity
    if alert.priority == "P1":  # business-critical context raises the floor
        severity = max_severity([severity, Severity.HIGH.value])
    hosts = _uniq([alert.entity_host] + [e.event.hostname for e in inv.evidence if e.event_id and e.event and not e.retracted_at])
    users = _uniq([alert.entity_user] + [e.event.username for e in inv.evidence if e.event_id and e.event and not e.retracted_at])
    now = utcnow()
    inc = Incident(title=alert.title, severity=severity, status=IncidentStatus.ACTIVE.value, investigation_id=inv.id,
                   detected_at=alert.first_event_at or alert.created_at, created_at=now, created_by_id=user.id,
                   description=inv.escalation_reason or "", affected_hosts=hosts[:20], affected_users=users[:20],
                   techniques=list(inv.mitre_selected or alert.mitre or []), impact="")
    inc.alerts.append(alert)
    db.add(inc)
    db.flush()
    _incident_update(db, inc, user, "created", f"Raised from {inv.public_id} ({alert.public_id}).",
                     details={"investigation": inv.public_id, "alert": alert.public_id})
    db.add(AlertActivity(alert_id=alert.id, actor_id=user.id, action="incident_created", note="",
                         details={"incident": inc.public_id}))
    _transfer_workspace(db, inc, inv, user)
    return inc


def _transfer_workspace(db: Session, inc: Incident, inv: Investigation, user: User) -> None:
    """Carry the analyst's workspace into the incident: other alerts that contain the collected or judged-meaningful
    events, the findings with their supporting evidence, and the conclusion's timeline and next steps."""
    from app.models import Event, alert_events

    event_ids = {e.event_id for e in inv.evidence if e.event_id and not e.retracted_at}
    meaningful = [k for k, v in (inv.correlation_judgements or {}).items() if v.get("meaningful") is True]
    if meaningful:
        event_ids |= set(db.scalars(select(Event.id).where(Event.public_id.in_(meaningful))))
    linked = []
    if event_ids:
        # DISTINCT on ids only: PostgreSQL has no equality operator for the alert's JSON columns.
        ids = select(alert_events.c.alert_id).where(alert_events.c.event_id.in_(event_ids),
                                                    alert_events.c.alert_id != inv.alert_id).distinct()
        for a in db.scalars(select(Alert).where(Alert.id.in_(ids)).order_by(Alert.id)):
            if a not in inc.alerts:
                inc.alerts.append(a)
                linked.append(a.public_id)
    if linked:
        _incident_update(db, inc, user, "note", f"Related alerts linked from the investigation's evidence: {', '.join(sorted(linked))}.",
                         details={"alerts": sorted(linked)})
    lines = []
    for f in inv.findings or []:
        ev = [e.public_id for e in inv.evidence if not e.retracted_at and f["id"] in (e.finding_ids or [])]
        lines.append(f"{f['id']}: {f['text']}" + (f" (evidence {', '.join(ev)})" if ev else " (no evidence linked)"))
    if lines:
        _incident_update(db, inc, user, "note", "Analyst findings:\n" + "\n".join(lines), details={"findings": len(lines)})
    concl = inv.conclusion or {}
    for key, title in (("timeline_findings", "Timeline from the investigation"), ("next_steps", "Recommended next steps")):
        if (concl.get(key) or "").strip():
            _incident_update(db, inc, user, "note", f"{title}:\n{concl[key].strip()}", details={"section": key})


def on_investigation_submitted(db: Session, inv: Investigation, user: User) -> Incident | None:
    if inv.escalate:
        return create_from_investigation(db, inv, user)
    return None


def change_incident_status(db: Session, inc: Incident, user: User, to: str, note: str) -> None:
    if to not in INCIDENT_TRANSITIONS.get(inc.status, ()):
        raise RecordError("invalid_transition", f"An incident that is {inc.status} cannot move to {to}.")
    prev, now = inc.status, utcnow()
    inc.status = to
    if to == IncidentStatus.CONTAINED:
        inc.contained_at = now
    elif to == IncidentStatus.RESOLVED:
        inc.resolved_at, inc.resolution_summary = now, note
        for a in inc.alerts:  # the escalated alerts are handled once the incident is resolved
            if a.status == AlertStatus.ESCALATED:
                a.status, a.resolved_at = AlertStatus.RESOLVED.value, now
                db.add(AlertActivity(alert_id=a.id, actor_id=user.id, action="resolved", from_status=AlertStatus.ESCALATED.value,
                                     to_status=AlertStatus.RESOLVED.value, note=f"Incident {inc.public_id} resolved.",
                                     details={"incident": inc.public_id}))
    elif to == IncidentStatus.CLOSED:
        inc.closed_at = now
    elif to == IncidentStatus.ACTIVE:  # reopened
        inc.resolved_at = inc.closed_at = None
    _incident_update(db, inc, user, "status", note, from_status=prev)


def add_containment(db: Session, inc: Incident, user: User, action: str) -> None:
    if inc.status == IncidentStatus.CLOSED:
        raise RecordError("incident_closed", "Closed incidents cannot be changed.")
    _incident_update(db, inc, user, "containment", action)


def add_incident_note(db: Session, inc: Incident, user: User, note: str) -> None:
    if inc.status == IncidentStatus.CLOSED:
        raise RecordError("incident_closed", "Closed incidents cannot be changed.")
    _incident_update(db, inc, user, "note", note)


# ---------------------------------------------------------------- cases

def _entry(db: Session, case: Case, actor: User | None, kind: str, text: str = "", details: dict[str, Any] | None = None) -> None:
    db.add(CaseEntry(case_id=case.id, actor_id=actor.id if actor else None, kind=kind, text=text, details=details or {}))


def _alerts_by_ids(db: Session, ids: Iterable[str]) -> list[Alert]:
    ids = list(dict.fromkeys(ids))
    rows = list(db.scalars(select(Alert).where(Alert.public_id.in_(ids)))) if ids else []
    missing = set(ids) - {a.public_id for a in rows}
    if missing:
        raise RecordError("not_found", f"Unknown alert(s): {', '.join(sorted(missing))}.", 404)
    return rows


def _incidents_by_ids(db: Session, ids: Iterable[str]) -> list[Incident]:
    ids = list(dict.fromkeys(ids))
    rows = list(db.scalars(select(Incident).where(Incident.public_id.in_(ids)))) if ids else []
    missing = set(ids) - {i.public_id for i in rows}
    if missing:
        raise RecordError("not_found", f"Unknown incident(s): {', '.join(sorted(missing))}.", 404)
    return rows


def create_case(db: Session, user: User, *, title: str, description: str, severity: str | None,
                alert_ids: list[str], incident_ids: list[str]) -> Case:
    alerts, incidents = _alerts_by_ids(db, alert_ids), _incidents_by_ids(db, incident_ids)
    sev = severity or max_severity([a.severity for a in alerts] + [i.severity for i in incidents])
    case = Case(title=title, description=description, severity=sev, status="open", owner_id=user.id, created_by_id=user.id)
    case.alerts.extend(alerts)
    case.incidents.extend(incidents)
    db.add(case)
    db.flush()
    _entry(db, case, user, "created", "Case opened.", {"alerts": [a.public_id for a in alerts], "incidents": [i.public_id for i in incidents]})
    return case


def ensure_editable(case: Case) -> None:
    if case.status == "closed":
        raise RecordError("case_closed", "Closed cases cannot be changed. A senior analyst can reopen it.")


def update_case(db: Session, case: Case, user: User, changes: dict[str, Any]) -> None:
    ensure_editable(case)
    done: dict[str, Any] = {}
    for key in ("title", "description", "severity"):
        if key in changes and changes[key] is not None and getattr(case, key) != changes[key]:
            done[key] = {"from": getattr(case, key) if key != "description" else None, "to": changes[key] if key != "description" else None}
            setattr(case, key, changes[key])
    status = changes.get("status")
    if status and status != case.status:
        if status == "closed":
            raise RecordError("use_close", "Close a case with a final assessment.", 422)
        _entry(db, case, user, "status", f"{case.status} → {status}", {"from": case.status, "to": status})
        case.status = status
    if done:
        _entry(db, case, user, "updated", "Updated " + ", ".join(done), {"fields": list(done)})
    case.updated_at = utcnow()


def link_case(db: Session, case: Case, user: User, *, alert_ids: list[str], incident_ids: list[str], evidence_ids: list[str]) -> None:
    ensure_editable(case)
    for a in _alerts_by_ids(db, alert_ids):
        if a not in case.alerts:
            case.alerts.append(a)
            _entry(db, case, user, "link", f"Linked alert {a.public_id}", {"alert": a.public_id})
    for i in _incidents_by_ids(db, incident_ids):
        if i not in case.incidents:
            case.incidents.append(i)
            _entry(db, case, user, "link", f"Linked incident {i.public_id}", {"incident": i.public_id})
    if evidence_ids:
        rows = list(db.scalars(select(EvidenceItem).where(EvidenceItem.public_id.in_(evidence_ids))))
        missing = set(evidence_ids) - {e.public_id for e in rows}
        if missing:
            raise RecordError("not_found", f"Unknown evidence: {', '.join(sorted(missing))}.", 404)
        for e in rows:
            if e.retracted_at:
                raise RecordError("retracted", f"{e.public_id} was retracted and cannot be attached.", 422)
            if e not in case.evidence:
                case.evidence.append(e)
                _entry(db, case, user, "evidence", f"Attached evidence {e.public_id}: {e.description}", {"evidence": e.public_id})
    case.updated_at = utcnow()


def unlink_case(db: Session, case: Case, user: User, kind: str, public_id: str, reason: str) -> None:
    ensure_editable(case)
    coll = {"alert": case.alerts, "incident": case.incidents, "evidence": case.evidence}[kind]
    item = next((x for x in coll if x.public_id == public_id), None)
    if item is None:
        raise RecordError("not_linked", f"{public_id} is not linked to this case.", 404)
    coll.remove(item)
    _entry(db, case, user, "unlink", f"Removed {kind} {public_id}: {reason}", {kind: public_id, "reason": reason})
    case.updated_at = utcnow()


def add_case_note(db: Session, case: Case, user: User, text: str) -> None:
    ensure_editable(case)
    _entry(db, case, user, "note", text)
    case.updated_at = utcnow()


def close_case(db: Session, case: Case, user: User, verdict: str, assessment: str) -> None:
    ensure_editable(case)
    if not case.alerts and not case.incidents:
        raise RecordError("empty_case", "Link at least one alert or incident before closing the case.", 422)
    case.final_verdict, case.final_assessment = verdict, assessment
    prev, now = case.status, utcnow()
    case.status, case.closed_at, case.closed_by_id, case.updated_at = "closed", now, user.id, now
    _entry(db, case, user, "assessment", assessment, {"verdict": verdict, "from": prev})


def reopen_case(db: Session, case: Case, user: User, reason: str) -> None:
    if case.status != "closed":
        raise RecordError("invalid_transition", "Only closed cases can be reopened.")
    case.status, case.closed_at, case.closed_by_id, case.updated_at = "in_progress", None, None, utcnow()
    _entry(db, case, user, "status", f"Reopened: {reason}", {"from": "closed", "to": "in_progress"})


def case_investigations(db: Session, case: Case) -> list[Investigation]:
    alert_ids = {a.id for a in case.alerts} | {a.id for i in case.incidents for a in i.alerts}
    if not alert_ids:
        return []
    return list(db.scalars(select(Investigation).where(Investigation.alert_id.in_(alert_ids)).order_by(Investigation.opened_at)))
