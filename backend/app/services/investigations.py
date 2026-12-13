"""Investigation workspace: evidence with chain of custody, correlation, timeline and mentor evaluation.

Answer keys (the simulated activity behind an alert) are read only here, at submission time, to
grade the analyst's work. Nothing derived from them is returned before the investigation is submitted.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.enums import InvestigationStatus
from app.core.time import utcnow
from app.investigation import playbooks, skills
from app.investigation.explanations import explain
from app.models import Alert, CustodyEntry, Event, EvidenceItem, Investigation, SimulatedActivity, User, alert_events
from app.services import alerts as alert_svc

VERDICTS = ("true_positive", "false_positive", "benign_positive", "inconclusive")
EVIDENCE_TYPES = ("log_event", "threat_intel", "asset_context", "identity_context", "analyst_observation")
CONTEXT_TYPES = ("threat_intel", "asset_context", "identity_context")
MIN_JUSTIFICATION = 50
CORRELATION_LIMIT = 200


class InvestigationError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


# ---------------------------------------------------------------- evidence

def _hash(item: EvidenceItem, collector: str) -> str:
    payload = {
        "type": item.evidence_type, "source": item.source, "source_ref": item.source_ref, "content": item.content,
        "description": item.description, "related_finding": item.related_finding,
        "collected_at": item.collected_at.isoformat(), "collected_by": collector,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _event_snapshot(e: Event) -> str:
    snap = {
        "event": e.public_id, "timestamp": e.timestamp.isoformat(), "category": e.category, "data_source": e.data_source,
        "event_code": e.event_code, "event_type": e.event_type, "action": e.action, "status": e.status,
        "username": e.username, "hostname": e.hostname, "source_ip": e.source_ip, "source_port": e.source_port,
        "destination_ip": e.destination_ip, "destination_port": e.destination_port, "process_name": e.process_name,
        "command_line": e.command_line, "url": e.url, "bytes_out": e.bytes_out, "bytes_in": e.bytes_in,
        "message": e.message, "raw_message": e.raw_message,
    }
    return json.dumps({k: v for k, v in snap.items() if v is not None}, ensure_ascii=False, indent=1)


def _require_open(inv: Investigation) -> None:
    if inv.status != InvestigationStatus.OPEN:
        raise InvestigationError("investigation_submitted", "This investigation has been submitted; its record can no longer change.")


def _add(db: Session, inv: Investigation, user: User, **fields) -> EvidenceItem:
    item = EvidenceItem(investigation_id=inv.id, alert_id=inv.alert_id, collected_by_id=user.id, collected_at=utcnow(), **fields)
    item.sha256 = _hash(item, user.username)
    db.add(item)
    db.flush()
    db.add(CustodyEntry(evidence_id=item.id, action="collected", actor_id=user.id, at=item.collected_at, sha256=item.sha256,
                        details={"investigation": inv.public_id}))
    return item


def collect_event(db: Session, inv: Investigation, user: User, event: Event, description: str, related_finding: str = "") -> EvidenceItem:
    _require_open(inv)
    dup = db.scalar(select(EvidenceItem.public_id).where(EvidenceItem.investigation_id == inv.id, EvidenceItem.event_id == event.id,
                                                         EvidenceItem.retracted_at.is_(None)))
    if dup:
        raise InvestigationError("duplicate_evidence", f"This event is already collected as {dup}.")
    return _add(db, inv, user, evidence_type="log_event", source=f"{event.category} · {event.data_source}",
                source_ref=event.public_id, event_id=event.id, content=_event_snapshot(event),
                description=description, related_finding=related_finding)


def collect_artifact(db: Session, inv: Investigation, user: User, evidence_type: str, source: str, source_ref: str | None,
                     content: str, description: str, related_finding: str = "") -> EvidenceItem:
    _require_open(inv)
    if evidence_type not in EVIDENCE_TYPES or evidence_type == "log_event":
        raise InvestigationError("invalid_type", "Unsupported evidence type.", 422)
    return _add(db, inv, user, evidence_type=evidence_type, source=source, source_ref=source_ref, content=content,
                description=description, related_finding=related_finding)


def retract(db: Session, inv: Investigation, item: EvidenceItem, user: User, reason: str) -> None:
    _require_open(inv)
    if item.retracted_at:
        raise InvestigationError("already_retracted", "This evidence item is already retracted.")
    item.retracted_at, item.retraction_reason = utcnow(), reason
    db.add(CustodyEntry(evidence_id=item.id, action="retracted", actor_id=user.id, at=item.retracted_at, sha256=item.sha256,
                        details={"reason": reason}))


def verify(db: Session, item: EvidenceItem, user: User) -> bool:
    collector = item.collected_by.username if item.collected_by else ""
    ok = _hash(item, collector) == item.sha256
    db.add(CustodyEntry(evidence_id=item.id, action="verified", actor_id=user.id, at=utcnow(), sha256=item.sha256,
                        details={"result": "intact" if ok else "mismatch"}))
    return ok


# ---------------------------------------------------------------- correlation & timeline

CORRELATION_FIELDS = {"username": Event.username, "hostname": Event.hostname, "source_ip": Event.source_ip,
                      "destination_ip": Event.destination_ip, "ip": None}


def correlation_window(alert: Alert, minutes: int) -> tuple[datetime, datetime]:
    start = (alert.first_event_at or alert.created_at) - timedelta(minutes=minutes)
    end = (alert.last_event_at or alert.created_at) + timedelta(minutes=minutes)
    return start, end


def correlate(db: Session, alert: Alert, field: str, value: str, minutes: int) -> dict[str, Any]:
    start, end = correlation_window(alert, minutes)
    v = value.strip()
    if field == "ip":
        cond = or_(Event.source_ip == v, Event.destination_ip == v)
    elif field == "hostname":
        short = alert_svc.short_hostname(v)
        cond = or_(func.lower(Event.hostname) == v.lower(), func.lower(Event.hostname) == short,
                   func.lower(Event.hostname).like(short + ".%"))
    elif field == "username":
        cond = func.lower(Event.username) == v.lower()
    else:
        cond = CORRELATION_FIELDS[field] == v
    base = select(Event).where(cond, Event.timestamp >= start, Event.timestamp <= end)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = list(db.scalars(base.order_by(Event.timestamp).limit(CORRELATION_LIMIT)))
    in_alert = set(db.scalars(select(alert_events.c.event_id).where(alert_events.c.alert_id == alert.id)))
    by_type = Counter(f"{e.event_code + ' ' if e.event_code else ''}{e.action}" for e in rows)
    by_category = Counter(e.category for e in rows)
    return {"field": field, "value": v, "window_start": start, "window_end": end, "total": total, "returned": len(rows),
            "by_action": [{"key": k, "count": c} for k, c in by_type.most_common(12)],
            "by_category": [{"key": k, "count": c} for k, c in by_category.most_common()],
            "events": rows, "in_alert": in_alert}


def timeline(db: Session, inv: Investigation) -> list[dict[str, Any]]:
    """Alert events, collected log events and correlated events the analyst marked meaningful, ordered by event
    time; analyst actions by their own time."""
    items: dict[int, dict[str, Any]] = {}
    for e in db.scalars(select(Event).join(alert_events, alert_events.c.event_id == Event.id)
                        .where(alert_events.c.alert_id == inv.alert_id).order_by(Event.timestamp).limit(300)):
        items[e.id] = {"kind": "event", "at": e.timestamp, "event": e, "in_alert": True, "evidence_id": None}
    for ev in inv.evidence:
        if ev.event_id and ev.retracted_at is None:
            e = db.get(Event, ev.event_id)
            row = items.setdefault(e.id, {"kind": "event", "at": e.timestamp, "event": e, "in_alert": False, "evidence_id": None})
            row["evidence_id"] = ev.public_id
    meaningful = [k for k, v in (inv.correlation_judgements or {}).items() if v.get("meaningful") is True]
    if meaningful:
        for e in db.scalars(select(Event).where(Event.public_id.in_(meaningful[:300]))):
            items.setdefault(e.id, {"kind": "event", "at": e.timestamp, "event": e, "in_alert": False, "evidence_id": None})
    for row in items.values():
        row["correlated"] = row["event"].public_id in meaningful
    out = sorted(items.values(), key=lambda r: r["at"])
    marks = [{"kind": "alert_raised", "at": inv.alert.created_at},
             {"kind": "investigation_opened", "at": inv.opened_at}]
    if inv.submitted_at:
        marks.append({"kind": "submitted", "at": inv.submitted_at})
    return sorted(out + marks, key=lambda r: r["at"])


# ---------------------------------------------------------------- ground truth & evaluation

def ground_truth(db: Session, alert_id: int) -> SimulatedActivity | None:
    rows = db.execute(select(Event.simulation_id, func.count()).join(alert_events, alert_events.c.event_id == Event.id)
                      .where(alert_events.c.alert_id == alert_id, Event.simulation_id.is_not(None))
                      .group_by(Event.simulation_id).order_by(func.count().desc())).first()
    return db.get(SimulatedActivity, rows[0]) if rows else None


OUTCOMES = {
    "correct_strong": ("Correct conclusion, strong evidence", "Doğru nəticə, güclü sübut"),
    "correct_weak": ("Correct conclusion, weak justification", "Doğru nəticə, zəif əsaslandırma"),
    "incorrect_conclusion": ("Incorrect conclusion", "Yanlış nəticə"),
    "incomplete": ("Incomplete investigation", "Natamam araşdırma"),
    "incorrect_escalation": ("Incorrect escalation: escalation was required", "Yanlış eskalasiya qərarı: eskalasiya tələb olunurdu"),
    "unnecessary_escalation": ("Unnecessary escalation", "Lazımsız eskalasiya"),
    "ungraded": ("Not graded: this data has no answer key", "Qiymətləndirilmədi: bu məlumat üçün cavab açarı yoxdur"),
}
_V_AZ = {"true_positive": "True Positive", "false_positive": "False Positive", "benign_positive": "Benign Positive", "inconclusive": "Inconclusive"}


def _c(en: str, az: str) -> dict[str, str]:
    return {"en": en, "az": az}


def _identifiers(facts: dict[str, Any], alert: Alert) -> list[str]:
    vals = [v for k, v in facts.items() if isinstance(v, str) and k != "key_points" and len(v) >= 3]
    if not vals:
        vals = [v for v in (alert.entity_user, alert.entity_host, alert.entity_src_ip, alert.entity_dst_ip) if v]
    return list(dict.fromkeys(vals))


def _mitre_overlap(selected: list[str], mapped: list[str]) -> bool:
    for s in selected:
        for m in mapped:
            if s == m or s.split(".")[0] == m.split(".")[0]:
                return True
    return False


def evaluate(db: Session, inv: Investigation) -> dict[str, Any]:
    alert = inv.alert
    sim = ground_truth(db, alert.id)
    facts = (sim.key_facts or {}) if sim else {}
    evidence = [e for e in inv.evidence if e.retracted_at is None]
    log_ev = [e for e in evidence if e.evidence_type == "log_event" and e.event_id]
    alert_event_ids = set(db.scalars(select(alert_events.c.event_id).where(alert_events.c.alert_id == alert.id)))
    strengths, improvements = [], []

    # ---- evidence (30)
    if sim:
        sim_event_ids = set(db.scalars(select(Event.id).where(Event.simulation_id == sim.id)))
        relevant = [e for e in log_ev if e.event_id in sim_event_ids]
        beyond_available = bool(sim_event_ids - alert_event_ids)
    else:
        relevant, beyond_available = list(log_ev), True
    beyond = [e for e in relevant if e.event_id not in alert_event_ids]
    ev_rel = round(12 * min(1.0, len(relevant) / 3))
    ev_pivot = 10 if (beyond or (not beyond_available and relevant)) else 0
    ev_ctx = 5 if any(e.evidence_type in CONTEXT_TYPES for e in evidence) else 0
    ev_prec = 3 if log_ev and len(relevant) / len(log_ev) >= 0.7 else 0
    ev_score = ev_rel + ev_pivot + ev_ctx + ev_prec
    if ev_pivot:
        strengths.append(_c("You pivoted beyond the alert and collected related events it did not contain.",
                            "Alertin özündən kənara çıxıb, onun daxil etmədiyi əlaqəli eventləri topladın."))
    elif beyond_available:
        improvements.append(_c("Use Event Correlation to pivot on the user, host and IPs: the deciding facts were in events outside the alert.",
                               "Event Correlation ilə istifadəçi, host və IP üzrə pivot et: həlledici faktlar alertdən kənar eventlərdə idi."))
    if not ev_ctx:
        improvements.append(_c("Add context evidence (threat intel lookup, asset or identity record) to support your reasoning.",
                               "Əsaslandırmanı gücləndirmək üçün kontekst sübutu əlavə et (threat intel, asset və ya identity qeydi)."))
    if log_ev and not ev_prec:
        improvements.append(_c("Several collected events were unrelated to the activity. Collect what supports a finding, not everything.",
                               "Toplanan eventlərin bir neçəsi fəaliyyətlə əlaqəsiz idi. Hər şeyi yox, nəticəni dəstəkləyən sübutu topla."))
    if len(relevant) >= 3:
        strengths.append(_c("Your log evidence covers the key events.", "Log sübutların əsas eventləri əhatə edir."))

    # ---- justification (30)
    text = f"{inv.justification or ''}\n{inv.escalation_reason or ''}"
    low = text.lower()
    ids = _identifiers(facts, alert)
    mentioned = [i for i in ids if i.lower() in low]
    j_ids = round(10 * (len(mentioned) / len(ids))) if ids else 10
    n = len((inv.justification or "").strip())
    j_len = 8 if n >= 250 else 5 if n >= 120 else 2 if n >= MIN_JUSTIFICATION else 0
    codes = {e.event_code for e in db.scalars(select(Event).where(Event.id.in_(alert_event_ids))) if e.event_code}
    cites = bool(re.search(r"\b(EVD|EVT)-[0-9A-F]{6,}\b", text, re.I)) or any(re.search(rf"\b{re.escape(c)}\b", text) for c in codes)
    j_cite = 6 if cites else 0
    expected = sim.expected_verdict if sim else None
    selected = list(inv.mitre_selected or [])
    if expected == "true_positive" or (not sim and inv.verdict == "true_positive"):
        j_mitre = 6 if _mitre_overlap(selected, list(alert.mitre or [])) else 0
        if not j_mitre:
            improvements.append(_c("Map the activity to ATT&CK in the MITRE panel; a confirmed attack should be classified.",
                                   "MITRE panelində fəaliyyəti ATT&CK texnikası ilə əlaqələndir; təsdiqlənmiş hücum təsnif olunmalıdır."))
    else:
        j_mitre = 6 if not selected or _mitre_overlap(selected, list(alert.mitre or [])) else 3
    j_score = j_ids + j_len + j_cite + j_mitre
    if ids and len(mentioned) < len(ids):
        missing = [i for i in ids if i not in mentioned]
        improvements.append(_c(f"Name the key entities in your justification (missing: {', '.join(missing)}).",
                               f"Əsaslandırmada əsas obyektləri adı ilə qeyd et (çatışmır: {', '.join(missing)})."))
    if not cites:
        improvements.append(_c("Cite your evidence (EVD-… / EVT-… IDs or event codes) so a reviewer can follow your reasoning.",
                               "Sübutlarına istinad et (EVD-… / EVT-… ID-ləri və ya event kodları) ki, yoxlayan şəxs məntiqini izləyə bilsin."))
    if j_len >= 8 and mentioned:
        strengths.append(_c("Your justification is specific and names the entities involved.",
                            "Əsaslandırman konkretdir və əlaqəli obyektləri adı ilə göstərir."))

    # ---- classification (40) and escalation
    checklist_total = len(playbooks.BY_KEY[inv.playbook_key].checks) if inv.playbook_key in playbooks.BY_KEY else 0
    checklist_done = sum(1 for v in (inv.checklist or {}).values() if v.get("done"))
    completion = (checklist_done / checklist_total) if checklist_total else 1.0
    result: dict[str, Any] = {
        "graded": bool(sim), "verdict": inv.verdict, "escalated": bool(inv.escalate),
        "evidence_stats": {"collected": len(evidence), "log_events": len(log_ev), "relevant": len(relevant),
                           "beyond_alert": len(beyond), "context_items": sum(e.evidence_type in CONTEXT_TYPES for e in evidence)},
        "checklist": {"done": checklist_done, "total": checklist_total},
        "duration_seconds": inv.duration_seconds,
    }
    components = {
        "evidence": {"points": ev_score, "max": 30, "parts": {"relevant_events": ev_rel, "pivoting": ev_pivot, "context": ev_ctx, "precision": ev_prec}},
        "justification": {"points": j_score, "max": 30, "parts": {"key_entities": j_ids, "detail": j_len, "citations": j_cite, "mitre": j_mitre},
                          "entities_expected": ids, "entities_mentioned": mentioned},
    }
    if not sim:
        components["classification"] = {"points": None, "max": 40}
        result.update(components=components, total=None, outcome="ungraded", escalation_quality="n/a",
                      expected_verdict=None, escalation_required=None, key_points=[],
                      explanation=_c("This alert was raised on data without an answer key (for example an uploaded file), so the mentor cannot "
                                     "grade the classification. Evidence and justification were assessed on their completeness.",
                                     "Bu alert cavab açarı olmayan məlumat üzərində yaranıb (məsələn, yüklənmiş fayl), ona görə mentor təsnifatı "
                                     "qiymətləndirə bilmir. Sübut və əsaslandırma yalnız tamlıq baxımından qiymətləndirildi."))
        result["strengths"], result["improvements"] = strengths, improvements
        result["skills"] = skills.evaluate(db, inv, None, alert_event_ids=alert_event_ids, classification_points=None,
                                           escalation_quality="n/a", justification_points=j_score, evidence_points=ev_score)
        result["quality_score"] = None
        return result

    verdict = inv.verdict
    if verdict == expected:
        cls = 40
        strengths.insert(0, _c(f"Correct classification: {_V_AZ[expected]}.", f"Təsnifat düzgündür: {_V_AZ[expected]}."))
    elif expected == "true_positive" and verdict == "inconclusive" and inv.escalate:
        cls = 15
    elif {verdict, expected} == {"benign_positive", "false_positive"}:
        cls = 20
    else:
        cls = 0
    if verdict != expected:
        improvements.insert(0, _c(f"The correct classification was {_V_AZ[expected]}; you chose {_V_AZ.get(verdict, verdict)}.",
                                  f"Düzgün təsnifat {_V_AZ[expected]} idi; sən {_V_AZ.get(verdict, verdict)} seçdin."))
    components["classification"] = {"points": cls, "max": 40}

    required = bool(sim.escalation_required)
    if required and not inv.escalate:
        esc, penalty = "missed", 15
        improvements.insert(0, _c("This activity required escalation to incident response and it was not escalated.",
                                  "Bu fəaliyyət incident response-a eskalasiya tələb edirdi, amma eskalasiya edilmədi."))
    elif not required and inv.escalate:
        esc, penalty = "unnecessary", 5
        improvements.append(_c("Escalation was not needed here; unnecessary escalations consume incident-response capacity.",
                               "Burada eskalasiya lazım deyildi; lazımsız eskalasiya incident response komandasının vaxtını alır."))
    else:
        esc, penalty = "correct", 0
        strengths.append(_c("Your escalation decision was correct.", "Eskalasiya qərarın düzgün idi."))
    total = max(0, min(100, cls + ev_score + j_score - penalty))

    if verdict == "inconclusive":
        outcome = "incomplete"
    elif verdict != expected:
        outcome = "incorrect_conclusion"
    elif esc == "missed":
        outcome = "incorrect_escalation"
    elif len(evidence) < 2 or completion < 0.5:
        outcome = "incomplete"
        improvements.append(_c("Complete at least half of the playbook checks and collect at least two evidence items before concluding.",
                               "Nəticə verməzdən əvvəl playbook yoxlamalarının ən azı yarısını tamamla və ən azı iki sübut topla."))
    elif esc == "unnecessary":
        outcome = "unnecessary_escalation"
    elif ev_score >= 22 and j_score >= 20:
        outcome = "correct_strong"
    else:
        outcome = "correct_weak"

    result.update(
        components=components, total=total, escalation_quality=esc, escalation_penalty=penalty, outcome=outcome,
        expected_verdict=expected, escalation_required=required, key_points=list(facts.get("key_points", [])),
        explanation=_c(explain(sim.pattern, facts, "en"), explain(sim.pattern, facts, "az")),
        strengths=strengths, improvements=improvements,
    )
    result["skills"] = skills.evaluate(db, inv, sim, alert_event_ids=alert_event_ids, classification_points=cls,
                                       escalation_quality=esc, justification_points=j_score, evidence_points=ev_score)
    # XP is earned for quality: the rubric total and the seven skill categories count equally.
    overall = result["skills"]["overall"]
    result["quality_score"] = round((total + overall) / 2) if overall is not None else total
    return result


def submit(db: Session, inv: Investigation, user: User, *, verdict: str, justification: str | None, escalate: bool,
           escalation_reason: str | None, conclusion: dict[str, str] | None = None) -> dict[str, Any]:
    _require_open(inv)
    if verdict not in VERDICTS:
        raise InvestigationError("invalid_verdict", "Unknown verdict.", 422)
    if conclusion is not None:
        problems = skills.conclusion_problems(conclusion)
        if problems:
            raise InvestigationError("conclusion_incomplete", " ".join(problems), 422)
        inv.conclusion = {k: (conclusion.get(k) or "").strip() for k, _l, _n in skills.CONCLUSION_PARTS}
        justification = skills.compose_justification(inv.conclusion, _V_AZ[verdict])
    elif justification is None:
        raise InvestigationError("justification_required", "Write the conclusion before submitting.", 422)
    else:
        inv.conclusion = {}
    if len(justification.strip()) < MIN_JUSTIFICATION:
        raise InvestigationError("justification_required", f"Write a justification of at least {MIN_JUSTIFICATION} characters.", 422)
    if escalate and len((escalation_reason or "").strip()) < 20:
        raise InvestigationError("escalation_reason_required", "Explain why the activity is escalated (at least 20 characters).", 422)
    now = utcnow()
    inv.verdict, inv.justification, inv.escalate = verdict, justification.strip(), escalate
    inv.escalation_reason = (escalation_reason or "").strip() or None
    inv.submitted_at, inv.status = now, InvestigationStatus.SUBMITTED.value
    inv.duration_seconds = int((now - inv.opened_at).total_seconds())
    ev = evaluate(db, inv)
    sim = ground_truth(db, inv.alert_id)
    inv.simulation_id = sim.id if sim else None
    inv.graded = ev["graded"]
    inv.score_total = ev["total"]
    inv.score_classification = ev["components"]["classification"]["points"]
    inv.score_evidence = ev["components"]["evidence"]["points"]
    inv.score_justification = ev["components"]["justification"]["points"]
    inv.escalation_quality = ev["escalation_quality"]
    inv.outcome = ev["outcome"]
    inv.evaluation = ev
    note = f"Verdict {_V_AZ[verdict]} ({inv.public_id})" + (f". Escalation: {inv.escalation_reason}" if escalate else "")
    alert_svc.resolve(db, inv.alert, user, verdict, note, escalate=escalate,
                      details={"investigation": inv.public_id, "verdict": verdict})
    return ev


# ---------------------------------------------------------------- evidence annotations & findings

RELEVANCE = ("confirmed", "supporting", "unverified", "irrelevant")
MAX_FINDINGS = 20


def annotate(db: Session, inv: Investigation, item: EvidenceItem, user: User, *, relevance: str | None = None,
             clear_relevance: bool = False, important: bool | None = None, notes: str | None = None,
             finding_ids: list[str] | None = None) -> dict[str, Any]:
    """Change the analyst's annotations of an evidence item. The collected snapshot and its hash never change;
    every change is appended to the chain of custody so the history stays readable."""
    _require_open(inv)
    if item.retracted_at:
        raise InvestigationError("evidence_retracted", "A retracted evidence item can no longer be annotated.")
    changes: dict[str, Any] = {}
    if clear_relevance and item.relevance is not None:
        changes["relevance"] = {"from": item.relevance, "to": None}
        item.relevance = None
    elif relevance is not None and relevance != item.relevance:
        if relevance not in RELEVANCE:
            raise InvestigationError("invalid_relevance", "Unknown relevance class.", 422)
        changes["relevance"] = {"from": item.relevance, "to": relevance}
        item.relevance = relevance
    if important is not None and important != bool(item.important):
        changes["important"] = {"from": bool(item.important), "to": important}
        item.important = important
    if notes is not None and notes != (item.analyst_notes or ""):
        changes["notes"] = {"length": len(notes)}
        item.analyst_notes = notes
    if finding_ids is not None:
        known = {f["id"] for f in (inv.findings or [])}
        unknown = [f for f in finding_ids if f not in known]
        if unknown:
            raise InvestigationError("unknown_finding", f"Unknown finding(s): {', '.join(unknown)}.", 422)
        wanted = list(dict.fromkeys(finding_ids))
        if wanted != list(item.finding_ids or []):
            changes["findings"] = {"from": list(item.finding_ids or []), "to": wanted}
            item.finding_ids = wanted
    if changes:
        db.add(CustodyEntry(evidence_id=item.id, action="annotated", actor_id=user.id, at=utcnow(), sha256=item.sha256,
                            details=changes))
    return changes


def add_finding(inv: Investigation, text: str) -> dict[str, Any]:
    _require_open(inv)
    findings = list(inv.findings or [])
    if len(findings) >= MAX_FINDINGS:
        raise InvestigationError("too_many_findings", f"An investigation can hold at most {MAX_FINDINGS} findings.", 422)
    used = {int(f["id"][1:]) for f in findings if f["id"][1:].isdigit()}
    n = max(used, default=0) + 1
    f = {"id": f"F{n}", "text": text, "created_at": utcnow().isoformat()}
    inv.findings = [*findings, f]
    return f


def edit_finding(inv: Investigation, fid: str, text: str) -> dict[str, Any]:
    _require_open(inv)
    findings = [dict(f) for f in (inv.findings or [])]
    for f in findings:
        if f["id"] == fid:
            f["text"] = text
            inv.findings = findings
            return f
    raise InvestigationError("not_found", "Finding not found.", 404)


def delete_finding(db: Session, inv: Investigation, fid: str, user: User) -> None:
    _require_open(inv)
    findings = list(inv.findings or [])
    if not any(f["id"] == fid for f in findings):
        raise InvestigationError("not_found", "Finding not found.", 404)
    inv.findings = [f for f in findings if f["id"] != fid]
    for item in inv.evidence:
        if fid in (item.finding_ids or []) and not item.retracted_at:
            annotate(db, inv, item, user, finding_ids=[x for x in item.finding_ids if x != fid])


def decision_family(db: Session, inv: Investigation):
    """Decision points for this investigation: by its training scenario when it has its own set, otherwise by rule."""
    from app.investigation import decisions as dec
    from app.models import ScenarioRun

    key = db.scalar(select(ScenarioRun.scenario_key).where(ScenarioRun.investigation_id == inv.id))
    return dec.for_rule(inv.alert.rule_id, key)
