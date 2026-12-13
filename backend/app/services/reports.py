"""SOC incident/case reports (Phase 6).

A report has ten sections. Six are narrative and written by the analyst (executive summary, incident
overview, analysis, impact assessment, final verdict and recommended actions). Four are factual and
assembled from stored records (detection details, investigation timeline, evidence, MITRE mapping),
and the overview and impact sections are also backed by stored facts. Draft reports read live data.
Finalizing freezes a snapshot of the facts so the PDF stays reproducible, and records its SHA-256.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection import mitre
from app.investigation import playbooks
from app.models import Alert, Case, EvidenceItem, Incident, Investigation, Report
from app.reporting.pdf import PdfDocument
from app.services import alerts as alert_svc
from app.services import incidents as incident_svc

SECTIONS: list[tuple[str, str, str]] = [
    # key, title, kind
    ("executive_summary", "Executive Summary", "narrative"),
    ("incident_overview", "Incident Overview", "narrative"),
    ("detection_details", "Detection Details", "facts"),
    ("investigation_timeline", "Investigation Timeline", "facts"),
    ("evidence", "Evidence", "facts"),
    ("analysis", "Analysis", "narrative"),
    ("mitre_mapping", "MITRE ATT&CK Mapping", "facts"),
    ("impact_assessment", "Impact Assessment", "narrative"),
    ("final_verdict", "Final Verdict", "narrative"),
    ("recommended_actions", "Recommended Actions", "narrative"),
]
NARRATIVE = [k for k, _, kind in SECTIONS if kind == "narrative"]
MIN_LENGTH = {"executive_summary": 80, "incident_overview": 60, "analysis": 150, "impact_assessment": 60, "final_verdict": 40,
              "recommended_actions": 40}
GUIDANCE = {
    "executive_summary": "Two to four sentences for management: what happened, whether it was malicious, what was affected and the current status.",
    "incident_overview": "Scope of the case: affected accounts and hosts, time window, how it was detected and who handled it.",
    "analysis": "Your reasoning: the facts that support the conclusion, the hypotheses you ruled out, citing evidence IDs (EVD-…) and event codes.",
    "impact_assessment": "Business impact: which assets and data were affected, their criticality, and whether confidentiality, integrity or availability was harmed.",
    "final_verdict": "The classification (True Positive, False Positive, Benign Positive or Inconclusive) and whether it was escalated, in one or two sentences.",
    "recommended_actions": "One action per line: containment, eradication, recovery and detection improvements.",
}
VERDICT_LABEL = {"true_positive": "True Positive", "false_positive": "False Positive", "benign_positive": "Benign Positive",
                 "inconclusive": "Inconclusive"}


class ReportError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _name(u) -> str | None:
    return u.full_name if u else None


# ---------------------------------------------------------------- facts

def _scope(db: Session, report: Report) -> tuple[Case | None, list[Incident], list[Alert]]:
    case = report.case
    if case is not None:
        incidents = list(case.incidents)
        alerts = list(case.alerts)
    elif report.incident is not None:
        incidents, alerts = [report.incident], []
    else:
        incidents, alerts = [], []
    for inc in incidents:
        for a in inc.alerts:
            if a not in alerts:
                alerts.append(a)
    return case, incidents, alerts


def collect_facts(db: Session, report: Report) -> dict[str, Any]:
    case, incidents, alerts = _scope(db, report)
    alert_ids = [a.id for a in alerts]
    invs = list(db.scalars(select(Investigation).where(Investigation.alert_id.in_(alert_ids)).order_by(Investigation.opened_at))) if alert_ids else []
    submitted = [i for i in invs if i.submitted_at]
    evidence: list[EvidenceItem] = [e for i in invs for e in i.evidence if not e.retracted_at]
    if case is not None:
        evidence += [e for e in case.evidence if not e.retracted_at and e not in evidence]

    if case is not None:
        source = {"kind": "case", "public_id": case.public_id, "title": case.title, "severity": case.severity, "status": case.status,
                  "description": case.description, "created_at": _iso(case.created_at), "closed_at": _iso(case.closed_at),
                  "owner": _name(case.owner), "final_verdict": case.final_verdict, "final_assessment": case.final_assessment}
    elif incidents:
        inc = incidents[0]
        source = {"kind": "incident", "public_id": inc.public_id, "title": inc.title, "severity": inc.severity, "status": inc.status,
                  "description": inc.description, "created_at": _iso(inc.created_at), "closed_at": _iso(inc.closed_at),
                  "owner": _name(inc.owner), "final_verdict": None, "final_assessment": inc.resolution_summary}
    else:
        source = {"kind": "none", "public_id": None, "title": report.title, "severity": None, "status": None, "description": "",
                  "created_at": None, "closed_at": None, "owner": None, "final_verdict": None, "final_assessment": None}

    hosts: list[str] = []
    users: list[str] = []
    for inc in incidents:
        hosts += inc.affected_hosts or []
        users += inc.affected_users or []
    for a in alerts:
        hosts.append(a.entity_host)
        users.append(a.entity_user)
    hosts, users = incident_svc._uniq(hosts), incident_svc._uniq(users)
    assets = []
    for h in hosts:
        rec = alert_svc.asset_for(db, h, None)
        assets.append({"hostname": h, "criticality": rec.criticality if rec else "unknown",
                       "function": rec.business_function if rec else "Not in inventory", "zone": rec.network_zone if rec else ""})
    identities = []
    for u in users:
        rec = alert_svc.identity_for(db, u)
        identities.append({"username": u, "display_name": rec.display_name if rec else "Not in directory",
                           "privileged": bool(rec and rec.privileged), "account_type": rec.account_type if rec else "unknown"})

    timeline: list[dict[str, Any]] = []
    for a in alerts:
        timeline.append({"at": _iso(a.created_at), "source": "Detection", "text": f"{a.public_id} raised by {a.rule_id}: {a.title}"})
    for e in evidence:
        if e.event is not None:
            ev = e.event
            what = " ".join(x for x in [ev.event_code, ev.action] if x)
            who = ", ".join(x for x in [ev.username, ev.hostname, ev.source_ip and f"src {ev.source_ip}",
                                        ev.destination_ip and f"dst {ev.destination_ip}"] if x)
            timeline.append({"at": _iso(ev.timestamp), "source": f"Log ({e.public_id})", "text": f"{what} - {who}. {e.description}"})
    for i in submitted:
        timeline.append({"at": _iso(i.submitted_at), "source": "Investigation",
                         "text": f"{i.public_id} submitted by {_name(i.analyst)}: {VERDICT_LABEL.get(i.verdict or '', i.verdict)}"
                                 + (" (escalated)" if i.escalate else "")})
    for inc in incidents:
        for u in inc.updates:
            label = {"created": "Incident raised", "status": f"Status {u.from_status} -> {u.to_status}", "containment": "Containment",
                     "note": "Note", "owner": "Owner changed"}.get(u.kind, u.kind)
            timeline.append({"at": _iso(u.created_at), "source": inc.public_id, "text": f"{label}: {u.note}".rstrip(": ")})
    if case is not None:
        for c in case.entries:
            if c.kind in ("note", "status", "assessment"):
                timeline.append({"at": _iso(c.created_at), "source": case.public_id, "text": c.text})
    timeline.sort(key=lambda t: t["at"] or "")

    confirmed = incident_svc._uniq([t for i in submitted for t in (i.mitre_selected or [])] + [t for inc in incidents for t in (inc.techniques or [])])
    rule_mapped = incident_svc._uniq([t for a in alerts for t in (a.mitre or [])])
    techniques = []
    for tid in incident_svc._uniq(confirmed + rule_mapped):
        t = mitre.TECHNIQUES.get(tid)
        techniques.append({"id": tid, "name": t.name if t else tid, "tactics": [mitre.TACTIC_NAME[x] for x in t.tactics] if t else [],
                           "basis": "confirmed by analyst" if tid in confirmed else "detection rule mapping",
                           "alerts": [a.public_id for a in alerts if tid in (a.mitre or [])]})

    suggestions: list[str] = []
    for a in alerts:
        pb = playbooks.for_rule(a.rule_id)
        if pb:
            for s in pb.escalation_criteria[:2] + pb.documentation[:2]:
                if s not in suggestions:
                    suggestions.append(s)

    return {
        "source": source,
        "alerts": [{"public_id": a.public_id, "title": a.title, "rule_id": a.rule_id, "rule_title": a.rule.title if a.rule else a.rule_id,
                    "severity": a.severity, "priority": a.priority, "status": a.status, "created_at": _iso(a.created_at),
                    "first_event_at": _iso(a.first_event_at), "last_event_at": _iso(a.last_event_at), "event_count": a.event_count,
                    "entities": [x for x in (a.entity_user, a.entity_host, a.entity_src_ip, a.entity_dst_ip) if x],
                    "mitre": list(a.mitre or [])} for a in alerts],
        "incidents": [{"public_id": i.public_id, "title": i.title, "severity": i.severity, "status": i.status,
                       "detected_at": _iso(i.detected_at), "created_at": _iso(i.created_at), "contained_at": _iso(i.contained_at),
                       "resolved_at": _iso(i.resolved_at), "owner": _name(i.owner)} for i in incidents],
        "investigations": [{"public_id": i.public_id, "analyst": _name(i.analyst), "verdict": i.verdict, "escalated": bool(i.escalate),
                            "justification": i.justification, "submitted_at": _iso(i.submitted_at), "alert": i.alert.public_id}
                           for i in submitted],
        "evidence": [{"public_id": e.public_id, "type": e.evidence_type, "source": e.source, "source_ref": e.source_ref,
                      "description": e.description, "collected_at": _iso(e.collected_at), "collected_by": _name(e.collected_by),
                      "sha256": e.sha256, "custody": len(e.custody)} for e in evidence],
        "timeline": timeline[:120],
        "techniques": techniques,
        "assets": assets,
        "identities": identities,
        "suggested_actions": suggestions[:8],
    }


def facts_for(db: Session, report: Report) -> dict[str, Any]:
    return report.snapshot if report.status == "final" and report.snapshot else collect_facts(db, report)


# ---------------------------------------------------------------- quality

def quality(sections: dict[str, str], facts: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(cid: str, label: str, ok: bool, pts: int, partial: int = 0) -> None:
        checks.append({"id": cid, "label": label, "ok": ok, "points": pts if ok else partial, "max": pts})

    for key in NARRATIVE:
        text = (sections.get(key) or "").strip()
        title = next(t for k, t, _ in SECTIONS if k == key)
        add(f"len-{key}", f"{title} is written (at least {MIN_LENGTH[key]} characters)", len(text) >= MIN_LENGTH[key], 10,
            5 if len(text) >= MIN_LENGTH[key] // 2 else 0)
    summary = (sections.get("executive_summary") or "").lower()
    add("summary-outcome", "Executive summary states the outcome and stays under 1,500 characters",
        bool(summary) and len(summary) <= 1500 and bool(re.search(r"true positive|false positive|benign|inconclusive|malicious|compromis|incident|authori", summary)), 5)
    known = {e["public_id"] for e in facts["evidence"]}
    cited = set(re.findall(r"EVD-[0-9A-F]{10}", sections.get("analysis") or "")) & known
    add("analysis-evidence", "Analysis cites at least two collected evidence items (EVD-…)", len(cited) >= 2, 15, 8 if cited else 0)
    impact = (sections.get("impact_assessment") or "").lower()
    entities = [a["hostname"].lower() for a in facts["assets"]] + [a["hostname"].split(".")[0].lower() for a in facts["assets"]] + \
               [i["username"].lower() for i in facts["identities"]]
    add("impact-entities", "Impact assessment names an affected host or account", any(e and e in impact for e in entities), 10)
    verdicts = {VERDICT_LABEL[i["verdict"]].lower() for i in facts["investigations"] if i["verdict"] in VERDICT_LABEL}
    if facts["source"].get("final_verdict"):
        verdicts.add(VERDICT_LABEL.get(facts["source"]["final_verdict"], "").lower())
    fv = (sections.get("final_verdict") or "").lower()
    add("verdict-consistent", "Final verdict matches the recorded investigation or case verdict",
        bool(fv) and (any(v and v in fv for v in verdicts) if verdicts else True), 5)
    actions = [ln for ln in (sections.get("recommended_actions") or "").splitlines() if len(ln.strip()) >= 8]
    add("actions-count", "At least three concrete recommended actions", len(actions) >= 3, 5)
    score = sum(c["points"] for c in checks)
    return {"score": score, "max": sum(c["max"] for c in checks), "checks": checks}


# ---------------------------------------------------------------- lifecycle

def create(db: Session, user, *, case: Case | None, incident: Incident | None, title: str | None) -> Report:
    if (case is None) == (incident is None):
        raise ReportError("invalid_scope", "A report is written for exactly one case or one incident.", 422)
    src = case or incident
    report = Report(title=title or f"{'Case' if case else 'Incident'} report: {src.title}"[:200], case_id=case.id if case else None,
                    incident_id=incident.id if incident else None, sections={k: "" for k in NARRATIVE}, status="draft",
                    created_by_id=user.id)
    db.add(report)
    db.flush()
    if case is not None:
        incident_svc._entry(db, case, user, "report", f"Report {report.public_id} started.", {"report": report.public_id})
    return report


def update_sections(report: Report, sections: dict[str, str], title: str | None) -> None:
    if report.status == "final":
        raise ReportError("report_final", "Finalized reports cannot be edited.")
    unknown = set(sections) - set(NARRATIVE)
    if unknown:
        raise ReportError("unknown_section", f"Unknown section(s): {', '.join(sorted(unknown))}.", 422)
    merged = dict(report.sections or {})
    merged.update({k: v.strip() for k, v in sections.items()})
    report.sections = merged
    if title:
        report.title = title


def finalize(db: Session, report: Report, user) -> None:
    if report.status == "final":
        raise ReportError("report_final", "The report is already final.")
    empty = [t for k, t, _ in SECTIONS if k in NARRATIVE and len((report.sections or {}).get(k, "").strip()) < 20]
    if empty:
        raise ReportError("incomplete", f"Write these sections before finalizing: {', '.join(empty)}.", 422)
    facts = collect_facts(db, report)
    q = quality(report.sections or {}, facts)
    report.snapshot, report.quality_score, report.status = facts, q["score"], "final"
    from app.core.time import utcnow

    report.finalized_at = utcnow()
    report.pdf_sha256 = hashlib.sha256(render_pdf(report, facts)).hexdigest()
    if report.case is not None:
        incident_svc._entry(db, report.case, user, "report", f"Report {report.public_id} finalized (quality {q['score']}/100).",
                            {"report": report.public_id})


# ---------------------------------------------------------------- PDF

def _fmt(iso: str | None) -> str:
    if not iso:
        return "-"
    return iso.replace("T", " ")[:16] + " UTC"


def render_pdf(report: Report, facts: dict[str, Any]) -> bytes:
    src = facts["source"]
    status = "FINAL" if report.status == "final" else "DRAFT"
    doc = PdfDocument(report.title, header=f"CYBERDEFENSE SECURITY  |  SOC REPORT {report.public_id}  |  {status}  |  TRAINING LAB - SYNTHETIC DATA",
                      footer="Classification: Internal - training environment. Generated by the CyberDefense SOC simulation platform.")
    author = _name(report.created_by) or "-"
    doc.title_block(report.title, f"{(src['kind'] or '').capitalize()} {src['public_id'] or ''} - severity {src['severity'] or '-'} - status {src['status'] or '-'}",
                    [("Report ID", report.public_id), ("Status", status.lower()), ("Author", author),
                     ("Created", _fmt(_iso(report.created_at))), ("Finalized", _fmt(_iso(report.finalized_at))),
                     ("Integrity", "SHA-256 of this PDF is recorded on finalization" if report.status == "final" else "Draft - not for distribution")])
    s = report.sections or {}

    def narrative(key: str) -> None:
        text = (s.get(key) or "").strip()
        if text:
            doc.paragraph(text)
        else:
            doc.paragraph("Not written.", color=(0.6, 0.2, 0.2))

    for n, (key, title, _) in enumerate(SECTIONS, start=1):
        doc.heading(n, title)
        if key == "incident_overview":
            narrative(key)
            doc.key_values([("Source record", f"{src['public_id']} - {src['title']}"), ("Owner", src["owner"] or "-"),
                            ("Opened", _fmt(src["created_at"])), ("Closed", _fmt(src["closed_at"])),
                            ("Alerts", ", ".join(a["public_id"] for a in facts["alerts"]) or "-"),
                            ("Incidents", ", ".join(i["public_id"] for i in facts["incidents"]) or "-"),
                            ("Affected hosts", ", ".join(a["hostname"] for a in facts["assets"]) or "-"),
                            ("Affected accounts", ", ".join(i["username"] for i in facts["identities"]) or "-")])
        elif key == "detection_details":
            doc.table(["Alert", "Rule", "Severity / priority", "First - last event", "Entities"],
                      [[a["public_id"], f"{a['rule_id']} {a['rule_title']}", f"{a['severity']} / {a['priority']}",
                        f"{_fmt(a['first_event_at'])} - {_fmt(a['last_event_at'])}", ", ".join(a["entities"])] for a in facts["alerts"]],
                      [1.5, 2.2, 1.1, 2.1, 2.0], mono_cols=(0,))
        elif key == "investigation_timeline":
            doc.table(["Time (UTC)", "Source", "Activity"], [[_fmt(t["at"]).replace(" UTC", ""), t["source"], t["text"]] for t in facts["timeline"]],
                      [1.3, 1.7, 5.0])
        elif key == "evidence":
            doc.table(["ID", "Type / source", "Description", "Collected", "SHA-256"],
                      [[e["public_id"], f"{e['type'].replace('_', ' ')} - {e['source']}", e["description"],
                        f"{_fmt(e['collected_at'])} by {e['collected_by'] or '-'}", e["sha256"][:12] + "\u2026"] for e in facts["evidence"]],
                      [1.5, 1.8, 2.4, 1.6, 1.4], mono_cols=(0, 4))
            doc.paragraph("Each item was hashed at collection; its chain of custody is held in the platform.", size=8.5, color=(0.4, 0.43, 0.48))
        elif key == "mitre_mapping":
            doc.table(["Technique", "Name", "Tactic", "Basis", "Alerts"],
                      [[t["id"], t["name"], ", ".join(t["tactics"]), t["basis"], ", ".join(t["alerts"])] for t in facts["techniques"]],
                      [1.0, 2.0, 1.6, 1.6, 1.8], mono_cols=(0,))
        elif key == "impact_assessment":
            narrative(key)
            if facts["assets"]:
                doc.table(["Host", "Criticality", "Business function"], [[a["hostname"], a["criticality"], a["function"]] for a in facts["assets"]],
                          [2.2, 1.0, 3.2], mono_cols=(0,))
            if facts["identities"]:
                doc.table(["Account", "Name", "Type"], [[i["username"], i["display_name"], i["account_type"] + (" (privileged)" if i["privileged"] else "")]
                                                         for i in facts["identities"]], [2.0, 2.4, 2.0], mono_cols=(0,))
        elif key == "final_verdict":
            narrative(key)
            rows = [(f"{i['public_id']} ({i['analyst'] or '-'})", f"{VERDICT_LABEL.get(i['verdict'], i['verdict'])}" + (", escalated" if i["escalated"] else ""))
                    for i in facts["investigations"]]
            if src.get("final_verdict"):
                rows.append((f"Case {src['public_id']}", VERDICT_LABEL.get(src["final_verdict"], src["final_verdict"])))
            if rows:
                doc.key_values(rows, key_width=190)
        elif key == "recommended_actions":
            lines = [ln.strip().lstrip("-*• ").strip() for ln in (s.get(key) or "").splitlines() if ln.strip()]
            if lines:
                doc.bullets(lines)
            else:
                doc.paragraph("Not written.", color=(0.6, 0.2, 0.2))
        else:
            narrative(key)
    return doc.render()
