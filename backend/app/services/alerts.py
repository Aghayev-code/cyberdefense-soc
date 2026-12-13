"""Alert triage: priority model, SLA tracking and the alert lifecycle.

Priority is computed once, when the alert is created, from five documented factors (severity,
detection confidence, asset importance, context and business impact) and stored together with the
explanation of every factor, so analysts can see exactly why an alert is P1..P4.

SLA targets come from the editable `sla_policies` table. Two clocks run per alert:
* acknowledge: stops when the alert is acknowledged;
* response: stops when the alert is resolved or escalated (handed over to incident response).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.enums import AlertStatus, InvestigationStatus
from app.core.time import utcnow
from app.detection.mitre import TECHNIQUES
from app.models import Alert, AlertActivity, Asset, Identity, Investigation, SlaPolicy, User
from app.org.directory import assets as directory_assets
from app.org.directory import identities as directory_identities

OPEN_STATUSES = (AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.INVESTIGATING, AlertStatus.ESCALATED)
ACTIVE_STATUSES = (AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.INVESTIGATING)  # SLA clock running
PRIORITIES = ("P1", "P2", "P3", "P4")

DEFAULT_SLA = {  # minutes: (acknowledge, respond)
    "P1": (15, 240),
    "P2": (30, 480),
    "P3": (120, 1440),
    "P4": (480, 4320),
}
PRIORITY_THRESHOLDS = (("P1", 75), ("P2", 55), ("P3", 35), ("P4", 0))
AT_RISK_FRACTION = 0.25  # last quarter of the response window

SEVERITY_POINTS = {"critical": 40, "high": 30, "medium": 20, "low": 10, "informational": 5}
CONFIDENCE_POINTS = {"high": 15, "medium": 10, "low": 5}
CRITICALITY_POINTS = {"critical": 25, "high": 18, "medium": 10, "low": 5}
UNKNOWN_ASSET_POINTS = 8
CONTEXT_CAP = 20
# Business impact from the ATT&CK tactics the alert maps to (highest wins).
TACTIC_IMPACT = {
    "TA0010": (10, "possible data exfiltration"),
    "TA0040": (10, "possible business disruption"),
    "TA0004": (8, "possible privilege escalation"),
    "TA0003": (8, "possible persistence"),
    "TA0011": (8, "possible command and control"),
    "TA0002": (7, "possible code execution"),
    "TA0005": (7, "defense evasion (loss of visibility)"),
    "TA0006": (6, "possible credential compromise"),
    "TA0001": (6, "possible initial access"),
    "TA0008": (6, "possible lateral movement"),
    "TA0009": (5, "data collection"),
    "TA0007": (3, "discovery activity"),
    "TA0043": (2, "reconnaissance"),
}


# ---------------------------------------------------------------- reference data

def sync_directory(db: Session) -> int:
    """Insert inventory records that are missing. Existing records (possibly edited) are kept."""
    added = 0
    have = set(db.scalars(select(Asset.hostname)))
    for a in directory_assets():
        if a.hostname not in have:
            db.add(Asset(**a.__dict__))
            added += 1
    have = set(db.scalars(select(Identity.username)))
    for i in directory_identities():
        if i.username not in have:
            db.add(Identity(**i.__dict__))
            added += 1
    have = set(db.scalars(select(SlaPolicy.priority)))
    for p, (ack, resp) in DEFAULT_SLA.items():
        if p not in have:
            db.add(SlaPolicy(priority=p, acknowledge_minutes=ack, resolve_minutes=resp))
            added += 1
    if added:
        db.flush()
    return added


def sla_policies(db: Session) -> dict[str, SlaPolicy]:
    pol = {p.priority: p for p in db.scalars(select(SlaPolicy))}
    if len(pol) < len(PRIORITIES):
        sync_directory(db)
        pol = {p.priority: p for p in db.scalars(select(SlaPolicy))}
    return pol


# The organization's address space (RFC 1918 + loopback). Documentation ranges (RFC 5737) are the
# lab's stand-in for the internet, so Python's broader `is_private` cannot be used here.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))


def is_internal(ip: str | None) -> bool | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return any(addr in n for n in INTERNAL_NETWORKS)


def short_hostname(hostname: str) -> str:
    """WS-016.cyberdefense.lab -> ws-016 (inventory keys are short host names)."""
    h = hostname.strip().lower()
    return h if _looks_like_ip(h) else h.split(".", 1)[0]


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def asset_for(db: Session, hostname: str | None = None, ip: str | None = None) -> Asset | None:
    if hostname:
        a = db.scalar(select(Asset).where(func.lower(Asset.hostname).in_({hostname.strip().lower(), short_hostname(hostname)})))
        if a:
            return a
        if _looks_like_ip(hostname.strip()):
            ip = ip or hostname.strip()
    if ip:
        return db.scalar(select(Asset).where(Asset.ip_address == ip))
    return None


def identity_for(db: Session, username: str | None) -> Identity | None:
    if not username:
        return None
    name = username.split("\\")[-1].split("@")[0].lower()
    return db.scalar(select(Identity).where(func.lower(Identity.username) == name))


def alert_assets(db: Session, alert: Alert) -> list[tuple[str, Asset]]:
    """Inventory records for the hosts and internal IPs an alert involves, most critical first."""
    found: dict[int, tuple[str, Asset]] = {}
    for role, host, ip in (("host", alert.entity_host, None), ("source", None, alert.entity_src_ip),
                           ("destination", None, alert.entity_dst_ip)):
        a = asset_for(db, host, ip)
        if a and a.id not in found:
            found[a.id] = (role, a)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(found.values(), key=lambda x: order.get(x[1].criticality, 9))


# ---------------------------------------------------------------- priority

@dataclass
class Factor:
    factor: str
    label: str
    points: int
    max_points: int
    explanation: str

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def compute_priority(db: Session, alert: Alert) -> tuple[int, str, list[Factor]]:
    factors: list[Factor] = []
    sev = alert.severity
    factors.append(Factor("severity", "Severity", SEVERITY_POINTS.get(sev, 5), 40, f"Rule severity is {sev}."))
    conf = alert.confidence or "medium"
    factors.append(Factor("confidence", "Detection confidence", CONFIDENCE_POINTS.get(conf, 10), 15,
                          f"The rule is rated {conf} confidence (how often its matches are real threats)."))

    assets = alert_assets(db, alert)
    if assets:
        role, top = assets[0]
        factors.append(Factor("asset", "Asset importance", CRITICALITY_POINTS.get(top.criticality, UNKNOWN_ASSET_POINTS), 25,
                              f"Most important asset involved: {top.hostname} ({role}), criticality {top.criticality}. {top.business_function}."))
    else:
        factors.append(Factor("asset", "Asset importance", UNKNOWN_ASSET_POINTS, 25,
                              "No inventory record for the involved hosts; treated as moderately important until identified."))

    ctx_points, ctx_reasons = 0, []
    ident = identity_for(db, alert.entity_user)
    if ident and ident.privileged:
        ctx_points += 10
        ctx_reasons.append(f"{ident.username} is a privileged {ident.account_type} account")
    elif ident and ident.account_type == "user" and ident.department == "Executive Office":
        ctx_points += 6
        ctx_reasons.append(f"{ident.username} is an executive ({ident.title})")
    if is_internal(alert.entity_src_ip) is False:
        ctx_points += 5
        ctx_reasons.append(f"activity originates from an external address ({alert.entity_src_ip})")
    since = (alert.first_event_at or alert.created_at or utcnow()) - timedelta(hours=24)
    entity_conds = [c for c in (
        Alert.entity_user == alert.entity_user if alert.entity_user else None,
        Alert.entity_host == alert.entity_host if alert.entity_host else None,
        Alert.entity_src_ip == alert.entity_src_ip if alert.entity_src_ip else None,
    ) if c is not None]
    related = 0
    if entity_conds:
        related = db.scalar(select(func.count(Alert.id)).where(
            Alert.id != alert.id, Alert.created_at >= since, or_(*entity_conds),
            Alert.status.in_([s.value for s in OPEN_STATUSES]))) or 0
    if related:
        ctx_points += min(10, 5 * related)
        ctx_reasons.append(f"{related} other open alert(s) involve the same user, host or source in the last 24 hours")
    ctx_points = min(CONTEXT_CAP, ctx_points)
    factors.append(Factor("context", "Context", ctx_points, CONTEXT_CAP,
                          ("; ".join(ctx_reasons).capitalize() + ".") if ctx_reasons else "No aggravating context (unprivileged account, internal source, no related alerts)."))

    impact, why = 0, "No mapped tactic with business impact."
    for tid in alert.mitre or []:
        t = TECHNIQUES.get(tid)
        for tac in (t.tactics if t else ()):
            pts, text = TACTIC_IMPACT.get(tac, (0, ""))
            if pts > impact:
                impact, why = pts, f"Mapped to {tid}: {text}."
    factors.append(Factor("impact", "Business impact", impact, 10, why))

    score = min(100, sum(f.points for f in factors))
    priority = next(p for p, th in PRIORITY_THRESHOLDS if score >= th)
    return score, priority, factors


def apply_triage(db: Session, alert: Alert, now: datetime | None = None) -> None:
    """Set priority and SLA deadlines on a newly created alert."""
    now = now or alert.created_at or utcnow()
    score, priority, factors = compute_priority(db, alert)
    alert.priority_score, alert.priority = score, priority
    alert.priority_factors = [f.as_dict() for f in factors]
    pol = sla_policies(db)[priority]
    alert.ack_due_at = now + timedelta(minutes=pol.acknowledge_minutes)
    alert.sla_due_at = now + timedelta(minutes=pol.resolve_minutes)
    db.add(AlertActivity(alert_id=alert.id, action="created", to_status=alert.status,
                         note=f"Raised by {alert.rule_id} v{alert.rule_version}; priority {priority} (score {score}).",
                         details={"priority": priority, "score": score}, created_at=now))


# ---------------------------------------------------------------- SLA

def response_stopped_at(alert: Alert) -> datetime | None:
    if alert.status == AlertStatus.ESCALATED and alert.escalated_at:
        return alert.escalated_at
    if alert.status in (AlertStatus.RESOLVED, AlertStatus.CLOSED):
        return alert.escalated_at or alert.resolved_at or alert.closed_at
    return None


def sla_state(alert: Alert, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    out: dict[str, Any] = {"ack_due_at": alert.ack_due_at, "due_at": alert.sla_due_at}
    # acknowledge clock
    if alert.ack_due_at is None:
        out["ack_status"] = "n/a"
    elif alert.acknowledged_at:
        out["ack_status"] = "met" if alert.acknowledged_at <= alert.ack_due_at else "missed"
    else:
        stopped = response_stopped_at(alert)
        if stopped:
            out["ack_status"] = "met" if stopped <= alert.ack_due_at else "missed"
        else:
            out["ack_status"] = "breached" if now > alert.ack_due_at else "pending"
    # response clock
    if alert.sla_due_at is None:
        out.update(status="n/a", remaining_seconds=None)
        return out
    stopped = response_stopped_at(alert)
    if stopped:
        out.update(status="met" if stopped <= alert.sla_due_at else "missed", remaining_seconds=None, stopped_at=stopped)
        return out
    remaining = (alert.sla_due_at - now).total_seconds()
    total = max(1.0, (alert.sla_due_at - alert.created_at).total_seconds())
    status = "breached" if remaining < 0 else "at_risk" if remaining <= total * AT_RISK_FRACTION else "on_track"
    out.update(status=status, remaining_seconds=int(remaining))
    return out


def needs_attention(alert: Alert, sla: dict[str, Any]) -> list[str]:
    reasons = []
    if alert.status not in [s.value for s in ACTIVE_STATUSES]:
        return reasons
    if sla["status"] == "breached":
        reasons.append("Response SLA breached")
    elif sla["status"] == "at_risk":
        reasons.append("Response SLA at risk")
    if sla.get("ack_status") == "breached":
        reasons.append("Not acknowledged within SLA")
    if alert.assigned_to_id is None and alert.priority in ("P1", "P2"):
        reasons.append(f"Unassigned {alert.priority}")
    return reasons


# ---------------------------------------------------------------- lifecycle

class TransitionError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _log(db: Session, alert: Alert, actor: User | None, action: str, *, note: str = "", from_status: str | None = None,
         details: dict[str, Any] | None = None) -> AlertActivity:
    act = AlertActivity(alert_id=alert.id, actor_id=actor.id if actor else None, action=action, from_status=from_status,
                        to_status=alert.status if from_status is not None else None, note=note, details=details or {})
    db.add(act)
    return act


def acknowledge(db: Session, alert: Alert, user: User, note: str = "") -> None:
    if alert.status != AlertStatus.NEW:
        raise TransitionError("invalid_transition", f"Only new alerts can be acknowledged (this alert is {alert.status}).")
    prev = alert.status
    now = utcnow()
    alert.status, alert.acknowledged_at, alert.acknowledged_by_id = AlertStatus.ACKNOWLEDGED.value, now, user.id
    if alert.assigned_to_id is None:
        alert.assigned_to_id, alert.assigned_at = user.id, now
    _log(db, alert, user, "acknowledged", note=note, from_status=prev)


def assign(db: Session, alert: Alert, actor: User, assignee: User | None, *, can_assign_others: bool, note: str = "") -> None:
    if alert.status not in [s.value for s in OPEN_STATUSES]:
        raise TransitionError("alert_closed", "Resolved or closed alerts cannot be reassigned.")
    if not can_assign_others:
        if assignee is not None and assignee.id != actor.id:
            raise TransitionError("forbidden", "You can only assign alerts to yourself. Ask your shift lead to reassign.", 403)
        if assignee is None and alert.assigned_to_id != actor.id:
            raise TransitionError("forbidden", "You can only release alerts assigned to you.", 403)
        if assignee is not None and alert.assigned_to_id not in (None, actor.id):
            raise TransitionError("forbidden", "This alert is assigned to another analyst. Ask your shift lead to reassign it.", 403)
    if (assignee.id if assignee else None) == alert.assigned_to_id:
        raise TransitionError("no_change", "The alert is already assigned that way.", 422)
    previous = alert.assignee.full_name if alert.assignee else None
    alert.assigned_to_id = assignee.id if assignee else None
    alert.assigned_at = utcnow() if assignee else None
    _log(db, alert, actor, "assigned" if assignee else "unassigned", note=note,
         details={"from": previous, "to": assignee.full_name if assignee else None})


def start_investigation(db: Session, alert: Alert, user: User) -> Investigation:
    existing = db.scalar(select(Investigation).where(Investigation.alert_id == alert.id,
                                                     Investigation.status == InvestigationStatus.OPEN.value))
    if existing:
        return existing
    if alert.status not in (AlertStatus.NEW, AlertStatus.ACKNOWLEDGED):
        raise TransitionError("invalid_transition", f"An investigation cannot be started on an alert that is {alert.status}.")
    if alert.assigned_to_id not in (None, user.id):
        raise TransitionError("forbidden", "This alert is assigned to another analyst.", 403)
    prev = alert.status
    now = utcnow()
    if alert.acknowledged_at is None:
        alert.acknowledged_at, alert.acknowledged_by_id = now, user.id
    alert.assigned_to_id = user.id
    alert.assigned_at = alert.assigned_at or now
    alert.status = AlertStatus.INVESTIGATING.value
    from app.investigation.playbooks import for_rule

    pb = for_rule(alert.rule_id)
    inv = Investigation(alert_id=alert.id, analyst_id=user.id, status=InvestigationStatus.OPEN.value, opened_at=now,
                        playbook_key=pb.key if pb else None, checklist={}, notes="", mitre_selected=[])
    db.add(inv)
    db.flush()
    _log(db, alert, user, "investigation_started", from_status=prev, details={"investigation": inv.public_id})
    return inv


def add_note(db: Session, alert: Alert, user: User, note: str) -> AlertActivity:
    return _log(db, alert, user, "note", note=note)


def close(db: Session, alert: Alert, user: User, note: str) -> None:
    if alert.status != AlertStatus.RESOLVED:
        raise TransitionError("invalid_transition", "Only resolved alerts can be closed after review.")
    prev = alert.status
    alert.status, alert.closed_at = AlertStatus.CLOSED.value, utcnow()
    _log(db, alert, user, "closed", note=note, from_status=prev)


def reopen(db: Session, alert: Alert, user: User, note: str) -> None:
    if alert.status not in (AlertStatus.RESOLVED, AlertStatus.CLOSED):
        raise TransitionError("invalid_transition", "Only resolved or closed alerts can be reopened.")
    prev = alert.status
    alert.status = AlertStatus.ACKNOWLEDGED.value
    alert.resolved_at = alert.closed_at = alert.escalated_at = None
    alert.resolution = None
    _log(db, alert, user, "reopened", note=note, from_status=prev)


def resolve(db: Session, alert: Alert, user: User, resolution: str, note: str = "", *, escalate: bool = False,
            details: dict[str, Any] | None = None) -> None:
    """Final triage outcome, driven by an investigation verdict (Phase 5)."""
    if alert.status not in (AlertStatus.ACKNOWLEDGED, AlertStatus.INVESTIGATING):
        raise TransitionError("invalid_transition", f"An alert that is {alert.status} cannot be resolved.")
    prev, now = alert.status, utcnow()
    alert.resolution = resolution
    if escalate:
        alert.status, alert.escalated_at = AlertStatus.ESCALATED.value, now
        _log(db, alert, user, "escalated", note=note, from_status=prev, details=details)
    else:
        alert.status, alert.resolved_at = AlertStatus.RESOLVED.value, now
        _log(db, alert, user, "resolved", note=note, from_status=prev, details=details)


# ---------------------------------------------------------------- queue summary

def queue_summary(db: Session, user: User, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    open_values = [s.value for s in OPEN_STATUSES]
    rows = list(db.scalars(select(Alert).where(Alert.status.in_(open_values))))
    by_status = dict(db.execute(select(Alert.status, func.count()).group_by(Alert.status)).all())
    out = {
        "by_status": {s.value: by_status.get(s.value, 0) for s in AlertStatus},
        "by_priority": {p: 0 for p in PRIORITIES},
        "open": len(rows), "unassigned": 0, "mine": 0, "breached": 0, "at_risk": 0, "attention": 0,
        "ack_breached": 0,
    }
    for a in rows:
        out["by_priority"][a.priority] = out["by_priority"].get(a.priority, 0) + 1
        if a.assigned_to_id is None:
            out["unassigned"] += 1
        if a.assigned_to_id == user.id:
            out["mine"] += 1
        sla = sla_state(a, now)
        if sla["status"] == "breached":
            out["breached"] += 1
        elif sla["status"] == "at_risk":
            out["at_risk"] += 1
        if sla.get("ack_status") == "breached":
            out["ack_breached"] += 1
        if needs_attention(a, sla):
            out["attention"] += 1
    return out
