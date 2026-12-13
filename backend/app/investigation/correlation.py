"""Transparent event correlation for the investigation workspace.

Every link between two events is explained criterion by criterion (same user, same host, related IP,
related process, shared indicator, time proximity, relevant event type) with fixed, documented
points. The score measures how strongly two events are *related*; it never says whether anything is
malicious. Time proximity or event type alone never correlate two events: at least one shared entity
(user, host, IP, process or indicator) is required.

Ground truth (which events belong to an injected lab activity) is not used here, so nothing in a
correlation result reveals the expected answer.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models import Alert, Event, alert_events
from app.services.alerts import short_hostname

ANCHOR_LIMIT = 300
CANDIDATE_LIMIT = 300

# Fixed weights: shown to the analyst next to every score.
WEIGHTS = {
    "same_user": 30,
    "same_host": 25,
    "related_ip": 25,
    "related_process": 15,
    "shared_indicator": 15,
    "relevant_event_type": 10,
}
TIME_POINTS = ((5, 20), (15, 12), (60, 6))  # (within minutes, points)
ENTITY_CRITERIA = ("same_user", "same_host", "related_ip", "related_process", "shared_indicator")
HIGH, MEDIUM = 60, 35

CRITERIA_LABELS = {
    "same_user": "Same user",
    "same_host": "Same host",
    "related_ip": "Related IP address",
    "related_process": "Related process",
    "shared_indicator": "Shared indicator (hash or domain)",
    "time_proximity": "Close in time",
    "relevant_event_type": "Relevant event type",
}

# Which activity typically follows or accompanies which (used for the "relevant event type" criterion).
FOLLOW_ON: dict[str, set[str]] = {
    "authentication": {"authentication", "account_management", "privilege_use", "process_execution", "network_connection"},
    "process_execution": {"process_execution", "network_connection", "dns", "account_management", "privilege_use", "system_change"},
    "network_connection": {"network_connection", "firewall", "dns", "process_execution", "web_request"},
    "firewall": {"firewall", "network_connection", "dns", "process_execution"},
    "dns": {"dns", "network_connection", "firewall", "process_execution", "web_request"},
    "web_request": {"web_request", "network_connection", "firewall", "process_execution", "authentication"},
    "account_management": {"account_management", "privilege_use", "authentication", "policy_change"},
    "privilege_use": {"privilege_use", "account_management", "process_execution", "authentication"},
    "policy_change": {"policy_change", "account_management", "privilege_use"},
}

ACTIVITY_GROUPS = {
    "authentication": "authentication",
    "process_execution": "process",
    "network_connection": "network", "firewall": "network", "dns": "network", "web_request": "network",
    "account_management": "account", "privilege_use": "account", "policy_change": "account",
}

_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|lab|local|xyz|info|biz|ru|cn|top|site|online)\b", re.I)


def activity_group(event_type: str) -> str:
    return ACTIVITY_GROUPS.get(event_type, "system")


def confidence(score: int) -> str:
    return "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"


def _proc(name: str | None) -> str | None:
    if not name:
        return None
    return re.split(r"[\\/]", name.strip())[-1].lower() or None


def _host(name: str | None) -> str | None:
    return short_hostname(name) if name and name.strip() else None


def _indicators(e: Event) -> set[str]:
    text = " ".join(x for x in (e.command_line, e.url, e.message) if x)
    out = {h.lower() for h in _SHA256.findall(text)}
    out |= {d.lower() for d in _DOMAIN.findall(text)}
    if e.url:
        host = urlsplit(e.url if "://" in e.url else "http://" + e.url).hostname
        if host:
            out.add(host.lower())
    for v in (e.extra or {}).values():
        if isinstance(v, str) and _SHA256.fullmatch(v.strip()):
            out.add(v.strip().lower())
    return out


@dataclass
class Profile:
    """The entities of a set of events (the alert's anchors, or one event)."""

    users: set[str]
    hosts: set[str]
    ips: set[str]
    procs: set[str]
    indicators: set[str]
    types: set[str]
    ip_hosts: dict[str, str] = field(default_factory=dict)  # address -> host, from the asset inventory

    def with_assets(self, db: Session) -> Profile:
        """Resolve hosts to their inventory addresses (and addresses to hosts) so a network event from a workstation's
        IP is linked to process events that only name the workstation."""
        from app.models import Asset

        rows = db.execute(select(Asset.hostname, Asset.ip_address).where(Asset.ip_address.is_not(None))).all()
        for hostname, ip in rows:
            h = _host(hostname)
            if h in self.hosts or ip in self.ips:
                self.ip_hosts[ip] = hostname
                self.ips.add(ip)
                if h:
                    self.hosts.add(h)
        return self

    @classmethod
    def of(cls, events: list[Event], alert: Alert | None = None) -> Profile:
        p = cls(set(), set(), set(), set(), set(), set())
        for e in events:
            if e.username:
                p.users.add(e.username.lower())
            if (h := _host(e.hostname)):
                p.hosts.add(h)
            p.ips |= {ip for ip in (e.source_ip, e.destination_ip) if ip}
            if (pr := _proc(e.process_name)):
                p.procs.add(pr)
            p.indicators |= _indicators(e)
            p.types.add(e.event_type)
        if alert is not None:
            if alert.entity_user:
                p.users.add(alert.entity_user.lower())
            if (h := _host(alert.entity_host)):
                p.hosts.add(h)
            p.ips |= {ip for ip in (alert.entity_src_ip, alert.entity_dst_ip) if ip}
        return p


def _article(word: str) -> str:
    return "An" if word[:1].lower() in "aeiou" else "A"


def _time_points(delta: timedelta) -> int:
    minutes = abs(delta.total_seconds()) / 60
    return next((pts for limit, pts in TIME_POINTS if minutes <= limit), 0)


def _fmt_delta(delta: timedelta) -> str:
    s = int(abs(delta.total_seconds()))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    return f"{s // 3600} h {s % 3600 // 60} min"


def score_against(e: Event, ref: Profile, delta: timedelta | None) -> dict[str, Any]:
    """Score one event against a reference profile; every criterion is reported, matched or not."""
    user = e.username.lower() if e.username else None
    host = _host(e.hostname)
    ips = {ip for ip in (e.source_ip, e.destination_ip) if ip}
    proc = _proc(e.process_name)
    cmd = (e.command_line or "").lower()
    shared_ind = _indicators(e) & ref.indicators
    shared_ips = ips & ref.ips
    proc_hit = (proc in ref.procs) if proc else any(p in cmd for p in ref.procs if len(p) > 3)
    relevant = any(e.event_type in FOLLOW_ON.get(t, {t}) for t in ref.types)

    c: list[dict[str, Any]] = []

    def add(key: str, matched: bool, detail: str, points: int) -> None:
        c.append({"key": key, "label": CRITERIA_LABELS[key], "matched": matched, "detail": detail, "points": points if matched else 0})

    add("same_user", bool(user and user in ref.users),
        f"Both involve the account {e.username}." if user and user in ref.users
        else ("This event has no user." if not user else f"{e.username} does not appear in the reference events."), WEIGHTS["same_user"])
    add("same_host", bool(host and host in ref.hosts),
        f"Both happened on {host}." if host and host in ref.hosts
        else ("This event has no host." if not host else f"Host {host} does not appear in the reference events."), WEIGHTS["same_host"])
    add("related_ip", bool(shared_ips),
        ("Shared IP address: " + ", ".join(f"{ip} (inventory address of {ref.ip_hosts[ip]})" if ip in ref.ip_hosts else ip
                                           for ip in sorted(shared_ips)) + ".") if shared_ips
        else ("This event has no IP address." if not ips else "None of this event's IP addresses appear in the reference events."),
        WEIGHTS["related_ip"])
    add("related_process", bool(proc_hit),
        f"The process {proc or 'named in the command line'} also appears in the reference events." if proc_hit
        else ("This event has no process information." if not proc and not cmd else "Different process."), WEIGHTS["related_process"])
    add("shared_indicator", bool(shared_ind),
        f"Shared indicator: {', '.join(sorted(shared_ind)[:3])}." if shared_ind else "No shared hash or domain.",
        WEIGHTS["shared_indicator"])
    if delta is None:
        c.append({"key": "time_proximity", "label": CRITERIA_LABELS["time_proximity"], "matched": False,
                  "detail": "No reference time.", "points": 0})
    else:
        tp = _time_points(delta)
        when = "before" if delta.total_seconds() < 0 else "after"
        c.append({"key": "time_proximity", "label": CRITERIA_LABELS["time_proximity"], "matched": tp > 0,
                  "detail": f"{_fmt_delta(delta)} {when} the nearest reference event"
                            + ("." if tp else " (more than 60 min apart earns no points)."), "points": tp})
    add("relevant_event_type", relevant,
        f"{_article(e.event_type)} {e.event_type.replace('_', ' ')} event commonly accompanies the reference activity." if relevant
        else f"{_article(e.event_type)} {e.event_type.replace('_', ' ')} event is not a typical follow-on of the reference activity.",
        WEIGHTS["relevant_event_type"])

    entity = any(x["matched"] for x in c if x["key"] in ENTITY_CRITERIA)
    score = min(100, sum(x["points"] for x in c)) if entity else 0
    return {"criteria": c, "score": score, "confidence": confidence(score) if entity else "none", "correlated": entity}


def anchors(db: Session, alert: Alert) -> list[Event]:
    return list(db.scalars(select(Event).join(alert_events, alert_events.c.event_id == Event.id)
                           .where(alert_events.c.alert_id == alert.id).order_by(Event.timestamp).limit(ANCHOR_LIMIT)))


def _nearest(times: list[datetime], t: datetime) -> timedelta | None:
    if not times:
        return None
    i = bisect.bisect_left(times, t)
    best = min((times[j] for j in (i - 1, i) if 0 <= j < len(times)), key=lambda x: abs((t - x).total_seconds()))
    return t - best


def related(db: Session, alert: Alert, minutes: int) -> dict[str, Any]:
    """Events around the alert that share at least one entity with it, scored and explained."""
    anchor_events = anchors(db, alert)
    ref = Profile.of(anchor_events, alert).with_assets(db)
    start = (alert.first_event_at or alert.created_at) - timedelta(minutes=minutes)
    end = (alert.last_event_at or alert.created_at) + timedelta(minutes=minutes)
    conds = []
    if ref.users:
        conds.append(func.lower(Event.username).in_(ref.users))
    if ref.ips:
        conds += [Event.source_ip.in_(ref.ips), Event.destination_ip.in_(ref.ips)]
    for h in ref.hosts:
        conds += [func.lower(Event.hostname) == h, func.lower(Event.hostname).like(h + ".%")]
    for p in ref.procs:
        conds.append(func.lower(Event.process_name).like("%" + p))
    for ind in list(ref.indicators)[:20]:
        conds += [func.lower(Event.url).contains(ind), func.lower(Event.command_line).contains(ind)]
    anchor_ids = {e.id for e in anchor_events}
    times = sorted(e.timestamp for e in anchor_events)
    if not conds:
        return {"window_start": start, "window_end": end, "anchor_count": len(anchor_events), "total": 0, "items": []}
    q = select(Event).where(or_(*conds), Event.timestamp >= start, Event.timestamp <= end)
    if anchor_ids:
        q = q.where(Event.id.not_in(anchor_ids))
    rows = list(db.scalars(q.order_by(Event.timestamp).limit(CANDIDATE_LIMIT * 2)))
    items = []
    for e in rows:
        r = score_against(e, ref, _nearest(times, e.timestamp))
        if r["correlated"]:
            items.append({"event": e, **r})
    items.sort(key=lambda x: (-x["score"], x["event"].timestamp))
    return {"window_start": start, "window_end": end, "anchor_count": len(anchor_events), "total": len(items),
            "items": items[:CANDIDATE_LIMIT]}


def explain_pair(a: Event, b: Event, db: Session | None = None) -> dict[str, Any]:
    """Why event b is, or is not, correlated with event a."""
    ref = Profile.of([a])
    if db is not None:
        ref.with_assets(db)
    r = score_against(b, ref, b.timestamp - a.timestamp)
    if not r["correlated"]:
        r["summary"] = ("Not correlated: the two events share no user, host, IP address, process or indicator. "
                        "Being close in time or of a related type is not enough on its own.")
    else:
        shared = [x["label"].lower() for x in r["criteria"] if x["matched"] and x["key"] in ENTITY_CRITERIA]
        r["summary"] = (f"Correlated by {', '.join(shared)} ({r['confidence']} confidence, {r['score']}/100). "
                        "A correlation shows the events are related, not that the activity is malicious.")
    return r
