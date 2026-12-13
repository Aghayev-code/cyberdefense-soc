"""Evaluate detection rules over stored events and raise alerts.

Algorithm per rule:
1. Load the rule's log-source events that are not yet evidence in an alert *of this rule*
   (so re-running never duplicates alerts, and new events can still combine with older unalerted ones).
2. Keep events matching the selections/condition.
3. Group by the aggregation's group-by fields and slide a time window over each group (ordered by
   event time). When the aggregate (count, distinct count or sum) meets the threshold, raise one alert
   for every event in that window, then continue after the window.
"""
from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from app.core.time import utcnow
from app.detection.builtin import NATIVE_RULES
from app.detection.conditions import Aggregation, format_timeframe
from app.detection.sigma import RuleSpec, compile_rule, parse_rule
from app.models import Alert, DetectionRule, DetectionRun, Event, User, alert_events

logger = logging.getLogger("soc.detection")

_EVENT_COLUMNS = [
    Event.id, Event.public_id, Event.timestamp, Event.category, Event.data_source, Event.event_type, Event.event_code,
    Event.action, Event.status, Event.severity, Event.source_ip, Event.source_port, Event.destination_ip,
    Event.destination_port, Event.protocol, Event.username, Event.hostname, Event.process_name, Event.command_line,
    Event.http_method, Event.url, Event.http_status, Event.user_agent, Event.bytes_out, Event.bytes_in, Event.message,
    Event.origin, Event.extra,
]
_FIELD_LABEL = {"username": "user", "hostname": "host", "source_ip": "source", "destination_ip": "destination"}


# ---------------------------------------------------------------- rule records

def apply_spec(rule: DetectionRule, spec: RuleSpec) -> None:
    rule.sigma_id = spec.sigma_id
    rule.title = spec.title
    rule.description = spec.description
    rule.author = spec.author
    rule.status = spec.status
    rule.level = spec.level
    rule.logsource = spec.logsource
    rule.category = spec.category
    rule.implicit = spec.implicit
    rule.detection = spec.detection
    rule.condition = spec.condition
    rule.aggregation = {"func": spec.aggregation.func, "field": spec.aggregation.field,
                        "group_by": spec.aggregation.group_by, "op": spec.aggregation.op}
    rule.threshold = spec.aggregation.value
    rule.timeframe_seconds = spec.timeframe_seconds
    rule.tags = spec.tags
    rule.mitre = spec.mitre
    rule.falsepositives = spec.falsepositives
    rule.references = spec.references


def sync_native_rules(db: Session) -> int:
    """Insert native rules that are missing. Existing rows keep analyst tuning (enabled, threshold...)."""
    existing = set(db.scalars(select(DetectionRule.rule_id)))
    added = 0
    for native in NATIVE_RULES:
        if native.rule_id in existing:
            continue
        rule = DetectionRule(rule_id=native.rule_id, source="native", confidence=native.confidence, enabled=True)
        apply_spec(rule, parse_rule(native.yaml))
        db.add(rule)
        added += 1
    if added:
        db.commit()
    return added


def aggregation_of(rule: DetectionRule) -> Aggregation:
    a = rule.aggregation
    return Aggregation(func=a["func"], field=a.get("field"), group_by=list(a.get("group_by") or []), op=a.get("op", ">="),
                       value=rule.threshold)


def compiled(rule: DetectionRule):
    return compile_rule(category=rule.category, implicit=rule.implicit or {}, detection=rule.detection,
                        condition=rule.condition, aggregation=aggregation_of(rule), window=rule.timeframe_seconds)


def logic_summary(rule: DetectionRule) -> str:
    agg = aggregation_of(rule)
    if agg.func == "count" and not agg.field and agg.value == 1:
        by = f" for the same {', '.join(agg.group_by)}" if agg.group_by else ""
        return f"Any matching event; matches within {format_timeframe(rule.timeframe_seconds)}{by} are grouped into one alert"
    return f"{agg.describe()} within {format_timeframe(rule.timeframe_seconds)}"


# ---------------------------------------------------------------- evaluation

def _value(ev: dict, field: str):
    if field.startswith("extra."):
        from app.detection.conditions import get_value
        return get_value(ev, field)
    return ev.get(field)


class _Window:
    def __init__(self, agg: Aggregation):
        self.agg = agg
        self.count = 0
        self.total = 0.0
        self.distinct: Counter = Counter()

    def add(self, ev: dict) -> None:
        self.count += 1
        if self.agg.func == "sum":
            v = _value(ev, self.agg.field)
            try:
                self.total += float(v or 0)
            except (TypeError, ValueError):
                pass
        elif self.agg.field:
            v = _value(ev, self.agg.field)
            if v not in (None, ""):
                self.distinct[str(v).lower()] += 1

    def remove(self, ev: dict) -> None:
        self.count -= 1
        if self.agg.func == "sum":
            v = _value(ev, self.agg.field)
            try:
                self.total -= float(v or 0)
            except (TypeError, ValueError):
                pass
        elif self.agg.field:
            v = _value(ev, self.agg.field)
            if v not in (None, ""):
                k = str(v).lower()
                self.distinct[k] -= 1
                if self.distinct[k] <= 0:
                    del self.distinct[k]

    @property
    def value(self) -> float:
        if self.agg.func == "sum":
            return self.total
        return float(len(self.distinct)) if self.agg.field else float(self.count)

    def meets(self) -> bool:
        return self.value > self.agg.value if self.agg.op == ">" else self.value >= self.agg.value


def find_windows(events: list[dict], agg: Aggregation, window: int) -> list[tuple[tuple, list[dict], float]]:
    """Return (group values, events, aggregate value) for every triggering window."""
    groups: dict[tuple, list[dict]] = {}
    for ev in events:
        key = tuple(_value(ev, f) for f in agg.group_by)
        if any(v in (None, "") for v in key):
            continue
        key = tuple(str(v).lower() if isinstance(v, str) else v for v in key)
        groups.setdefault(key, []).append(ev)
    out = []
    for key, evs in groups.items():
        evs.sort(key=lambda e: (e["timestamp"], e["id"]))
        n, i, j = len(evs), 0, -1
        w = _Window(agg)
        while i < n:
            while j + 1 < n and (evs[j + 1]["timestamp"] - evs[i]["timestamp"]).total_seconds() <= window:
                j += 1
                w.add(evs[j])
            if w.meets():
                # Continuous activity stays one alert: keep absorbing events that follow within the timeframe.
                while j + 1 < n and (evs[j + 1]["timestamp"] - evs[j]["timestamp"]).total_seconds() <= window:
                    j += 1
                    w.add(evs[j])
                out.append((key, evs[i:j + 1], w.value))
                i = j + 1
                w = _Window(agg)
                continue
            w.remove(evs[i])
            i += 1
    out.sort(key=lambda x: x[1][0]["timestamp"])
    return out


def _most_common(evs: Iterable[dict], field: str) -> str | None:
    c = Counter(e[field] for e in evs if e.get(field))
    return c.most_common(1)[0][0] if c else None


def _describe(rule: DetectionRule, agg: Aggregation, group: dict, evs: list[dict], value: float) -> str:
    span = format_timeframe(rule.timeframe_seconds)
    if agg.func == "sum":
        what = f"{value / 1_000_000:,.1f} MB of {agg.field}" if agg.field in ("bytes_out", "bytes_in") else f"{value:,.0f} ({agg.field})"
        lead = f"{what} within {span} (threshold {agg.op} {agg.value:,})"
    elif agg.field:
        lead = f"{int(value)} distinct {agg.field} values in {len(evs)} matching events within {span} (threshold {agg.op} {agg.value})"
    elif agg.value > 1:
        lead = f"{len(evs)} matching events within {span} (threshold {agg.op} {agg.value})"
    else:
        lead = f"{len(evs)} matching event{'s' if len(evs) != 1 else ''}"
    where = ", ".join(f"{_FIELD_LABEL.get(k, k)} {v}" for k, v in group.items())
    return f"{lead}{' for ' + where if where else ''}. {rule.description}".strip()


def _create_alert(db: Session, rule: DetectionRule, run: DetectionRun, agg: Aggregation, key: tuple, evs: list[dict],
                  value: float) -> Alert:
    group = {f: evs[0].get(f) if not f.startswith("extra.") else _value(evs[0], f) for f in agg.group_by}
    entity = next((str(v) for v in group.values() if v), None)
    alert = Alert(
        title=f"{rule.title}{' · ' + entity if entity else ''}"[:200],
        description=_describe(rule, agg, group, evs, value),
        severity=rule.level,
        rule_id=rule.rule_id,
        rule_db_id=rule.id,
        rule_version=rule.version,
        detection_run_id=run.id,
        confidence=rule.confidence,
        category=rule.category,
        event_count=len(evs),
        aggregate_value=value,
        group_key=group or None,
        mitre=list(rule.mitre or []),
        entity_user=_most_common(evs, "username"),
        entity_host=_most_common(evs, "hostname"),
        entity_src_ip=_most_common(evs, "source_ip"),
        entity_dst_ip=_most_common(evs, "destination_ip"),
        first_event_at=evs[0]["timestamp"],
        last_event_at=evs[-1]["timestamp"],
    )
    db.add(alert)
    db.flush()
    db.execute(insert(alert_events), [{"alert_id": alert.id, "event_id": e["id"]} for e in evs])
    from app.services.alerts import apply_triage  # local import: services depend on detection

    apply_triage(db, alert)
    return alert


def _alerted_event_ids(db: Session, rule: DetectionRule) -> set[int]:
    q = select(alert_events.c.event_id).join(Alert, Alert.id == alert_events.c.alert_id).where(Alert.rule_db_id == rule.id)
    return set(db.scalars(q))


def evaluate(rule: DetectionRule, events: list[dict]) -> tuple[list[dict], list[tuple[tuple, list[dict], float]]]:
    c = compiled(rule)
    matched = [e for e in events if c.matches(e)]
    return matched, find_windows(matched, c.aggregation, c.window)


def run_detection(db: Session, *, trigger: str, user: User | None = None, categories: Iterable[str] | None = None,
                  rule_ids: Iterable[int] | None = None, after_alert_hook=None) -> DetectionRun:
    """Run enabled rules (optionally limited to categories or rule ids) and commit the alerts."""
    from app.services.alerts import sync_directory

    sync_native_rules(db)
    sync_directory(db)
    run = DetectionRun(trigger=trigger, triggered_by_id=user.id if user else None, started_at=utcnow(), details=[])
    db.add(run)
    db.flush()
    q = select(DetectionRule).where(DetectionRule.enabled.is_(True)).order_by(DetectionRule.rule_id)
    if categories is not None:
        q = q.where(DetectionRule.category.in_(list(categories)))
    if rule_ids is not None:
        q = q.where(DetectionRule.id.in_(list(rule_ids)))
    rules = list(db.scalars(q))
    cache: dict[str, list[dict]] = {}
    details, examined, created = [], 0, 0
    now = utcnow()
    try:
        for rule in rules:
            if rule.category not in cache:
                rows = db.execute(select(*_EVENT_COLUMNS).where(Event.category == rule.category))
                cache[rule.category] = [dict(r._mapping) for r in rows]
            done = _alerted_event_ids(db, rule)
            pool = [e for e in cache[rule.category] if e["id"] not in done]
            examined += len(pool)
            matched, windows = evaluate(rule, pool)
            new_alerts = []
            for key, evs, value in windows:
                alert = _create_alert(db, rule, run, aggregation_of(rule), key, evs, value)
                new_alerts.append(alert)
                if after_alert_hook:
                    after_alert_hook(db, alert)
            rule.last_run_at = now
            if new_alerts:
                rule.last_match_at = now
            created += len(new_alerts)
            details.append({"rule_id": rule.rule_id, "title": rule.title, "events_examined": len(pool),
                            "events_matched": len(matched), "alerts_created": len(new_alerts),
                            "alert_ids": [a.public_id for a in new_alerts][:50]})
        run.status = "completed"
    except Exception as exc:  # a broken rule must not lose the ingestion that triggered the run
        logger.exception("Detection run %s failed", run.public_id)
        db.rollback()
        run = DetectionRun(trigger=trigger, triggered_by_id=user.id if user else None, started_at=now, status="failed",
                           error=f"{type(exc).__name__}: {exc}"[:500], details=[])
        db.add(run)
        created = 0
    run.rules_evaluated = len(rules)
    run.events_examined = examined
    run.alerts_created = created
    run.details = details
    run.finished_at = utcnow()
    db.commit()
    logger.info("Detection run %s (%s): %s rules, %s alerts", run.public_id, trigger, len(rules), created)
    return run


def first_seen(evs: list[dict]) -> datetime | None:
    return min((e["timestamp"] for e in evs), default=None)
