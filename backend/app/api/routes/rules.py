"""Detection rules, Sigma-compatible import/export, manual detection runs and the MITRE reference."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.core.enums import Severity
from app.core.permissions import Permission
from app.core.time import utcnow
from app.db.session import get_db
from app.detection import mitre
from app.simulation.scenarios import SCENARIOS
from app.detection.conditions import RuleError, format_timeframe
from app.detection.engine import aggregation_of, apply_spec, evaluate, logic_summary, run_detection, sync_native_rules
from app.detection.sigma import parse_rule, render_yaml
from app.models import Alert, DetectionRule, DetectionRun, Event, User
from app.schemas.common import StrictModel
from app.services import audit
from app.services.audit import AuditAction

router = APIRouter(tags=["detection"])

_EVENT_PREVIEW_LIMIT = 20


class RuleSummary(BaseModel):
    rule_id: str
    title: str
    source: str
    status: str
    level: str
    confidence: str
    enabled: bool
    category: str
    logic: str
    threshold: int
    timeframe: str
    mitre: list[dict[str, str]]
    alert_count: int
    open_alert_count: int
    last_match_at: datetime | None
    last_run_at: datetime | None
    version: int


class RuleDetail(RuleSummary):
    sigma_id: str
    description: str
    author: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    condition: str
    aggregation: dict[str, Any]
    timeframe_seconds: int
    tags: list[str]
    falsepositives: list[str]
    references: list[str]
    yaml: str
    source_yaml: str | None
    updated_at: datetime
    updated_by: str | None
    techniques: list[dict[str, Any]]
    recent_alerts: list[dict[str, Any]]


def _mitre_refs(ids: list[str]) -> list[dict[str, str]]:
    out = []
    for tid in ids or []:
        t = mitre.technique(tid)
        out.append({"id": tid, "name": t.name if t else "Unknown technique"})
    return out


def _counts(db: Session) -> tuple[dict[int, int], dict[int, int]]:
    total = dict(db.execute(select(Alert.rule_db_id, func.count()).group_by(Alert.rule_db_id)).all())
    open_ = dict(db.execute(select(Alert.rule_db_id, func.count()).where(Alert.status.notin_(["resolved", "closed"]))
                            .group_by(Alert.rule_db_id)).all())
    return total, open_


def _summary(rule: DetectionRule, total: dict, open_: dict) -> dict:
    return dict(rule_id=rule.rule_id, title=rule.title, source=rule.source, status=rule.status, level=rule.level,
                confidence=rule.confidence, enabled=rule.enabled, category=rule.category, logic=logic_summary(rule),
                threshold=rule.threshold, timeframe=format_timeframe(rule.timeframe_seconds), mitre=_mitre_refs(rule.mitre),
                alert_count=total.get(rule.id, 0), open_alert_count=open_.get(rule.id, 0), last_match_at=rule.last_match_at,
                last_run_at=rule.last_run_at, version=rule.version)


def rule_yaml(rule: DetectionRule) -> str:
    return render_yaml(title=rule.title, sigma_id=rule.sigma_id, status=rule.status, description=rule.description,
                       author=rule.author, logsource=rule.logsource, detection=rule.detection, condition=rule.condition,
                       aggregation=aggregation_of(rule), timeframe_seconds=rule.timeframe_seconds, tags=rule.tags,
                       falsepositives=rule.falsepositives, level=rule.level, references=rule.references)


def _get(db: Session, rule_id: str) -> DetectionRule:
    sync_native_rules(db)
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
    if rule is None:
        raise api_error(404, "not_found", "Detection rule not found.")
    return rule


def _detail(db: Session, rule: DetectionRule) -> RuleDetail:
    total, open_ = _counts(db)
    alerts = db.scalars(select(Alert).where(Alert.rule_db_id == rule.id).order_by(Alert.created_at.desc()).limit(10))
    return RuleDetail(
        **_summary(rule, total, open_), sigma_id=rule.sigma_id, description=rule.description, author=rule.author,
        logsource=rule.logsource, detection=rule.detection, condition=rule.condition, aggregation=rule.aggregation,
        timeframe_seconds=rule.timeframe_seconds, tags=rule.tags, falsepositives=rule.falsepositives,
        references=rule.references, yaml=rule_yaml(rule), source_yaml=rule.source_yaml, updated_at=rule.updated_at,
        updated_by=rule.updated_by.full_name if rule.updated_by else None,
        techniques=[mitre.serialize(t) for tid in rule.mitre if (t := mitre.technique(tid))],
        recent_alerts=[{"public_id": a.public_id, "title": a.title, "severity": a.severity, "status": a.status,
                        "created_at": a.created_at, "event_count": a.event_count} for a in alerts],
    )


@router.get("/rules", response_model=list[RuleSummary])
def list_rules(_: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    sync_native_rules(db)
    total, open_ = _counts(db)
    rules = db.scalars(select(DetectionRule).order_by(DetectionRule.source, DetectionRule.rule_id))
    return [_summary(r, total, open_) for r in rules]


@router.get("/rules/{rule_id}", response_model=RuleDetail)
def get_rule(rule_id: str, _: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    return _detail(db, _get(db, rule_id))


@router.get("/rules/{rule_id}/export", response_class=PlainTextResponse)
def export_rule(rule_id: str, _: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    rule = _get(db, rule_id)
    return PlainTextResponse(rule_yaml(rule), media_type="application/x-yaml",
                             headers={"Content-Disposition": f'attachment; filename="{rule.rule_id}.yml"'})


class RuleUpdate(StrictModel):
    enabled: bool | None = None
    level: Severity | None = None
    confidence: Literal["low", "medium", "high"] | None = None
    threshold: int | None = Field(default=None, ge=1, le=10**12)
    timeframe_seconds: int | None = Field(default=None, ge=60, le=7 * 86400)
    reason: str = Field(min_length=5, max_length=500)


@router.patch("/rules/{rule_id}", response_model=RuleDetail)
def update_rule(rule_id: str, body: RuleUpdate, request: Request,
                user: User = Depends(require_permission(Permission.RULES_MANAGE)), db: Session = Depends(get_db)):
    rule = _get(db, rule_id)
    changes: dict[str, Any] = {}
    for name in ("enabled", "level", "confidence", "threshold", "timeframe_seconds"):
        new = getattr(body, name)
        if new is None:
            continue
        new = new.value if isinstance(new, Severity) else new
        old = getattr(rule, name)
        if new != old:
            changes[name] = {"from": old, "to": new}
            setattr(rule, name, new)
    if not changes:
        raise api_error(422, "no_changes", "Nothing to change.")
    if set(changes) - {"enabled"}:
        rule.version += 1  # detection logic or output changed; alerts record the version that produced them
    rule.updated_at = utcnow()
    rule.updated_by_id = user.id
    audit.record(db, action=AuditAction.RULE_UPDATE, outcome="success", request=request, actor=user,
                 target_type="detection_rule", target_id=rule.rule_id, details={"changes": changes, "reason": body.reason,
                                                                                 "version": rule.version})
    db.commit()
    return _detail(db, rule)


class RuleText(StrictModel):
    yaml: str = Field(min_length=10, max_length=32_000)


class ImportRequest(RuleText):
    enabled: bool = False


def _preview(db: Session, text: str) -> tuple[DetectionRule, dict[str, Any]]:
    try:
        spec = parse_rule(text)
    except RuleError as exc:
        raise api_error(422, "invalid_rule", str(exc)) from None
    rule = DetectionRule(rule_id="PREVIEW", source="sigma", confidence="medium", version=1)
    apply_spec(rule, spec)
    events = [dict(r._mapping) for r in db.execute(
        select(Event.id, Event.public_id, Event.timestamp, Event.category, Event.data_source, Event.event_type,
               Event.event_code, Event.action, Event.status, Event.severity, Event.source_ip, Event.source_port,
               Event.destination_ip, Event.destination_port, Event.protocol, Event.username, Event.hostname,
               Event.process_name, Event.command_line, Event.http_method, Event.url, Event.http_status, Event.user_agent,
               Event.bytes_out, Event.bytes_in, Event.message, Event.origin, Event.extra).where(Event.category == spec.category))]
    try:
        matched, windows = evaluate(rule, events)
    except RuleError as exc:
        raise api_error(422, "invalid_rule", str(exc)) from None
    preview = {
        "title": spec.title, "sigma_id": spec.sigma_id, "level": spec.level, "status": spec.status, "category": spec.category,
        "logic": logic_summary(rule), "mitre": _mitre_refs(spec.mitre), "events_in_scope": len(events),
        "events_matched": len(matched), "alerts_would_be_created": len(windows),
        "sample_matches": [{"public_id": e["public_id"], "timestamp": e["timestamp"], "message": e["message"]}
                           for e in matched[:_EVENT_PREVIEW_LIMIT]],
        "normalized_yaml": render_yaml(title=spec.title, sigma_id=spec.sigma_id, status=spec.status,
                                       description=spec.description, author=spec.author, logsource=spec.logsource,
                                       detection=spec.detection, condition=spec.condition, aggregation=spec.aggregation,
                                       timeframe_seconds=spec.timeframe_seconds, tags=spec.tags,
                                       falsepositives=spec.falsepositives, level=spec.level, references=spec.references),
    }
    return rule, preview


@router.post("/rules/validate")
def validate_rule(body: RuleText, _: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    """Parse a Sigma-style rule and preview what it would match in stored events. Creates nothing."""
    _, preview = _preview(db, body.yaml)
    return preview


@router.post("/rules/import", response_model=RuleDetail, status_code=201)
def import_rule(body: ImportRequest, request: Request,
                user: User = Depends(require_permission(Permission.RULES_MANAGE)), db: Session = Depends(get_db)):
    rule, _ = _preview(db, body.yaml)
    if db.scalar(select(DetectionRule.id).where(DetectionRule.sigma_id == rule.sigma_id)):
        raise api_error(409, "duplicate_rule", "A rule with this Sigma id already exists.")
    rule.rule_id = "SIG-" + rule.sigma_id.replace("-", "")[:8].upper()
    rule.enabled = body.enabled
    rule.source_yaml = body.yaml
    rule.updated_by_id = user.id
    db.add(rule)
    db.flush()
    audit.record(db, action=AuditAction.RULE_IMPORT, outcome="success", request=request, actor=user,
                 target_type="detection_rule", target_id=rule.rule_id, details={"title": rule.title, "enabled": rule.enabled})
    db.commit()
    return _detail(db, rule)


@router.delete("/rules/{rule_id}")
def delete_rule(rule_id: str, request: Request, user: User = Depends(require_permission(Permission.RULES_MANAGE)),
                db: Session = Depends(get_db)):
    rule = _get(db, rule_id)
    if rule.source != "sigma":
        raise api_error(409, "native_rule", "Native rules cannot be deleted; disable them instead.")
    if db.scalar(select(func.count()).select_from(Alert).where(Alert.rule_db_id == rule.id)):
        raise api_error(409, "rule_has_alerts", "This rule produced alerts; disable it instead to keep the audit trail intact.")
    db.delete(rule)
    audit.record(db, action=AuditAction.RULE_DELETE, outcome="success", request=request, actor=user,
                 target_type="detection_rule", target_id=rule_id, details={"title": rule.title})
    db.commit()
    return {"message": "Rule deleted."}


class RunRequest(StrictModel):
    rule_ids: list[str] | None = Field(default=None, max_length=100)


def _run_out(run: DetectionRun) -> dict:
    return {"public_id": run.public_id, "trigger": run.trigger, "status": run.status, "error": run.error,
            "rules_evaluated": run.rules_evaluated, "events_examined": run.events_examined,
            "alerts_created": run.alerts_created, "details": run.details, "started_at": run.started_at,
            "finished_at": run.finished_at, "triggered_by": run.triggered_by.full_name if run.triggered_by else None}


@router.post("/detection/run", status_code=201)
def run_now(body: RunRequest, request: Request, user: User = Depends(require_permission(Permission.RULES_MANAGE)),
            db: Session = Depends(get_db)):
    ids = None
    if body.rule_ids:
        sync_native_rules(db)
        ids = list(db.scalars(select(DetectionRule.id).where(DetectionRule.rule_id.in_(body.rule_ids))))
        if len(ids) != len(set(body.rule_ids)):
            raise api_error(404, "not_found", "One or more rules do not exist.")
    run = run_detection(db, trigger="manual", user=user, rule_ids=ids)
    audit.record(db, action=AuditAction.DETECTION_RUN, outcome="success" if run.status == "completed" else "failure",
                 request=request, actor=user, target_type="detection_run", target_id=run.public_id,
                 details={"alerts_created": run.alerts_created, "rules": body.rule_ids or "all enabled"})
    db.commit()
    return _run_out(run)


@router.get("/detection/runs")
def list_runs(page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
              _: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    total = db.scalar(select(func.count()).select_from(DetectionRun)) or 0
    runs = db.scalars(select(DetectionRun).order_by(DetectionRun.started_at.desc(), DetectionRun.id.desc())
                      .offset((page - 1) * page_size).limit(page_size))
    return {"total": total, "page": page, "page_size": page_size, "items": [_run_out(r) for r in runs]}


@router.get("/mitre/techniques")
def techniques(_: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    """ATT&CK techniques with the rules that map to them and the alerts those rules raised."""
    sync_native_rules(db)
    rules = list(db.scalars(select(DetectionRule)))
    alert_rows = db.execute(select(Alert.public_id, Alert.title, Alert.severity, Alert.status, Alert.mitre, Alert.created_at)
                            .order_by(Alert.created_at.desc())).all()
    out = []
    for t in mitre.TECHNIQUES.values():
        related_rules = [{"rule_id": r.rule_id, "title": r.title, "enabled": r.enabled} for r in rules if t.id in (r.mitre or [])]
        related_alerts = [{"public_id": a.public_id, "title": a.title, "severity": a.severity, "status": a.status,
                           "created_at": a.created_at} for a in alert_rows if t.id in (a.mitre or [])]
        rule_ids = {r["rule_id"] for r in related_rules}
        scenarios = [{"key": s.key, "title": s.title, "difficulty": s.difficulty} for s in SCENARIOS if s.rule_id in rule_ids]
        out.append({**mitre.serialize(t), "rules": related_rules, "alert_count": len(related_alerts),
                    "recent_alerts": related_alerts[:5], "scenarios": scenarios})
    return {"tactics": [{"id": i, "name": n} for i, n in mitre.TACTICS], "techniques": out}
