"""Training scenario runs: generate the scenario's activity into the lab, raise its alert, and reveal
the answer key only after the analyst has submitted the investigation."""
from __future__ import annotations

import math
import random
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import DataOrigin
from app.core.time import utcnow
from app.detection import mitre
from app.detection.engine import run_detection
from app.ingestion import generator
from app.ingestion.pipeline import IngestRequest, ingest
from app.investigation.explanations import explain
from app.models import Alert, DetectionRule, Event, Investigation, ScenarioRun, SimulatedActivity, User, alert_events
from app.services import alerts as alert_svc
from app.simulation.inject import inject, tag_events
from app.simulation.patterns import PATTERNS
from app.simulation.scenarios import BY_KEY, SCENARIOS, Scenario


# Each start writes a few hundred synthetic events; cap starts so the lab database stays manageable.
MAX_STARTS_PER_HOUR = 6


class ScenarioError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def active_run(db: Session, user: User, key: str) -> ScenarioRun | None:
    return db.scalar(select(ScenarioRun).where(ScenarioRun.user_id == user.id, ScenarioRun.scenario_key == key,
                                               ScenarioRun.status == "in_progress").order_by(ScenarioRun.id.desc()))


def start(db: Session, settings: Settings, user: User, scenario: Scenario) -> tuple[ScenarioRun, bool]:
    """Start (or resume) a run. Returns (run, created)."""
    existing = active_run(db, user, scenario.key)
    if existing:
        return existing, False
    recent = db.scalar(select(func.count()).select_from(ScenarioRun).where(
        ScenarioRun.user_id == user.id, ScenarioRun.started_at >= utcnow() - timedelta(hours=1))) or 0
    if recent >= MAX_STARTS_PER_HOUR:
        raise ScenarioError("too_many_runs", f"You can start at most {MAX_STARTS_PER_HOUR} scenario runs per hour. "
                                             "Finish an open investigation first.", 429)
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == scenario.rule_id))
    if rule is not None and not rule.enabled:
        raise ScenarioError("rule_disabled", f"Detection rule {scenario.rule_id} is disabled, so this scenario cannot raise its alert. "
                                             "Ask your shift lead to enable it.")
    pattern = PATTERNS[scenario.pattern]
    end = utcnow()
    hours = max(1, math.ceil((pattern.duration_minutes + 45) / 60))
    rng = random.Random()
    # Quiet background traffic for the scenario's log sources, so the analyst has to separate signal from noise.
    files = generator.generate(hours, "low", list(scenario.logs), seed=rng.randrange(1 << 30), end=end)
    t0 = end - timedelta(minutes=pattern.duration_minutes + 3)
    files, injections = inject(db, files, [pattern], end - timedelta(hours=hours), end, rng,
                               scenario_key=scenario.key, anchors={pattern.key: t0})
    activity: SimulatedActivity = injections[0].activity
    batches, total = [], 0
    for f in files:
        batch = ingest(db, settings,
                       IngestRequest(content=f.content, filename=f"scenario-{scenario.key.lower()}/{f.filename.rsplit('/', 1)[-1]}",
                                     category=f.category, origin=DataOrigin.GENERATED, file_format=f.file_format,
                                     default_hostname="WEB-01" if f.category.value == "web" else None,
                                     notes=f"Training scenario {scenario.key}: {scenario.title}"),
                       user)
        tag_events(db, batch, injections)
        db.commit()
        batches.append(batch)
        total += batch.accepted_records
    run_detection(db, trigger="scenario", user=user, categories=sorted({b.category for b in batches}))

    alert = _scenario_alert(db, activity.id, scenario.rule_id)
    if alert is None:
        raise ScenarioError("alert_not_raised", "The scenario's activity was generated but no alert was raised. "
                                                "Check that the detection rules for this log source are enabled.", 500)
    inv = alert_svc.start_investigation(db, alert, user)
    run = ScenarioRun(user_id=user.id, scenario_key=scenario.key, status="in_progress", started_at=end, alert_id=alert.id,
                      investigation_id=inv.id, simulation_id=activity.id, events_generated=total)
    db.add(run)
    db.flush()
    return run, True


def _scenario_alert(db: Session, simulation_id: int, rule_id: str) -> Alert | None:
    q = (select(Alert, func.count()).join(alert_events, alert_events.c.alert_id == Alert.id)
         .join(Event, Event.id == alert_events.c.event_id).where(Event.simulation_id == simulation_id)
         .group_by(Alert.id).order_by(func.count().desc(), Alert.id))
    rows = db.execute(q).all()
    preferred = [a for a, _n in rows if a.rule_id == rule_id]
    return (preferred or [a for a, _n in rows] or [None])[0]


def on_investigation_submitted(db: Session, inv: Investigation) -> ScenarioRun | None:
    run = db.scalar(select(ScenarioRun).where(ScenarioRun.investigation_id == inv.id, ScenarioRun.status == "in_progress"))
    if run:
        run.status, run.completed_at = "completed", inv.submitted_at or utcnow()
    return run


# ---------------------------------------------------------------- payloads

def public(s: Scenario) -> dict[str, Any]:
    """Everything an analyst may see before submitting. No verdict, timeline, evidence or feedback."""
    return {"key": s.key, "title": s.title, "difficulty": s.difficulty, "xp_multiplier": s.xp_multiplier,
            "background": s.background, "background_az": s.background_az, "logs": [c.value for c in s.logs],
            "tasks": list(s.tasks), "initial_alert_rule": s.rule_id}


def run_out(run: ScenarioRun) -> dict[str, Any]:
    inv = run.investigation
    submitted = inv is not None and inv.submitted_at is not None
    return {"id": run.public_id, "scenario_key": run.scenario_key, "status": run.status, "started_at": run.started_at,
            "completed_at": run.completed_at, "events_generated": run.events_generated,
            "alert_id": run.alert.public_id if run.alert else None,
            "investigation_id": inv.public_id if inv else None,
            "score": inv.score_total if submitted else None, "outcome": inv.outcome if submitted else None,
            "verdict": inv.verdict if submitted else None, "duration_seconds": inv.duration_seconds if submitted else None}


def review(db: Session, s: Scenario, run: ScenarioRun) -> dict[str, Any] | None:
    """The answer key for a completed run (never for one in progress)."""
    inv = run.investigation
    if run.status != "completed" or inv is None or inv.submitted_at is None:
        return None
    sim = db.get(SimulatedActivity, run.simulation_id) if run.simulation_id else None
    facts = (sim.key_facts or {}) if sim else {}
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == s.rule_id))
    techniques = [mitre.serialize(t) for t in (mitre.technique(x) for x in (rule.mitre if rule else []) or []) if t]
    return {
        "run_id": run.public_id,
        "expected_verdict": sim.expected_verdict if sim else PATTERNS[s.pattern].expected_verdict,
        "escalation_required": bool(sim.escalation_required) if sim else PATTERNS[s.pattern].escalation_required,
        "your_verdict": inv.verdict, "you_escalated": bool(inv.escalate), "score": inv.score_total, "outcome": inv.outcome,
        "key_points": list(facts.get("key_points", [])),
        "explanation": {"en": explain(s.pattern, facts, "en"), "az": explain(s.pattern, facts, "az")},
        "expected_timeline": list(s.answer.timeline), "expected_evidence": list(s.answer.evidence),
        "mentor_feedback_az": s.answer.mentor_feedback_az, "common_mistakes_az": list(s.answer.common_mistakes_az),
        "techniques": techniques,
    }


def catalog(db: Session, user: User) -> list[dict[str, Any]]:
    runs = list(db.scalars(select(ScenarioRun).where(ScenarioRun.user_id == user.id).order_by(ScenarioRun.started_at.desc())))
    out = []
    for s in SCENARIOS:
        mine = [r for r in runs if r.scenario_key == s.key]
        completed = [r for r in mine if r.status == "completed"]
        scores = [r.investigation.score_total for r in completed if r.investigation and r.investigation.score_total is not None]
        active = next((r for r in mine if r.status == "in_progress"), None)
        out.append({**public(s), "attempts": len(mine), "completed": len(completed),
                    "best_score": max(scores) if scores else None,
                    "active_run": run_out(active) if active else None})
    return out


def detail(db: Session, user: User, key: str) -> dict[str, Any]:
    s = BY_KEY[key]
    runs = list(db.scalars(select(ScenarioRun).where(ScenarioRun.user_id == user.id, ScenarioRun.scenario_key == key)
                           .order_by(ScenarioRun.started_at.desc())))
    latest_done = next((r for r in runs if r.status == "completed"), None)
    return {**public(s), "runs": [run_out(r) for r in runs],
            "review": review(db, s, latest_done) if latest_done else None}
