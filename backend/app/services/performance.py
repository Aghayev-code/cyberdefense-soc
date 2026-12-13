"""My Performance: XP ledger, level, streak and quality metrics, all derived from evaluated work.

XP rules (deliberately simple and explainable):
* investigation with a mentor evaluation: its score (0-100) x scenario difficulty multiplier (1.0 / 1.25 / 1.5;
  1.0 for alerts outside a scenario). Ungraded investigations (no answer key) earn no XP.
* finalized report: half of its quality score (0-50).
* Learning Center knowledge check: 20 XP the first time it is passed.
XP is never awarded for speed, clicks or repeated attempts; investigation time is shown but not rewarded.
"""
from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import InvestigationStatus
from app.core.time import utcnow
from app.models import Investigation, LearningAttempt, Report, ScenarioRun, User, XpEntry
from app.simulation.scenarios import BY_KEY as SCENARIOS, SCENARIOS as ALL_SCENARIOS
from app.training import learning

LEVELS: tuple[tuple[int, str], ...] = (
    (0, "Trainee"), (150, "SOC Analyst I"), (400, "SOC Analyst II"), (800, "SOC Analyst III"),
    (1400, "Senior Track I"), (2200, "Senior Track II"), (3200, "Tier 2 Ready"),
)


def level_for(xp: int) -> dict[str, Any]:
    idx = max(i for i, (floor, _n) in enumerate(LEVELS) if xp >= floor)
    floor, name = LEVELS[idx]
    nxt = LEVELS[idx + 1] if idx + 1 < len(LEVELS) else None
    return {"level": idx + 1, "name": name, "floor": floor, "next_at": nxt[0] if nxt else None,
            "next_name": nxt[1] if nxt else None,
            "progress": round((xp - floor) / (nxt[0] - floor), 4) if nxt else 1.0}


def _add(db: Session, have: set[tuple[str, str]], user: User, source_type: str, ref: str, points: int, reason: str, when) -> None:
    if (source_type, ref) in have or points <= 0:
        return
    db.add(XpEntry(user_id=user.id, source_type=source_type, source_ref=ref, points=points, reason=reason[:200], occurred_at=when))
    have.add((source_type, ref))


def sync_ledger(db: Session, user: User) -> None:
    """Record XP for evaluated work not yet in the ledger (idempotent; one entry per source)."""
    have = {tuple(r) for r in db.execute(select(XpEntry.source_type, XpEntry.source_ref).where(XpEntry.user_id == user.id)).all()}
    runs = {r.investigation_id: r for r in db.scalars(select(ScenarioRun).where(ScenarioRun.user_id == user.id))}
    invs = db.scalars(select(Investigation).where(Investigation.analyst_id == user.id, Investigation.submitted_at.is_not(None),
                                                  Investigation.graded.is_(True)))
    for inv in invs:
        run = runs.get(inv.id)
        scenario = SCENARIOS.get(run.scenario_key) if run else None
        mult = scenario.xp_multiplier if scenario else 1.0
        quality = (inv.evaluation or {}).get("quality_score")
        basis = quality if quality is not None else (inv.score_total or 0)
        pts = round(basis * mult)
        label = f"{scenario.key} ({scenario.difficulty}) " if scenario else ""
        _add(db, have, user, "investigation", inv.public_id, pts,
             f"Investigation {inv.public_id} {label}quality {basis}/100 (rubric {inv.score_total}/100)", inv.submitted_at)
    for rep in db.scalars(select(Report).where(Report.created_by_id == user.id, Report.status == "final")):
        _add(db, have, user, "report", rep.public_id, (rep.quality_score or 0) // 2,
             f"Report {rep.public_id} finalized with quality {rep.quality_score}/100", rep.finalized_at or rep.updated_at)
    first_pass: dict[str, LearningAttempt] = {}
    for a in db.scalars(select(LearningAttempt).where(LearningAttempt.user_id == user.id, LearningAttempt.passed.is_(True))
                        .order_by(LearningAttempt.created_at)):
        first_pass.setdefault(a.topic_key, a)
    for key, a in first_pass.items():
        topic = learning.BY_KEY.get(key)
        _add(db, have, user, "learning", key, learning.XP_PER_TOPIC,
             f"Knowledge check passed: {topic.title if topic else key} ({a.correct}/{a.total})", a.created_at)
    db.flush()


def _streaks(days: set[date], today: date) -> tuple[int, int]:
    if not days:
        return 0, 0
    longest, run, prev = 0, 0, None
    for d in sorted(days):
        run = run + 1 if prev and d - prev == timedelta(days=1) else 1
        longest, prev = max(longest, run), d
    current, d = 0, today if today in days else today - timedelta(days=1)
    while d in days:
        current += 1
        d -= timedelta(days=1)
    return current, longest


def _pct(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def summary(db: Session, user: User) -> dict[str, Any]:
    sync_ledger(db, user)
    ledger = list(db.scalars(select(XpEntry).where(XpEntry.user_id == user.id).order_by(XpEntry.occurred_at.desc())))
    xp = sum(e.points for e in ledger)
    today = utcnow().date()
    current, longest = _streaks({e.occurred_at.date() for e in ledger}, today)

    submitted = list(db.scalars(select(Investigation).where(Investigation.analyst_id == user.id,
                                                            Investigation.status != InvestigationStatus.OPEN.value,
                                                            Investigation.submitted_at.is_not(None))
                                .order_by(Investigation.submitted_at)))
    graded = [i for i in submitted if i.graded]
    correct = [i for i in graded if (i.evaluation or {}).get("expected_verdict") == i.verdict]
    esc_ok = [i for i in graded if i.escalation_quality == "correct"]
    durations = [i.duration_seconds for i in submitted if i.duration_seconds is not None]
    outcomes: dict[str, int] = {}
    for i in submitted:
        outcomes[i.outcome or "ungraded"] = outcomes.get(i.outcome or "ungraded", 0) + 1

    def avg(vals: list[int | None]) -> float | None:
        v = [x for x in vals if x is not None]
        return round(sum(v) / len(v), 1) if v else None

    reports = list(db.scalars(select(Report).where(Report.created_by_id == user.id, Report.status == "final")))
    attempts = list(db.scalars(select(LearningAttempt).where(LearningAttempt.user_id == user.id)))
    passed_topics = {a.topic_key for a in attempts if a.passed}
    runs = list(db.scalars(select(ScenarioRun).where(ScenarioRun.user_id == user.id)))
    done_scenarios = {r.scenario_key for r in runs if r.status == "completed"}

    return {
        "xp": xp, "level": level_for(xp), "levels": [{"floor": f, "name": n} for f, n in LEVELS],
        "streak": {"current": current, "longest": longest,
                   "active_today": today in {e.occurred_at.date() for e in ledger}},
        "investigations": {
            "completed": len(submitted), "graded": len(graded), "correct": len(correct),
            "accuracy": _pct(len(correct), len(graded)),
            "average_score": avg([i.score_total for i in graded]),
            "average_duration_seconds": round(sum(durations) / len(durations)) if durations else None,
            "escalation_quality": _pct(len(esc_ok), len(graded)),
            "escalation_breakdown": {k: sum(1 for i in graded if i.escalation_quality == k) for k in ("correct", "missed", "unnecessary")},
            "components": {"classification": avg([i.score_classification for i in graded]),
                           "evidence": avg([i.score_evidence for i in graded]),
                           "justification": avg([i.score_justification for i in graded])},
            "outcomes": outcomes,
            "recent": [{"id": i.public_id, "submitted_at": i.submitted_at, "score": i.score_total, "outcome": i.outcome,
                        "verdict": i.verdict, "duration_seconds": i.duration_seconds} for i in reversed(graded[-12:])],
        },
        "reports": {"finalized": len(reports), "average_quality": avg([r.quality_score for r in reports])},
        "learning": {"topics_total": len(learning.TOPICS), "topics_passed": len(passed_topics), "attempts": len(attempts),
                     "progress": _pct(len(passed_topics), len(learning.TOPICS))},
        "scenarios": {"total": len(ALL_SCENARIOS), "completed": len(done_scenarios), "attempts": len(runs)},
        "ledger": [{"source_type": e.source_type, "source_ref": e.source_ref, "points": e.points, "reason": e.reason,
                    "occurred_at": e.occurred_at} for e in ledger[:20]],
        "rules": [
            "Investigations with a mentor evaluation: score x difficulty (beginner 1.0, intermediate 1.25, advanced 1.5).",
            "Finalized reports: half of the report quality score.",
            f"Learning Center: {learning.XP_PER_TOPIC} XP the first time a knowledge check is passed.",
            "No XP for speed, clicks, retries or ungraded work.",
        ],
    }
