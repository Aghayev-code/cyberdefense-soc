"""My Performance: XP ledger, level, streak and quality metrics, all derived from evaluated work.

XP rules (deliberately simple and explainable):
* investigation with a mentor evaluation: its score (0-100) x scenario difficulty multiplier (1.0 / 1.25 / 1.5;
  1.0 for alerts outside a scenario). Ungraded investigations (no answer key) earn no XP.
* finalized report: half of its quality score (0-50).
* Learning Center knowledge check: 20 XP the first time it is passed.
* Networking track: 5 XP per passed lesson check, 40 XP per passed lab, 60 XP per passed SOC scenario, once each.
  Self-reported Packet Tracer tasks earn nothing.
XP is never awarded for speed, clicks or repeated attempts; investigation time is shown but not rewarded.
"""
from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.enums import InvestigationStatus
from app.core.time import utcnow
from app.models import Investigation, LearningAttempt, Report, ScenarioRun, TrackAttempt, User, XpEntry
from app.simulation.scenarios import BY_KEY as SCENARIOS, SCENARIOS as ALL_SCENARIOS
from app.training import learning, networking
from app.training.networking import progress as net_progress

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
    track_rows = list(db.scalars(select(TrackAttempt).where(TrackAttempt.user_id == user.id, TrackAttempt.track == networking.TRACK,
                                                           TrackAttempt.passed.is_(True))))
    for m in networking.MODULES:
        if m.status == "planned" or not any(a.module == m.key for a in track_rows):
            continue
        for x in net_progress.status(m, track_rows)["xp"]:
            _add(db, have, user, "network", x["ref"], x["points"], x["reason"], x["when"])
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
        "workspace": workspace_stats(submitted, runs),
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
            "Investigations with a mentor evaluation: quality score x difficulty (beginner 1.0, intermediate 1.25, advanced 1.5). "
            "Quality weighs the rubric total and the seven skill categories equally; hints and poor decisions lower it.",
            "Finalized reports: half of the report quality score.",
            f"Learning Center: {learning.XP_PER_TOPIC} XP the first time a knowledge check is passed.",
            "No XP for speed, clicks, retries or ungraded work.",
        ],
    }


def workspace_stats(submitted: list[Investigation], runs: list[ScenarioRun]) -> dict[str, Any]:
    """Investigation-skill statistics, kept separate from XP: computed only from submitted, evaluated work."""
    from app.investigation.skills import CATEGORY_LABEL

    assessed = [i for i in submitted if (i.evaluation or {}).get("skills")]
    cats: dict[str, list[int]] = {k: [] for k in CATEGORY_LABEL}
    mistakes: dict[str, dict[str, Any]] = {}
    trend = []
    for i in assessed:
        sk = i.evaluation["skills"]
        for k, v in sk["categories"].items():
            if v.get("score") is not None and k in cats:
                cats[k].append(v["score"])
        for d in sk.get("decisions", []):
            if d.get("quality") == "poor" or d.get("choice") is None:
                key = f"decision:{d['id']}"
                m = mistakes.setdefault(key, {"text": {"en": f"Decision “{d['prompt']}”: poor or no choice",
                                                       "az": f"Qərar “{d['prompt']}”: zəif seçim və ya cavabsız"}, "count": 0})
                m["count"] += 1
        for imp in (i.evaluation or {}).get("improvements", []):
            key = "imp:" + imp["en"][:80]
            m = mistakes.setdefault(key, {"text": imp, "count": 0})
            m["count"] += 1
        if sk.get("missed_evidence"):
            m = mistakes.setdefault("missed", {"text": {"en": "Key events of the activity were not collected as evidence",
                                                         "az": "Fəaliyyətin əsas hadisələri sübut kimi toplanmayıb"}, "count": 0})
            m["count"] += 1
        trend.append({"id": i.public_id, "submitted_at": i.submitted_at, "skills": sk.get("overall"),
                      "quality": (i.evaluation or {}).get("quality_score")})

    def mean(v: list[int]) -> float | None:
        return round(sum(v) / len(v), 1) if v else None

    averages = {k: mean(v) for k, v in cats.items()}
    graded = [i for i in assessed if i.graded]
    correct = sum(1 for i in graded if (i.evaluation or {}).get("expected_verdict") == i.verdict)
    from app.simulation.scenarios import BY_KEY as SCN
    by_diff: dict[str, dict[str, Any]] = {d: {"total": 0, "completed": 0, "quality": []} for d in ("beginner", "intermediate", "advanced")}
    for s in SCN.values():
        by_diff[s.difficulty]["total"] += 1
    done: dict[str, set[str]] = {d: set() for d in by_diff}
    q_by_inv = {i.id: (i.evaluation or {}).get("quality_score") for i in submitted}
    for r in runs:
        s = SCN.get(r.scenario_key)
        if s and r.status == "completed":
            done[s.difficulty].add(s.key)
            if q_by_inv.get(r.investigation_id) is not None:
                by_diff[s.difficulty]["quality"].append(q_by_inv[r.investigation_id])
    difficulty = {d: {"scenarios_total": v["total"], "scenarios_completed": len(done[d]), "average_quality": mean(v["quality"])}
                  for d, v in by_diff.items()}
    ranked = sorted(((k, v) for k, v in averages.items() if v is not None), key=lambda kv: kv[1])
    weakest = [{"key": k, "label": {"en": CATEGORY_LABEL[k][0], "az": CATEGORY_LABEL[k][1]}, "average": v} for k, v in ranked[:3] if v < 75]
    half = len(trend) // 2
    first = [t["skills"] for t in trend[:half] if t["skills"] is not None]
    last = [t["skills"] for t in trend[half:] if t["skills"] is not None]
    return {
        "assessed": len(assessed),
        "average_skills": mean([t["skills"] for t in trend if t["skills"] is not None]),
        "average_quality": mean([t["quality"] for t in trend if t["quality"] is not None]),
        "categories": {k: {"label": {"en": CATEGORY_LABEL[k][0], "az": CATEGORY_LABEL[k][1]}, "average": v} for k, v in averages.items()},
        "accuracy": {"classification": _pct(correct, len(graded)), "evidence": averages["log_analysis"],
                     "correlation": averages["correlation"], "decisions": averages["decision_making"]},
        "by_difficulty": difficulty,
        "weakest": weakest,
        "frequent_mistakes": sorted(mistakes.values(), key=lambda m: -m["count"])[:6],
        "trend": trend[-12:],
        "improvement": round(mean(last) - mean(first), 1) if first and last else None,
    }


LEADERBOARD_SIZE = 20


def _display_name(full_name: str) -> str:
    """First name and last initial only: the leaderboard is visible to every analyst, across workspaces."""
    parts = full_name.split()
    if not parts:
        return "Analyst"
    return parts[0] if len(parts) == 1 else f"{parts[0]} {parts[-1][0]}."


def leaderboard(db: Session, me: User) -> dict[str, Any]:
    """Rank analysts by XP earned from evaluated work (the XP ledger). Ties: whoever reached it first."""
    total = func.sum(XpEntry.points).label("xp")
    last = func.max(XpEntry.occurred_at).label("last")
    rows = db.execute(
        select(User.id, User.full_name, total, last)
        .join(XpEntry, XpEntry.user_id == User.id)
        .where(User.is_active.is_(True), User.is_system_account.is_(False))
        .group_by(User.id, User.full_name)
        .having(func.sum(XpEntry.points) > 0)
        .order_by(total.desc(), last.asc(), User.id.asc())
    ).all()
    ranked = [{"rank": i + 1, "user_id": r.id, "name": _display_name(r.full_name), "xp": int(r.xp),
               "level": level_for(int(r.xp))["name"]} for i, r in enumerate(rows)]
    mine = next((x for x in ranked if x["user_id"] == me.id), None)
    out = [{k: v for k, v in x.items() if k != "user_id"} | {"is_you": x["user_id"] == me.id} for x in ranked[:LEADERBOARD_SIZE]]
    return {"entries": out, "total_ranked": len(ranked),
            "me": {"rank": mine["rank"], "xp": mine["xp"], "level": mine["level"]} if mine else None}


def networking_certificate(user: User, attempts: list[TrackAttempt]) -> dict[str, Any]:
    """The Networking track certificate: issued once every module is complete, from graded attempts only."""
    import hashlib

    modules = [m for m in networking.MODULES if m.status != "planned"]
    done, finished = 0, []
    for m in modules:
        st = net_progress.status(m, attempts)
        if st["completed"]:
            done += 1
            finished.append(max(x["when"] for x in st["xp"]))
    earned = bool(modules) and done == len(modules)
    out: dict[str, Any] = {"track": networking.TITLE, "modules_total": len(modules), "modules_completed": done,
                           "earned": earned}
    if earned:
        completed_at = max(finished)
        digest = hashlib.sha256(f"{user.public_id}|{networking.TRACK}|{completed_at.isoformat()}".encode()).hexdigest()
        out.update(certificate_id=f"CERT-NET-{digest[:10].upper()}", full_name=user.full_name, completed_at=completed_at,
                   xp=sum(net_progress.xp_possible(m) for m in modules))
    return out
