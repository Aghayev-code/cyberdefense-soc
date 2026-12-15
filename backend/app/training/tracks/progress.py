"""Progress of one analyst through a track module, derived from graded track attempts (first written for Networking v2).

Rows of track_attempts: part "lesson" (item = lesson key), "lab", "soc" and "pt" (item = Packet Tracer task id,
self-reported done/undone; the newest row wins and it is never graded or rewarded). Older v1 rows ("theory" /
"practice") still count for the draft modules, whose lab is the v1 practice set and whose last lesson holds the v1
theory questions.
Gating: the lab opens when every lesson check is passed, the SOC scenario when the lab is passed. A module is
complete when its SOC scenario (or, for a draft module without one, its lab) is passed and, on a capstone with an
incident report, when that report is passed too. Rows of part "ext" (real-tool tasks) work like "pt": self-reported,
newest row wins, never graded or rewarded. Rows of part "report" hold the rubric score of a submitted capstone report.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from app.training.tracks.engine import XP_LAB, XP_LESSON, XP_REPORT, XP_SOC, TrackModule


def _first_pass(rows: list[Any]) -> datetime | None:
    times = [r.created_at for r in rows if r.passed]
    return min(times) if times else None


def _latest_done(rows: list[Any]) -> list[str]:
    latest: dict[str, Any] = {}
    for a in sorted(rows, key=lambda a: a.id):
        latest[a.item] = a
    return sorted(k for k, a in latest.items() if a.passed)


def status(m: TrackModule, attempts: list[Any], label: str = "Networking") -> dict[str, Any]:
    """attempts: TrackAttempt rows of this user (any order); only those of module m are used."""
    mine = [a for a in attempts if a.module == m.key]
    legacy = m.status == "draft"
    lessons: dict[str, datetime | None] = {}
    for i, ls in enumerate(m.lessons):
        rows = [a for a in mine if a.part == "lesson" and a.item == ls.key]
        if legacy and i == len(m.lessons) - 1:
            rows += [a for a in mine if a.part == "theory"]
        lessons[ls.key] = _first_pass(rows)
    lesson_ok = {ls.key: (not ls.questions) or lessons[ls.key] is not None for ls in m.lessons}
    lab_rows = [a for a in mine if a.part == "lab" or (legacy and a.part == "practice")]
    soc_rows = [a for a in mine if a.part == "soc"]
    lab_at, soc_at = _first_pass(lab_rows), _first_pass(soc_rows)
    best = max(lab_rows, key=lambda a: (a.correct, -a.id), default=None)
    soc_best = max(soc_rows, key=lambda a: (a.correct, -a.id), default=None)
    lessons_passed = bool(m.lessons) and all(lesson_ok.values())
    lab_passed = lessons_passed and lab_at is not None and bool(m.lab)
    soc_passed = lab_passed and soc_at is not None and m.soc is not None
    stage_done = soc_passed if m.soc else lab_passed
    report_rows = [a for a in mine if a.part == "report"]
    report_at = _first_pass(report_rows) if stage_done and m.report else None
    completed = stage_done and (report_at is not None if m.report else True)
    out = {
        "lessons_passed": lessons_passed,
        "lesson_status": {k: v for k, v in lesson_ok.items()},
        "lab_open": lessons_passed and bool(m.lab),
        "lab_passed": lab_passed,
        "lab_best": {"correct": best.correct, "total": best.total} if best else None,
        "soc_open": lab_passed and m.soc is not None,
        "soc_passed": soc_passed,
        "soc_best": {"correct": soc_best.correct, "total": soc_best.total} if soc_best else None,
        "completed": completed,
        "pt_done": _latest_done([a for a in mine if a.part == "pt"]),
        "xp": xp_items(m, lessons, lab_at if lab_passed else None, soc_at if soc_passed else None, report_at, label),
    }
    if m.ext:
        out["ext_done"] = [k for k in _latest_done([a for a in mine if a.part == "ext"]) if any(e.id == k for e in m.ext)]
    if m.report:
        out["report_open"] = stage_done
        out["report_passed"] = report_at is not None
        out["report_best"] = max((a.correct for a in report_rows), default=None)
    return out


def xp_items(m: TrackModule, lessons: dict[str, datetime | None], lab_at: datetime | None,
             soc_at: datetime | None, report_at: datetime | None = None, label: str = "Networking") -> list[dict[str, Any]]:
    """XP for evaluated work only, once each: a passed lesson check, the passed lab, the passed SOC scenario and,
    on a capstone, the passed incident report. Real-tool tasks never earn XP."""
    out = []
    for ls in m.lessons:
        when = lessons.get(ls.key)
        if ls.questions and when is not None:
            out.append({"ref": f"n{m.num}:lesson:{ls.key}"[:40], "points": XP_LESSON, "when": when,
                        "reason": f"{label} {m.num}: lesson check passed ({ls.title})"})
    if lab_at is not None:
        out.append({"ref": f"n{m.num}:lab", "points": XP_LAB, "when": lab_at, "reason": f"{label} {m.num}: lab passed ({m.title})"})
    if soc_at is not None:
        out.append({"ref": f"n{m.num}:soc", "points": XP_SOC, "when": soc_at,
                    "reason": f"{label} {m.num}: SOC scenario passed ({m.title})"})
    if report_at is not None:
        out.append({"ref": f"n{m.num}:report", "points": XP_REPORT, "when": report_at,
                    "reason": f"{label} {m.num}: incident report passed ({m.title})"})
    return out


def xp_possible(m: TrackModule) -> int:
    return (XP_LESSON * sum(1 for ls in m.lessons if ls.questions) + (XP_LAB if m.lab else 0) + (XP_SOC if m.soc else 0)
            + (XP_REPORT if m.report else 0))
