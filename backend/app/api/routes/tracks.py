"""Learning tracks API: Networking and the SOC expansion tracks share one engine and one set of routes.

/api/learning/tracks/{track}/... serves every track; the Networking URLs (/api/learning/tracks/networking/...) answer
exactly as before. Expected answers, explanations, mentor solutions and report rubrics never leave the server before
the matching submission. Real-tool tasks (and Networking's Packet Tracer tasks) are self-reported and never earn XP.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.core.permissions import Permission
from app.core.ratelimit import CERT_VERIFY_PER_IP
from app.core.time import utcnow
from app.db.session import get_db
from app.models import TrackAttempt, TrackReport, User
from app.schemas.common import StrictModel
from app.services import audit
from app.services import certificates as cert_svc
from app.services import performance as perf_svc
from app.training.tracks import engine, progress
from app.training.tracks import report as report_rubric
from app.training.tracks.registry import TRACKS, Track

router = APIRouter(tags=["learning-tracks"])

# the mentor's model report is shown once the report is passed, or after this many submissions
MODEL_REPORT_AFTER = 3


# ---------------------------------------------------------------- helpers

def _track(key: str) -> Track:
    tr = TRACKS.get(key)
    if tr is None:
        raise api_error(404, "not_found", "Track not found.")
    return tr


def _module(tr: Track, key: str):
    m = tr.by_key.get(key)
    if m is None or m.status == "planned":
        raise api_error(404, "not_found", "Module not found.")
    return m


def _attempts(db: Session, user: User, tr: Track, module: str | None = None) -> list[TrackAttempt]:
    q = select(TrackAttempt).where(TrackAttempt.user_id == user.id, TrackAttempt.track == tr.key)
    if module:
        q = q.where(TrackAttempt.module == module)
    return list(db.scalars(q.order_by(TrackAttempt.id.desc())))


def _public_status(tr: Track, m, attempts: list[TrackAttempt]) -> dict:
    st = progress.status(m, attempts, tr.title)
    earned = sum(x["points"] for x in st.pop("xp"))
    return {**st, "xp_earned": earned, "xp_possible": progress.xp_possible(m)}


def _record(db: Session, request: Request, user: User, tr: Track, m, part: str, item: str, answers: dict, result: dict) -> None:
    db.add(TrackAttempt(user_id=user.id, track=tr.key, module=m.key, part=part, item=item, answers=answers,
                        correct=result["correct"], total=result["total"], passed=result["passed"]))
    audit.record(db, action=f"learning.track_{part}", outcome="success", request=request, actor=user, target_type="track_module",
                 target_id=f"{tr.key}:{m.key}{':' + item if item else ''}",
                 details={"correct": result["correct"], "total": result["total"]})
    db.flush()
    if result["passed"]:
        perf_svc.sync_ledger(db, user)  # keep XP (and the leaderboard) current as work is passed
    db.commit()


def _check_tasks(tasks, answers: dict) -> None:
    err = engine.validate_tasks(tasks, answers)
    if err == "incomplete":
        raise api_error(422, "incomplete", "Answer every task before submitting.")
    if err:
        raise api_error(422, "invalid_answer", "One of the answers is not valid.")


def _report_view(tr: Track, m, user: User, db: Session, status: dict) -> dict | None:
    if m.report is None:
        return None
    row = db.scalar(select(TrackReport).where(TrackReport.user_id == user.id, TrackReport.track == tr.key,
                                              TrackReport.module == m.key))
    out = {"form": report_rubric.public(m.report), "open": status.get("report_open", False),
           "draft": dict(row.sections) if row else {k: "" for k in report_rubric.KEYS},
           "status": row.status if row else "draft", "score": row.score if row else None,
           "best_score": row.best_score if row else None, "submissions": row.submissions if row else 0,
           "last": row.rubric if row else None, "submitted_at": row.submitted_at if row else None}
    if row and (status.get("report_passed") or row.submissions >= MODEL_REPORT_AFTER):
        out.update(report_rubric.revealed(m.report))
    return out


def _track_out(tr: Track) -> dict:
    return {"key": tr.key, "title": tr.title, "title_az": tr.title_az, "icon": tr.icon, "summary": tr.summary, "path": tr.path}


# ---------------------------------------------------------------- tracks

@router.get("/learning/tracks")
def list_tracks(user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    rows = list(db.scalars(select(TrackAttempt).where(TrackAttempt.user_id == user.id)))
    items = []
    for tr in TRACKS.values():
        attempts = [a for a in rows if a.track == tr.key]
        done = sum(progress.status(m, attempts, tr.title)["completed"] for m in tr.active)
        items.append({"key": tr.key, "title": tr.title, "modules": len(tr.modules), "available": len(tr.active),
                      "completed": done, "title_az": tr.title_az, "icon": tr.icon, "summary": tr.summary, "path": tr.path})
    return {"items": items}


@router.get("/learning/tracks/{track}")
def track_detail(track: str, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    tr = _track(track)
    attempts = _attempts(db, user, tr)
    out = {"key": tr.key, "title": tr.title,
           "categories": [{"key": k, "title": t} for k, t in tr.categories],
           "modules": [{**engine.summary(m), **_public_status(tr, m, attempts)} for m in tr.modules]}
    if tr.key != "networking":
        out.update(_track_out(tr), cert_rule=tr.cert_rule)
    return out


# Declared before /{module} so that "certificate" is not read as a module key.
@router.get("/learning/tracks/{track}/certificate")
def track_certificate(track: str, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    tr = _track(track)
    return cert_svc.status(db, user, tr, _attempts(db, user, tr))


@router.get("/certificates/{cert_id}")
def verify_certificate(cert_id: str, request: Request, db: Session = Depends(get_db)):
    """Public: anyone holding a certificate id can check that it is genuine. Shows only what the certificate shows."""
    ip = request.client.host if request.client else "unknown"
    wait = CERT_VERIFY_PER_IP.retry_after(ip)
    if wait:
        raise api_error(429, "rate_limited", f"Too many verification requests. Try again in {wait} seconds.")
    CERT_VERIFY_PER_IP.hit(ip)
    if len(cert_id) > 24:
        raise api_error(404, "not_found", "No certificate with this id.")
    found = cert_svc.verify(db, cert_id, {k: t.title for k, t in TRACKS.items()})
    if found is None:
        raise api_error(404, "not_found", "No certificate with this id.")
    return found


@router.get("/learning/tracks/{track}/{key}")
def module_detail(track: str, key: str, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                  db: Session = Depends(get_db)):
    tr = _track(track)
    m = _module(tr, key)
    attempts = _attempts(db, user, tr, m.key)
    status = _public_status(tr, m, attempts)
    active = tr.active
    i = active.index(m)
    nav = {"previous": active[i - 1].key if i > 0 else None, "next": active[i + 1].key if i + 1 < len(active) else None}
    out = {**engine.summary(m), **status, "nav": nav, "faq": [{"q": q, "a": a} for q, a in m.faq],
           "theory": engine.theory(m),
           # the lab opens only after every lesson check is passed, the SOC scenario only after the lab
           "lab": engine.lab(m) if status["lab_open"] else None,
           "soc": engine.soc(m) if status["soc_open"] else None,
           "history": [{"part": a.part, "item": a.item, "correct": a.correct, "total": a.total, "passed": a.passed,
                        "created_at": a.created_at} for a in attempts if a.part not in ("pt", "ext")][:10]}
    if tr.key != "networking":
        out["track"] = _track_out(tr)
    if m.ext:
        out["ext"] = engine.ext(m)      # real-tool tasks can be done at any time; they are never graded
    if m.report:
        out["report"] = _report_view(tr, m, user, db, status)
    return out


class LessonCheckBody(StrictModel):
    answers: dict[str, int] = Field(max_length=30)


class LabBody(StrictModel):
    answers: dict[str, int | str] = Field(max_length=30)


class SocBody(StrictModel):
    answers: dict[str, int | str] = Field(max_length=30)
    conclusion: str = Field(min_length=20, max_length=4000)


class DoneBody(StrictModel):
    done: bool


class ReportBody(StrictModel):
    sections: dict[str, str] = Field(max_length=10)


@router.post("/learning/tracks/{track}/{key}/lessons/{lesson}/check")
def lesson_check(track: str, key: str, lesson: str, body: LessonCheckBody, request: Request,
                 user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    tr = _track(track)
    m = _module(tr, key)
    ls = next((x for x in m.lessons if x.key == lesson), None)
    if ls is None or not ls.questions:
        raise api_error(404, "not_found", "Lesson check not found.")
    if set(body.answers) != {q.id for q in ls.questions}:
        raise api_error(422, "incomplete", "Answer every question before submitting.")
    if any(not 0 <= body.answers[q.id] < len(q.options) for q in ls.questions):
        raise api_error(422, "invalid_answer", "One of the answers is not a valid option.")
    result = engine.grade_lesson(ls, body.answers)
    _record(db, request, user, tr, m, "lesson", ls.key, body.answers, result)
    return result


@router.post("/learning/tracks/{track}/{key}/lab")
def lab_submit(track: str, key: str, body: LabBody, request: Request,
               user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    tr = _track(track)
    m = _module(tr, key)
    if not progress.status(m, _attempts(db, user, tr, m.key))["lab_open"]:
        raise api_error(409, "lessons_required", "Pass every lesson check of this module before the lab.")
    _check_tasks(m.lab, body.answers)
    result = engine.grade_tasks(m.lab, body.answers)
    _record(db, request, user, tr, m, "lab", "", body.answers, result)
    return result


@router.post("/learning/tracks/{track}/{key}/soc")
def soc_submit(track: str, key: str, body: SocBody, request: Request,
               user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    tr = _track(track)
    m = _module(tr, key)
    if not progress.status(m, _attempts(db, user, tr, m.key))["soc_open"] or m.soc is None:
        raise api_error(409, "lab_required", "Pass the lab of this module before the SOC scenario.")
    _check_tasks(m.soc.tasks, body.answers)
    result = engine.grade_tasks(m.soc.tasks, body.answers)
    _record(db, request, user, tr, m, "soc", "", {**body.answers, "_conclusion": body.conclusion.strip()}, result)
    # the model answer (and mentor solution) is shown only now, after the analyst's own conclusion has been submitted
    out = {**result, "model_answer": m.soc.model_answer, "key_points": list(m.soc.key_points)}
    if m.soc.solution:
        out["solution"] = [{"heading": h, "text": t} for h, t in m.soc.solution]
    return out


def _self_report(db: Session, request: Request, user: User, tr: Track, m, part: str, item: str, done: bool) -> dict:
    db.add(TrackAttempt(user_id=user.id, track=tr.key, module=m.key, part=part, item=item, answers={},
                        correct=int(done), total=1, passed=done))
    audit.record(db, action=f"learning.track_{part}", outcome="success", request=request, actor=user, target_type="track_module",
                 target_id=f"{tr.key}:{m.key}:{item}", details={"done": done})
    db.commit()
    return {"id": item, "done": done}


@router.put("/learning/tracks/{track}/{key}/pt/{pt_id}")
def pt_toggle(track: str, key: str, pt_id: str, body: DoneBody, request: Request,
              user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    """Self-reported Packet Tracer progress (done / not done). Not graded and never rewarded with XP."""
    tr = _track(track)
    m = _module(tr, key)
    if not any(p.id == pt_id for ls in m.lessons for p in ls.pt):
        raise api_error(404, "not_found", "Packet Tracer task not found.")
    db.add(TrackAttempt(user_id=user.id, track=tr.key, module=m.key, part="pt", item=pt_id, answers={},
                        correct=int(body.done), total=1, passed=body.done))
    db.commit()
    return {"id": pt_id, "done": body.done}


@router.put("/learning/tracks/{track}/{key}/ext/{ext_id}")
def ext_toggle(track: str, key: str, ext_id: str, body: DoneBody, request: Request,
               user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    """Self-reported real-tool task (done / not done). Never graded and never XP; required ones count for the certificate."""
    tr = _track(track)
    m = _module(tr, key)
    if not any(e.id == ext_id for e in m.ext):
        raise api_error(404, "not_found", "Tool task not found.")
    return _self_report(db, request, user, tr, m, "ext", ext_id, body.done)


def _clean_sections(body: ReportBody) -> dict[str, str]:
    unknown = set(body.sections) - set(report_rubric.KEYS)
    if unknown:
        raise api_error(422, "invalid_section", "Unknown report section.")
    if any(len(v) > report_rubric.MAX_SECTION_CHARS for v in body.sections.values()):
        raise api_error(422, "too_long", f"A section can have at most {report_rubric.MAX_SECTION_CHARS} characters.")
    return {k: (body.sections.get(k) or "") for k in report_rubric.KEYS}


def _report_row(db: Session, user: User, tr: Track, m) -> TrackReport:
    row = db.scalar(select(TrackReport).where(TrackReport.user_id == user.id, TrackReport.track == tr.key,
                                              TrackReport.module == m.key))
    if row is None:
        row = TrackReport(user_id=user.id, track=tr.key, module=m.key, sections={k: "" for k in report_rubric.KEYS},
                          status="draft", submissions=0)
        db.add(row)
    return row


@router.put("/learning/tracks/{track}/{key}/report")
def report_save(track: str, key: str, body: ReportBody, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                db: Session = Depends(get_db)):
    """Save the capstone report draft. Not graded."""
    tr = _track(track)
    m = _module(tr, key)
    if m.report is None:
        raise api_error(404, "not_found", "This module has no incident report.")
    row = _report_row(db, user, tr, m)
    row.sections = _clean_sections(body)
    row.updated_at = utcnow()
    db.commit()
    return {"saved": True, "updated_at": row.updated_at}


@router.post("/learning/tracks/{track}/{key}/report/submit")
def report_submit(track: str, key: str, body: ReportBody, request: Request,
                  user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    tr = _track(track)
    m = _module(tr, key)
    if m.report is None:
        raise api_error(404, "not_found", "This module has no incident report.")
    st = progress.status(m, _attempts(db, user, tr, m.key), tr.title)
    if not st.get("report_open"):
        raise api_error(409, "soc_required", "Pass the SOC scenario of this capstone before submitting the report.")
    sections = _clean_sections(body)
    if sum(len(v.strip()) for v in sections.values()) < 200:
        raise api_error(422, "too_short", "Write the report before submitting it.")
    result = report_rubric.grade(m.report, sections)
    row = _report_row(db, user, tr, m)
    row.sections, row.status, row.score = sections, "submitted", result["score"]
    row.best_score = max(row.best_score or 0, result["score"])
    row.rubric, row.submissions, row.submitted_at = result, (row.submissions or 0) + 1, utcnow()
    _record(db, request, user, tr, m, "report", "", {"score": result["score"]},
            {"correct": result["score"], "total": 100, "passed": result["passed"]})
    out = {**result, "submissions": row.submissions}
    if result["passed"] or row.best_score >= report_rubric.PASS_MARK or row.submissions >= MODEL_REPORT_AFTER:
        out.update(report_rubric.revealed(m.report))
    return out
