"""Phase 7: training scenarios, Learning Center, Detection Rule Testing Lab and My Performance."""
from __future__ import annotations

import math

from fastapi import APIRouter, Depends, Request
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.core.config import Settings, get_settings
from app.core.permissions import Permission, has_permission
from app.db.session import get_db
from app.detection import lab
from app.detection.engine import logic_summary, sync_native_rules
from app.models import DetectionRule, LearningAttempt, TrackAttempt, User, WrittenAnswer
from app.core.time import utcnow
from app.schemas.common import StrictModel
from app.services import audit
from app.services import performance as perf_svc
from app.services import scenarios as scenario_svc
from app.simulation.scenarios import BY_KEY as SCENARIOS
from app.training import learning
from app.training import networking

router = APIRouter(tags=["training"])


# ---------------------------------------------------------------- scenarios

def _scenario(key: str):
    s = SCENARIOS.get(key.upper())
    if s is None:
        raise api_error(404, "not_found", "Scenario not found.")
    return s


@router.get("/scenarios")
def list_scenarios(user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    return {"items": scenario_svc.catalog(db, user)}


@router.get("/scenarios/{key}")
def get_scenario(key: str, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    return scenario_svc.detail(db, user, _scenario(key).key)


@router.post("/scenarios/{key}/start")
def start_scenario(key: str, request: Request, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                   db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    s = _scenario(key)
    if not has_permission(user.role, Permission.INVESTIGATIONS_WORK):
        raise api_error(403, "forbidden", "Your role cannot work investigations, so it cannot run training scenarios.")
    try:
        run, created = scenario_svc.start(db, settings, user, s)
    except scenario_svc.ScenarioError as e:
        db.rollback()
        raise api_error(e.status, e.code, e.message)
    if created:
        audit.record(db, action="scenario.start", outcome="success", request=request, actor=user, target_type="scenario_run",
                     target_id=run.public_id, details={"scenario": s.key, "events": run.events_generated})
    db.commit()
    db.refresh(run)
    return {"created": created, "run": scenario_svc.run_out(run)}


# ---------------------------------------------------------------- Learning Center

def _topic(key: str):
    t = learning.BY_KEY.get(key)
    if t is None:
        raise api_error(404, "not_found", "Topic not found.")
    return t


def _topic_status(attempts: list[LearningAttempt], key: str) -> dict:
    mine = [a for a in attempts if a.topic_key == key]
    best = max(mine, key=lambda a: (a.correct, -a.id), default=None)
    return {"attempts": len(mine), "passed": any(a.passed for a in mine),
            "best": {"correct": best.correct, "total": best.total} if best else None}


@router.get("/learning/topics")
def list_topics(user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    attempts = list(db.scalars(select(LearningAttempt).where(LearningAttempt.user_id == user.id)))
    return {"pass_ratio": learning.PASS_RATIO, "xp_per_topic": learning.XP_PER_TOPIC,
            "items": [{"key": t.key, "title": t.title, "title_az": t.title_az, "summary": t.summary,
                       "questions": len(t.questions), **_topic_status(attempts, t.key)} for t in learning.TOPICS]}


@router.get("/learning/topics/{key}")
def get_topic(key: str, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    t = _topic(key)
    attempts = list(db.scalars(select(LearningAttempt).where(LearningAttempt.user_id == user.id, LearningAttempt.topic_key == t.key)
                               .order_by(LearningAttempt.id.desc())))
    i = learning.TOPICS.index(t)
    nav = {"previous": learning.TOPICS[i - 1].key if i > 0 else None,
           "next": learning.TOPICS[i + 1].key if i + 1 < len(learning.TOPICS) else None}
    saved = {w.question_id: w for w in db.scalars(select(WrittenAnswer).where(WrittenAnswer.user_id == user.id,
                                                                            WrittenAnswer.topic_key == t.key))}
    out = learning.public(t)
    for q in out["written"]:
        w, model = saved.get(q["id"]), learning.written_question(t, q["id"])
        # The model answer is only returned once this analyst has written and saved their own answer.
        q["saved"] = ({"answer": w.answer, "covered": w.covered, "updated_at": w.updated_at,
                       "model_answer": model.model_answer, "key_points": list(model.key_points)} if w and model else None)
    practice = [{"key": s.key, "title": s.title, "difficulty": s.difficulty} for k in learning.PRACTICE.get(t.key, ())
                if (s := SCENARIOS.get(k))]
    return {**out, **_topic_status(attempts, t.key), "nav": nav, "practice": practice,
            "pass_mark": math.ceil(learning.PASS_RATIO * len(t.questions) - 1e-9),
            "history": [{"correct": a.correct, "total": a.total, "passed": a.passed, "created_at": a.created_at} for a in attempts[:5]]}


class CheckBody(StrictModel):
    answers: dict[str, int] = Field(max_length=20)


@router.post("/learning/topics/{key}/check")
def submit_check(key: str, body: CheckBody, request: Request, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                 db: Session = Depends(get_db)):
    t = _topic(key)
    ids = {q.id for q in t.questions}
    if set(body.answers) != ids:
        raise api_error(422, "incomplete_check", "Answer every question before submitting.")
    for q in t.questions:
        if not 0 <= body.answers[q.id] < len(q.options):
            raise api_error(422, "invalid_answer", "One of the answers is not a valid option.")
    result = learning.grade(t, body.answers)
    first_pass = result["passed"] and not db.scalar(
        select(LearningAttempt.id).where(LearningAttempt.user_id == user.id, LearningAttempt.topic_key == t.key,
                                         LearningAttempt.passed.is_(True)))
    db.add(LearningAttempt(user_id=user.id, topic_key=t.key, answers=body.answers, correct=result["correct"],
                           total=result["total"], passed=result["passed"]))
    audit.record(db, action="learning.check", outcome="success", request=request, actor=user, target_type="learning_topic",
                 target_id=t.key, details={"correct": result["correct"], "total": result["total"], "passed": result["passed"]})
    db.flush()
    perf_svc.sync_ledger(db, user)
    db.commit()
    return {**result, "xp_awarded": learning.XP_PER_TOPIC if first_pass else 0}


class WrittenBody(StrictModel):
    answer: str = Field(min_length=15, max_length=4000)


@router.get("/learning/glossary")
def get_glossary(_: User = Depends(require_permission(Permission.TRAINING_ACCESS))):
    return {"items": learning.glossary()}


def _saved_answer(db: Session, user: User, key: str, qid: str) -> WrittenAnswer | None:
    return db.scalar(select(WrittenAnswer).where(WrittenAnswer.user_id == user.id, WrittenAnswer.topic_key == key,
                                                 WrittenAnswer.question_id == qid))


@router.post("/learning/topics/{key}/written/{qid}")
def written_answer(key: str, qid: str, body: WrittenBody, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                   db: Session = Depends(get_db)):
    """Save the analyst's own answer, then reveal the model answer. Rewriting an answer clears the ticked points."""
    t = _topic(key)
    w = learning.written_question(t, qid)
    if w is None:
        raise api_error(404, "not_found", "Question not found.")
    if len(body.answer.split()) < 3:
        raise api_error(422, "answer_too_short", "Write your answer in a few words before comparing it with the model answer.")
    row = _saved_answer(db, user, t.key, w.id)
    if row is None:
        row = WrittenAnswer(user_id=user.id, topic_key=t.key, question_id=w.id, answer=body.answer.strip(), covered=[])
        db.add(row)
    else:
        row.answer, row.covered, row.updated_at = body.answer.strip(), [], utcnow()
    db.commit()
    return {"id": w.id, "model_answer": w.model_answer, "key_points": list(w.key_points), "updated_at": row.updated_at}


class CoveredBody(StrictModel):
    covered: list[int] = Field(max_length=20)


@router.put("/learning/topics/{key}/written/{qid}/covered")
def written_covered(key: str, qid: str, body: CoveredBody, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                    db: Session = Depends(get_db)):
    """Remember which key points of the model answer the analyst says their answer covered (self-assessment, no XP)."""
    t = _topic(key)
    w = learning.written_question(t, qid)
    if w is None:
        raise api_error(404, "not_found", "Question not found.")
    row = _saved_answer(db, user, t.key, w.id)
    if row is None:
        raise api_error(409, "no_answer", "Write and compare your answer before marking key points.")
    if any(not 0 <= i < len(w.key_points) for i in body.covered):
        raise api_error(422, "invalid_point", "One of the key points does not exist.")
    row.covered = sorted(set(body.covered))
    db.commit()
    return {"covered": row.covered}


# ---------------------------------------------------------------- Learning tracks (Networking)

def _module(key: str):
    m = networking.BY_KEY.get(key)
    if m is None:
        raise api_error(404, "not_found", "Module not found.")
    return m


def _track_attempts(db: Session, user: User, module: str | None = None) -> list[TrackAttempt]:
    q = select(TrackAttempt).where(TrackAttempt.user_id == user.id, TrackAttempt.track == networking.TRACK)
    if module:
        q = q.where(TrackAttempt.module == module)
    return list(db.scalars(q.order_by(TrackAttempt.id.desc())))


def _module_status(attempts: list[TrackAttempt], key: str) -> dict:
    mine = [a for a in attempts if a.module == key]
    th = [a for a in mine if a.part == "theory"]
    pr = [a for a in mine if a.part == "practice"]
    best = max(pr, key=lambda a: (a.correct, -a.id), default=None)
    return {"theory_passed": any(a.passed for a in th), "practice_passed": any(a.passed for a in pr),
            "practice_best": {"correct": best.correct, "total": best.total} if best else None}


@router.get("/learning/tracks")
def list_tracks(user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    attempts = _track_attempts(db, user)
    done = sum(_module_status(attempts, m.key)["practice_passed"] for m in networking.MODULES)
    return {"items": [{"key": networking.TRACK, "title": networking.TITLE, "modules": len(networking.MODULES), "completed": done}]}


@router.get("/learning/tracks/networking")
def networking_track(user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    attempts = _track_attempts(db, user)
    return {"key": networking.TRACK, "title": networking.TITLE, "pass_ratio": networking.PASS_RATIO,
            "modules": [{**networking.summary(m), **_module_status(attempts, m.key)} for m in networking.MODULES]}


@router.get("/learning/tracks/networking/{key}")
def networking_module(key: str, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    m = _module(key)
    attempts = _track_attempts(db, user, m.key)
    status = _module_status(attempts, m.key)
    i = networking.MODULES.index(m)
    nav = {"previous": networking.MODULES[i - 1].key if i > 0 else None,
           "next": networking.MODULES[i + 1].key if i + 1 < len(networking.MODULES) else None}
    return {**networking.summary(m), **status, "nav": nav, "theory": networking.theory(m),
            # practice opens only after the theory check has been passed
            "practice": networking.practice(m) if status["theory_passed"] else None,
            "history": [{"part": a.part, "correct": a.correct, "total": a.total, "passed": a.passed, "created_at": a.created_at}
                        for a in attempts[:8]]}


class TheoryBody(StrictModel):
    answers: dict[str, int] = Field(max_length=20)


class PracticeBody(StrictModel):
    answers: dict[str, int | str] = Field(max_length=20)


def _record(db: Session, request: Request, user: User, m, part: str, answers: dict, result: dict) -> None:
    db.add(TrackAttempt(user_id=user.id, track=networking.TRACK, module=m.key, part=part, answers=answers,
                        correct=result["correct"], total=result["total"], passed=result["passed"]))
    audit.record(db, action=f"learning.track_{part}", outcome="success", request=request, actor=user, target_type="track_module",
                 target_id=f"{networking.TRACK}:{m.key}", details={"correct": result["correct"], "total": result["total"]})
    db.commit()


@router.post("/learning/tracks/networking/{key}/theory")
def networking_theory(key: str, body: TheoryBody, request: Request, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                      db: Session = Depends(get_db)):
    m = _module(key)
    if set(body.answers) != {q.id for q in m.questions}:
        raise api_error(422, "incomplete_check", "Answer every question before submitting.")
    if any(not 0 <= body.answers[q.id] < len(q.options) for q in m.questions):
        raise api_error(422, "invalid_answer", "One of the answers is not a valid option.")
    result = networking.grade_theory(m, body.answers)
    _record(db, request, user, m, "theory", body.answers, result)
    return result


@router.post("/learning/tracks/networking/{key}/practice")
def networking_practice(key: str, body: PracticeBody, request: Request, user: User = Depends(require_permission(Permission.TRAINING_ACCESS)),
                        db: Session = Depends(get_db)):
    m = _module(key)
    if not _module_status(_track_attempts(db, user, m.key), m.key)["theory_passed"]:
        raise api_error(409, "theory_required", "Pass the theory check of this module before the practice.")
    tasks = {t.id: t for t in m.tasks}
    if set(body.answers) != set(tasks):
        raise api_error(422, "incomplete_practice", "Answer every task before submitting.")
    for tid, a in body.answers.items():
        t = tasks[tid]
        bad = (not isinstance(a, int) or not 0 <= a < len(t.options)) if t.kind == "choice" else (not isinstance(a, str) or not 0 < len(a) <= 200)
        if bad:
            raise api_error(422, "invalid_answer", f"Answer for task {tid} is not valid.")
    result = networking.grade_practice(m, body.answers)
    _record(db, request, user, m, "practice", body.answers, result)
    return result


# ---------------------------------------------------------------- Detection Rule Testing Lab

@router.get("/detection/lab/datasets")
def lab_datasets(_: User = Depends(require_permission(Permission.RULES_READ)), db: Session = Depends(get_db)):
    sync_native_rules(db)
    rules = db.scalars(select(DetectionRule).order_by(DetectionRule.rule_id))
    return {
        "datasets": [{"key": d.key, "name": d.name, "description": d.description, "hours": d.hours, "intensity": d.intensity}
                     for d in lab.DATASETS],
        "rules": [{"rule_id": r.rule_id, "title": r.title, "category": r.category, "enabled": r.enabled,
                   "threshold": r.threshold, "timeframe_seconds": r.timeframe_seconds, "logic": logic_summary(r),
                   "aggregation": r.aggregation} for r in rules],
    }


class LabRunBody(StrictModel):
    rule_id: str = Field(min_length=3, max_length=64)
    dataset: str = Field(min_length=3, max_length=16)
    threshold: float | None = Field(default=None, ge=1, le=10_000_000_000)
    timeframe_seconds: int | None = Field(default=None, ge=60, le=86_400)


@router.post("/detection/lab/run")
def lab_run(body: LabRunBody, request: Request, user: User = Depends(require_permission(Permission.RULES_READ)),
            db: Session = Depends(get_db)):
    if body.dataset not in lab.DATASET_BY_KEY:
        raise api_error(404, "not_found", "Dataset not found.")
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == body.rule_id))
    if rule is None:
        raise api_error(404, "not_found", "Rule not found.")
    result = lab.run_test(rule, rule.rule_id, body.dataset, threshold=body.threshold, timeframe_seconds=body.timeframe_seconds)
    audit.record(db, action="detection.lab_test", outcome="success", request=request, actor=user, target_type="detection_rule",
                 target_id=rule.rule_id, details={"dataset": body.dataset, "threshold": result["threshold"],
                                                  "timeframe_seconds": result["timeframe_seconds"], "confusion": result["confusion"]})
    db.commit()
    return {"rule": {"rule_id": rule.rule_id, "title": rule.title, "category": rule.category, "logic": logic_summary(rule),
                     "stored_threshold": rule.threshold, "stored_timeframe_seconds": rule.timeframe_seconds}, **result}


# ---------------------------------------------------------------- My Performance

@router.get("/performance/me")
def my_performance(user: User = Depends(require_permission(Permission.TRAINING_ACCESS)), db: Session = Depends(get_db)):
    out = perf_svc.summary(db, user)
    db.commit()
    return out
