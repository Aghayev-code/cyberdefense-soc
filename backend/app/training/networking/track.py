"""Networking track, version 2: the five-part module (Theory, Knowledge Check, Practical Lab, SOC Scenario, Completion).

* Theory: many short sub-topics ("alt başlıq"). Each has sections in the Learning Center format and, where it
  applies, a Cisco Packet Tracer task the analyst does on their own computer (self-reported, never graded or
  rewarded).
* Knowledge Check: every sub-topic has its own small quiz, graded on the server.
* Practical Lab: opens when every sub-topic quiz is passed. Tasks are answered with the in-browser lab tools
  (terminal, capture viewer, subnet calculator, Cisco CLI simulator) or from evidence; graded on the server.
* SOC Scenario: opens when the lab is passed. Evidence (logs, captures, alerts) plus graded questions and a
  written conclusion compared with a model answer after submission.
* Completion: XP for evaluated work only (sub-topic quizzes, lab, SOC scenario), once each.

Expected answers and explanations never leave the server before the matching submission.
All addresses, hosts, logs and captures are synthetic lab data (private and documentation ranges).
"""
from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass, field, replace

from app.training.networking.model import Packet, Question, Task, task_correct

LAB_RATIO = 0.75
XP_LESSON, XP_LAB, XP_SOC = 5, 40, 60


@dataclass(frozen=True)
class Section:
    heading: str
    body: str                                   # paragraphs separated by "\n"; lines starting with "• " are list items
    simple: str = ""                            # "Sadə dillə"
    example: str = ""                           # "Gündəlik həyatdan nümunə"
    table: tuple[tuple[str, ...], ...] = ()     # first row is the header
    code: str = ""                              # commands or output, shown monospaced
    note: str = ""                              # tip / warning / SOC remark
    note_kind: str = "tip"                      # tip | warn | soc | pt


@dataclass(frozen=True)
class PTLab:
    """A Cisco Packet Tracer task. mode: ok (fully possible), lim (limited), no (not shown in PT; alternative given)."""
    id: str
    title: str
    mode: str
    steps: tuple[tuple[str, str], ...]          # (kind, text); kind: do | cmd | sim | look | check | site
    expected: str
    note: str = ""


@dataclass(frozen=True)
class Lesson:
    key: str
    title: str
    short: str                                  # one-sentence summary ("Qısa məlumat")
    sections: tuple[Section, ...]
    questions: tuple[Question, ...]
    pt: tuple[PTLab, ...] = ()


@dataclass(frozen=True)
class Soc:
    title: str
    brief: str
    evidence: tuple[tuple[str, str], ...]       # (label, log / output text)
    tasks: tuple[Task, ...]
    conclusion: str                             # what to write in the conclusion
    model_answer: str
    key_points: tuple[str, ...] = ()


@dataclass(frozen=True)
class TrackModule:
    key: str
    num: int
    category: str
    title: str
    title_az: str
    icon: str
    summary: str
    status: str = "ready"                       # ready | draft (short version, being expanded) | planned
    lessons: tuple[Lesson, ...] = ()
    faq: tuple[tuple[str, str], ...] = ()
    lab: tuple[Task, ...] = ()
    real_tools: tuple[tuple[str, str, str], ...] = ()
    capture: tuple[Packet, ...] = ()
    cli: str = ""                               # CLI simulator topology key used by the lab ("" = none)
    soc: Soc | None = None
    platform: tuple[tuple[str, str], ...] = field(default=())


CATEGORIES = (
    ("basics", "I. Əsaslar"),
    ("ip", "II. IP və Routing"),
    ("services", "III. Şəbəkə xidmətləri"),
    ("enterprise", "IV. Şirkət şəbəkəsi"),
    ("soc", "V. Təhlükəsizlik və SOC"),
)


# ---------------------------------------------------------------- option shuffling


def _seed(*parts: str) -> random.Random:
    return random.Random(int.from_bytes(hashlib.sha256(":".join(parts).encode()).digest()[:8], "big"))


def _shuffled(scope: str, item):
    """Stable per-item option order so the right answer is not always in the same position."""
    if not item.options or item.correct < 0:
        return item
    order = list(range(len(item.options)))
    _seed(scope, item.id).shuffle(order)
    return replace(item, options=tuple(item.options[i] for i in order), correct=order.index(item.correct))


def prepare(m: TrackModule) -> TrackModule:
    lessons = tuple(replace(ls, questions=tuple(_shuffled(f"{m.key}/{ls.key}", q) for q in ls.questions)) for ls in m.lessons)
    soc = replace(m.soc, tasks=tuple(_shuffled(f"{m.key}/soc", t) for t in m.soc.tasks)) if m.soc else None
    return replace(m, lessons=lessons, lab=tuple(_shuffled(f"{m.key}/lab", t) for t in m.lab), soc=soc)


# ---------------------------------------------------------------- grading


def lesson_pass_mark(n: int) -> int:
    return n if n <= 2 else n - 1


def lab_pass_mark(n: int) -> int:
    return math.ceil(LAB_RATIO * n - 1e-9)


def grade_lesson(ls: Lesson, answers: dict[str, int]) -> dict:
    results = [{"id": q.id, "chosen": answers.get(q.id), "correct_option": q.correct, "is_correct": answers.get(q.id) == q.correct,
                "explanation": q.explanation} for q in ls.questions]
    correct = sum(r["is_correct"] for r in results)
    return {"correct": correct, "total": len(results), "passed": correct >= lesson_pass_mark(len(results)), "results": results}


def grade_tasks(tasks: tuple[Task, ...], answers: dict[str, object]) -> dict:
    results = []
    for t in tasks:
        given = answers.get(t.id)
        expected = t.options[t.correct] if t.kind == "choice" else t.accept[0]
        results.append({"id": t.id, "given": given, "is_correct": given is not None and task_correct(t, given),
                        "expected": expected, "correct_option": t.correct if t.kind == "choice" else None,
                        "explanation": t.explanation})
    correct = sum(r["is_correct"] for r in results)
    return {"correct": correct, "total": len(results), "passed": correct >= lab_pass_mark(len(results)), "results": results}


def validate_tasks(tasks: tuple[Task, ...], answers: dict[str, object]) -> str | None:
    """Return an error code when the submission is not a complete, well-formed answer set."""
    by_id = {t.id: t for t in tasks}
    if set(answers) != set(by_id):
        return "incomplete"
    for tid, a in answers.items():
        t = by_id[tid]
        if t.kind == "choice":
            if not isinstance(a, int) or isinstance(a, bool) or not 0 <= a < len(t.options):
                return "invalid"
        elif not isinstance(a, str) or not 0 < len(a.strip()) <= 200:
            return "invalid"
    return None


# ---------------------------------------------------------------- public views (no answers)


def _packet(p: Packet) -> dict:
    return {"no": p.no, "time": p.time, "src": p.src, "dst": p.dst, "proto": p.proto, "length": p.length, "info": p.info,
            "layers": [{"name": n, "lines": list(lines)} for n, lines in p.layers]}


def _task(t: Task) -> dict:
    return {"id": t.id, "tool": t.tool, "kind": t.kind, "prompt": t.prompt, "hint": t.hint, "evidence": t.evidence,
            "options": list(t.options)}


def summary(m: TrackModule) -> dict:
    return {"key": m.key, "num": m.num, "category": m.category, "title": m.title, "title_az": m.title_az, "icon": m.icon,
            "summary": m.summary, "status": m.status,
            "lessons": [{"key": ls.key, "title": ls.title} for ls in m.lessons],
            "questions": sum(len(ls.questions) for ls in m.lessons), "pt_tasks": sum(len(ls.pt) for ls in m.lessons),
            "lab_tasks": len(m.lab), "soc_tasks": len(m.soc.tasks) if m.soc else 0}


def _pt(p: PTLab) -> dict:
    return {"id": p.id, "title": p.title, "mode": p.mode, "note": p.note, "expected": p.expected,
            "steps": [{"kind": k, "text": t} for k, t in p.steps]}


def theory(m: TrackModule) -> list[dict]:
    return [{"key": ls.key, "title": ls.title, "short": ls.short,
             "sections": [{"heading": s.heading, "body": s.body, "simple": s.simple, "example": s.example,
                           "table": [list(r) for r in s.table], "code": s.code, "note": s.note, "note_kind": s.note_kind}
                          for s in ls.sections],
             "questions": [{"id": q.id, "text": q.text, "options": list(q.options)} for q in ls.questions],
             "pass_mark": lesson_pass_mark(len(ls.questions)),
             "pt": [_pt(p) for p in ls.pt]} for ls in m.lessons]


def lab(m: TrackModule) -> dict:
    return {"tasks": [_task(t) for t in m.lab], "pass_mark": lab_pass_mark(len(m.lab)),
            "real_tools": [{"tool": a, "command": b, "shows": c} for a, b, c in m.real_tools],
            "capture": [_packet(p) for p in m.capture], "cli": m.cli,
            "platform": [{"label": a, "path": b} for a, b in m.platform]}


def soc(m: TrackModule) -> dict | None:
    if not m.soc:
        return None
    s = m.soc
    return {"title": s.title, "brief": s.brief, "evidence": [{"label": a, "text": b} for a, b in s.evidence],
            "tasks": [_task(t) for t in s.tasks], "pass_mark": lab_pass_mark(len(s.tasks)), "conclusion": s.conclusion}
