"""Networking track of the Learning Center: theory first, then practice with in-browser lab tools.

Answers and explanations of the theory check and the practice tasks stay here and are returned
only in a graded result. Progress is stored separately from XP: the track awards no XP.
"""
from __future__ import annotations

import hashlib
import math
import random
from dataclasses import replace

from app.training.networking.content_a import MODULES_A
from app.training.networking.content_b import MODULES_B
from app.training.networking.content_c import MODULES_C
from app.training.networking.model import Module, task_correct

TRACK = "networking"
TITLE = "Networking"
PASS_RATIO = 0.75


def _shuffled(module: str, item):
    """Stable per-item option order, so the right answer is not always in the same position."""
    if not item.options or item.correct < 0:
        return item
    seed = int.from_bytes(hashlib.sha256(f"{module}:{item.id}".encode()).digest()[:8], "big")
    order = list(range(len(item.options)))
    random.Random(seed).shuffle(order)
    return replace(item, options=tuple(item.options[i] for i in order), correct=order.index(item.correct))


MODULES: tuple[Module, ...] = tuple(
    replace(m, questions=tuple(_shuffled(m.key, q) for q in m.questions), tasks=tuple(_shuffled(m.key, t) for t in m.tasks))
    for m in MODULES_A + MODULES_B + MODULES_C
)
BY_KEY = {m.key: m for m in MODULES}


def pass_mark(n: int) -> int:
    return math.ceil(PASS_RATIO * n - 1e-9)


def summary(m: Module) -> dict:
    return {"key": m.key, "num": m.num, "title": m.title, "title_az": m.title_az, "icon": m.icon, "summary": m.summary,
            "lessons": [{"key": ls.key, "title": ls.title} for ls in m.lessons],
            "questions": len(m.questions), "tasks": len(m.tasks)}


def _packet(p) -> dict:
    return {"no": p.no, "time": p.time, "src": p.src, "dst": p.dst, "proto": p.proto, "length": p.length, "info": p.info,
            "layers": [{"name": n, "lines": list(lines)} for n, lines in p.layers]}


def theory(m: Module) -> dict:
    return {"lessons": [{"key": ls.key, "title": ls.title,
                         "sections": [{"heading": s.heading, "body": s.body, "simple": s.simple, "example": s.example} for s in ls.sections]}
                        for ls in m.lessons],
            "questions": [{"id": q.id, "text": q.text, "options": list(q.options)} for q in m.questions],
            "pass_mark": pass_mark(len(m.questions))}


def practice(m: Module) -> dict:
    """Practice content without expected answers."""
    return {"tasks": [{"id": t.id, "tool": t.tool, "kind": t.kind, "prompt": t.prompt, "hint": t.hint, "evidence": t.evidence,
                       "options": list(t.options)} for t in m.tasks],
            "packet_tracer": list(m.packet_tracer),
            "real_tools": [{"tool": a, "command": b, "shows": c} for a, b, c in m.real_tools],
            "capture": [_packet(p) for p in m.capture],
            "platform": [{"label": a, "path": b} for a, b in m.platform]}


def grade_theory(m: Module, answers: dict[str, int]) -> dict:
    results = []
    for q in m.questions:
        chosen = answers.get(q.id)
        results.append({"id": q.id, "chosen": chosen, "correct_option": q.correct, "is_correct": chosen == q.correct,
                        "explanation": q.explanation})
    correct = sum(r["is_correct"] for r in results)
    return {"correct": correct, "total": len(results), "passed": correct >= pass_mark(len(results)), "results": results}


def grade_practice(m: Module, answers: dict[str, object]) -> dict:
    results = []
    for t in m.tasks:
        given = answers.get(t.id)
        expected = t.options[t.correct] if t.kind == "choice" else t.accept[0]
        results.append({"id": t.id, "given": given, "is_correct": given is not None and task_correct(t, given),
                        "expected": expected, "correct_option": t.correct if t.kind == "choice" else None,
                        "explanation": t.explanation})
    correct = sum(r["is_correct"] for r in results)
    return {"correct": correct, "total": len(results), "passed": correct >= pass_mark(len(results)), "results": results}
