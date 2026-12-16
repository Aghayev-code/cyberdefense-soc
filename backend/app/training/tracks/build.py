"""Short constructors for the content files of the SOC expansion tracks (same shapes as Networking's mods/_h.py)."""
from __future__ import annotations

from app.training.tracks.engine import ExtTask, Lesson, Section
from app.training.tracks.items import Question, Task


def S(heading, body, simple="", example="", *, table=(), code="", note="", kind="tip"):
    return Section(heading, body, simple, example, tuple(tuple(r) for r in table), code, note, kind)


def Q(id, text, options, correct, explanation, *, context=""):
    return Question(id, text, tuple(options), correct, explanation, context)


def L(key, title, short, sections, questions):
    return Lesson(key, title, short, tuple(sections), tuple(questions))


def T(id, tool, prompt, explanation, *, accept=(), options=(), correct=-1, hint="", evidence="", level=""):
    kind = "choice" if options else "text"
    return Task(id, tool, prompt, explanation, kind, tuple(accept), tuple(options), correct, hint, evidence, level)


def X(id, tool, title, setup, steps, expected, checklist, note="", required=True):
    return ExtTask(id, tool, title, tuple(setup), tuple(steps), expected, tuple(checklist), note, required)
