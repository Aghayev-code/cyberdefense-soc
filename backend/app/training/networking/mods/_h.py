"""Short constructors used by the module content files."""
from __future__ import annotations

from app.training.networking.model import Question, Task
from app.training.networking.track import Lesson, PTLab, Section


def S(heading, body, simple="", example="", *, table=(), code="", note="", kind="tip"):
    return Section(heading, body, simple, example, tuple(tuple(r) for r in table), code, note, kind)


def Q(id, text, options, correct, explanation, *, context=""):
    return Question(id, text, tuple(options), correct, explanation, context)


def PT(id, title, mode, steps, expected, note=""):
    return PTLab(id, title, mode, tuple(steps), expected, note)


def L(key, title, short, sections, questions, pt=()):
    return Lesson(key, title, short, tuple(sections), tuple(questions), tuple(pt))


def T(id, tool, prompt, explanation, *, accept=(), options=(), correct=-1, hint="", evidence="", level=""):
    kind = "choice" if options else "text"
    return Task(id, tool, prompt, explanation, kind, tuple(accept), tuple(options), correct, hint, evidence, level)
