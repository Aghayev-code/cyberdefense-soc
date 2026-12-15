"""Graded items shared by every learning track: questions, practice tasks and synthetic packets, with answer checking."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    options: tuple[str, ...]
    correct: int
    explanation: str
    context: str = ""       # log excerpt / situation for a scenario-based question (new tracks)


@dataclass(frozen=True)
class Task:
    """A practice task. kind "choice" uses options/correct, kind "text" compares a normalised answer."""
    id: str
    tool: str               # terminal | capture | subnet | evidence
    prompt: str
    explanation: str
    kind: str = "text"
    accept: tuple[str, ...] = ()
    options: tuple[str, ...] = ()
    correct: int = -1
    hint: str = ""          # which command / filter to use; shown before answering
    evidence: str = ""      # log or command output shown with the task
    level: str = ""         # beginner | intermediate | advanced (new tracks; "" for Networking)


@dataclass(frozen=True)
class Packet:
    no: int
    time: str
    src: str
    dst: str
    proto: str
    length: int
    info: str
    layers: tuple[tuple[str, tuple[str, ...]], ...]


def norm(s: str) -> str:
    s = s.strip().lower().replace("–", "-").replace("—", "-")
    s = re.sub(r"\s+", " ", s)
    return s.rstrip(".")


def task_correct(t: Task, answer: object) -> bool:
    if t.kind == "choice":
        return isinstance(answer, int) and not isinstance(answer, bool) and answer == t.correct
    if not isinstance(answer, str):
        return False
    a = norm(answer)
    return any(a == norm(x) for x in t.accept)


def P(no, time, src, dst, proto, length, info, *layers):
    return Packet(no, time, src, dst, proto, length, info, tuple((name, tuple(lines)) for name, lines in layers))
