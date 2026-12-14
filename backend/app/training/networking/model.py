"""Data model of the Networking learning track.

A module has a theory part (short lessons in the Learning Center format, then a knowledge check)
and a practice part that opens only after the theory check is passed. Practice tasks are answered
with the in-browser lab tools (simulated terminal, packet capture viewer, subnet calculator) and
graded on the server; expected answers never leave the server before submission.
All addresses, hosts and captures are synthetic lab data (private and documentation ranges).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Section:
    heading: str
    body: str
    simple: str     # "Sadə dillə"
    example: str    # "Gündəlik həyatdan nümunə"


@dataclass(frozen=True)
class Lesson:
    key: str
    title: str
    sections: tuple[Section, ...]


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    options: tuple[str, ...]
    correct: int
    explanation: str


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


@dataclass(frozen=True)
class Module:
    key: str
    num: int
    title: str
    title_az: str
    icon: str
    summary: str
    lessons: tuple[Lesson, ...]
    questions: tuple[Question, ...]
    tasks: tuple[Task, ...]
    packet_tracer: tuple[str, ...]                 # lab steps to do in Cisco Packet Tracer
    real_tools: tuple[tuple[str, str, str], ...]   # (tool, command or filter, what it shows) on the analyst's own computer
    capture: tuple[Packet, ...] = ()
    platform: tuple[tuple[str, str], ...] = field(default=())  # (label, CyberDefense path)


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
