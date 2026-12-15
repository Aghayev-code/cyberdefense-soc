"""Data model of the Networking learning track.

A module has a theory part (short lessons in the Learning Center format, then a knowledge check)
and a practice part that opens only after the theory check is passed. Practice tasks are answered
with the in-browser lab tools (simulated terminal, packet capture viewer, subnet calculator) and
graded on the server; expected answers never leave the server before submission.
All addresses, hosts and captures are synthetic lab data (private and documentation ranges).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.training.tracks.items import P, Packet, Question, Task, norm, task_correct  # noqa: F401  (re-exported)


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
