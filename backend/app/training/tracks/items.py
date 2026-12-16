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


@dataclass(frozen=True)
class WinEvent:
    """One synthetic Windows event for the Event Viewer simulator: the fields of the event's System block, its
    EventData pairs and the rendered message. Times are UTC (the XML SystemTime); the viewer shows host-local time."""
    rid: int                                    # EventRecordID
    time: str                                   # UTC, e.g. 2026-11-18T08:47:31.512Z
    channel: str                                # Security | System | Application | Microsoft-Windows-Sysmon/Operational ...
    provider: str                               # Microsoft-Windows-Security-Auditing, Service Control Manager ...
    eid: int
    level: int                                  # 0 LogAlways (shown as Information), 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose
    task: str                                   # Task Category as Event Viewer shows it
    message: str
    data: tuple[tuple[str, str], ...] = ()      # EventData (Name, value)
    keywords: str = "Classic"                   # Audit Success | Audit Failure | Classic | ...
    user: str = "N/A"                           # Event Viewer "User" column
    sid: str = ""                               # System/Security/@UserID
    pid: int = 4
    tid: int = 0
    version: int = 0
    task_num: int = 0
    opcode: str = "Info"


@dataclass(frozen=True)
class WinLog:
    """A log (channel) as the Event Viewer "Log Properties" dialog shows it."""
    name: str
    group: str                                  # "Windows Logs" | "Applications and Services Logs"
    kind: str                                   # Administrative | Operational
    path: str
    max_kb: int
    size_kb: int
    retention: str                              # overwrite | archive | keep
    enabled: bool = True
    oldest: str = ""                            # UTC time of the oldest event still in the file ("" = no events)
    records: int = 0                            # events in the whole file (the lab shows only a slice)


@dataclass(frozen=True)
class EventSet:
    """The synthetic Event Viewer dataset of one host."""
    computer: str
    utc_offset: int                             # minutes; Event Viewer displays times in this local time zone
    tz_name: str
    logs: tuple[WinLog, ...]
    events: tuple[WinEvent, ...]
    note: str = ""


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
