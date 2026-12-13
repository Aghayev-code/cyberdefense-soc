"""Merge simulated activity patterns into generated lab files and tag the resulting events."""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.enums import LogCategory, LogFormat
from app.ingestion.generator import _EXT, _NET_COLUMNS, DEFAULT_FORMAT, GeneratedFile, serialize
from app.models import Event, IngestionBatch, SimulatedActivity
from app.simulation.patterns import PATTERNS, Pattern


@dataclass
class Injection:
    pattern: Pattern
    activity: SimulatedActivity
    lines: dict[LogCategory, set[str]] = field(default_factory=dict)


def record_line(category: LogCategory, record) -> str:
    fmt = DEFAULT_FORMAT[category]
    text = serialize([record], fmt, columns=_NET_COLUMNS if category is LogCategory.NETWORK else None)
    lines = text.splitlines()
    return lines[1] if fmt is LogFormat.CSV else lines[0]


def inject(db: Session, files: list[GeneratedFile], patterns: list[Pattern], start: datetime, end: datetime,
           rng: random.Random, scenario_key: str | None = None, anchors: dict[str, datetime] | None = None) -> tuple[list[GeneratedFile], list[Injection]]:
    """Add each pattern's records to the generated files (creating files for categories not generated)."""
    by_cat: dict[LogCategory, list] = {}
    injections = []
    for pattern in patterns:
        if anchors and pattern.key in anchors:
            t0 = anchors[pattern.key]
        else:
            latest = end - timedelta(minutes=pattern.duration_minutes + 1)
            span = max(0.0, (latest - start).total_seconds())
            t0 = start + timedelta(seconds=rng.uniform(0.05, 0.95) * span)
        out = pattern.build(rng, t0)
        activity = SimulatedActivity(pattern=pattern.key, expected_verdict=pattern.expected_verdict,
                                     escalation_required=pattern.escalation_required, key_facts=out.facts,
                                     scenario_key=scenario_key)
        db.add(activity)
        inj = Injection(pattern, activity)
        for cat, records in out.records.items():
            by_cat.setdefault(cat, []).extend(records)
            inj.lines.setdefault(cat, set()).update(record_line(cat, r) for r in records)
        injections.append(inj)
    db.flush()
    result = []
    seen = set()
    for f in files:
        extra = by_cat.get(f.category, [])
        if extra:
            text = f.content.decode()
            addition = serialize(extra, f.file_format, columns=_NET_COLUMNS if f.category is LogCategory.NETWORK else None)
            if f.file_format is LogFormat.CSV:
                addition = "\n".join(addition.splitlines()[1:]) + "\n"
            f = GeneratedFile(f.category, f.file_format, f.filename, (text + addition).encode(), f.records + len(extra))
        seen.add(f.category)
        result.append(f)
    for cat, records in by_cat.items():
        if cat in seen:
            continue
        fmt = DEFAULT_FORMAT[cat]
        content = serialize(records, fmt, columns=_NET_COLUMNS if cat is LogCategory.NETWORK else None)
        result.append(GeneratedFile(cat, fmt, f"lab-generator/{cat.value}.{_EXT[fmt]}", content.encode(), len(records)))
    return result, injections


def tag_events(db: Session, batch: IngestionBatch, injections: list[Injection]) -> int:
    """Link the batch's events produced by injected patterns to their hidden ground truth."""
    tagged = 0
    cat = LogCategory(batch.category)
    for inj in injections:
        lines = inj.lines.get(cat)
        if not lines:
            continue
        res = db.execute(update(Event).where(Event.batch_id == batch.id, Event.raw_message.in_(list(lines)))
                         .values(simulation_id=inj.activity.id))
        tagged += res.rowcount or 0
    return tagged
