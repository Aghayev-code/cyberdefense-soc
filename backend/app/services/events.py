"""Event search, filtering and faceting for the Log Explorer."""
from dataclasses import dataclass, field, replace
from datetime import datetime

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.models import Event


@dataclass
class EventFilters:
    q: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    categories: list[str] = field(default_factory=list)
    origins: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    statuses: list[str] = field(default_factory=list)
    event_types: list[str] = field(default_factory=list)
    event_code: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    ip: str | None = None  # either direction
    username: str | None = None
    hostname: str | None = None
    batch_id: int | None = None


def _like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def apply_filters(stmt: Select, f: EventFilters) -> Select:
    conds = []
    if f.q:
        pattern = _like(f.q)
        # ILIKE: case-insensitive on every backend (SQLite LIKE already is; PostgreSQL LIKE is not).
        conds.append(or_(Event.raw_message.ilike(pattern, escape="\\"), Event.message.ilike(pattern, escape="\\")))
    if f.start:
        conds.append(Event.timestamp >= f.start)
    if f.end:
        conds.append(Event.timestamp <= f.end)
    if f.categories:
        conds.append(Event.category.in_(f.categories))
    if f.origins:
        conds.append(Event.origin.in_(f.origins))
    if f.severities:
        conds.append(Event.severity.in_(f.severities))
    if f.statuses:
        conds.append(Event.status.in_(f.statuses))
    if f.event_types:
        conds.append(Event.event_type.in_(f.event_types))
    if f.event_code:
        conds.append(Event.event_code == f.event_code)
    if f.source_ip:
        conds.append(Event.source_ip == f.source_ip)
    if f.destination_ip:
        conds.append(Event.destination_ip == f.destination_ip)
    if f.ip:
        conds.append(or_(Event.source_ip == f.ip, Event.destination_ip == f.ip))
    if f.username:
        conds.append(func.lower(Event.username) == f.username.lower())
    if f.hostname:
        # Hostnames are often logged both short and fully qualified.
        h = f.hostname.lower()
        conds.append(or_(func.lower(Event.hostname) == h, func.lower(Event.hostname).like(_like(h + "."), escape="\\")))
    if f.batch_id is not None:
        conds.append(Event.batch_id == f.batch_id)
    return stmt.where(*conds) if conds else stmt


def search(db: Session, f: EventFilters, *, page: int, page_size: int, ascending: bool) -> tuple[int, list[Event]]:
    total = db.scalar(apply_filters(select(func.count(Event.id)), f)) or 0
    order = (Event.timestamp.asc(), Event.id.asc()) if ascending else (Event.timestamp.desc(), Event.id.desc())
    stmt = apply_filters(select(Event), f).order_by(*order).offset((page - 1) * page_size).limit(page_size)
    return total, list(db.scalars(stmt))


FACET_FIELDS = {
    "severity": Event.severity,
    "category": Event.category,
    "origin": Event.origin,
    "status": Event.status,
    "event_type": Event.event_type,
}


_FACET_FILTER = {"severity": "severities", "category": "categories", "origin": "origins",
                 "status": "statuses", "event_type": "event_types"}


def facets(db: Session, f: EventFilters) -> dict[str, list[dict]]:
    """Value counts per facet. Each facet ignores its own selection (standard faceted search),
    so the counts show what selecting another value of that facet would add."""
    out = {}
    for name, column in FACET_FIELDS.items():
        own = _FACET_FILTER[name]
        scoped = replace(f, **{own: []})
        stmt = apply_filters(select(column, func.count(Event.id)), scoped).group_by(column).order_by(func.count(Event.id).desc()).limit(25)
        out[name] = [{"value": v, "count": c} for v, c in db.execute(stmt)]
    return out
