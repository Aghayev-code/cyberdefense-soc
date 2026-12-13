"""SOC dashboard metrics. Every value is computed from stored records.

Time semantics: event metrics use the event's own timestamp (when it happened);
alert metrics use alert creation time; incident resolution metrics use the
resolution time. Current-state metrics (open investigations, active incidents)
are not windowed.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from sqlalchemy import Float, String, func, or_, select
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.sql.functions import FunctionElement

from app.core.enums import IncidentStatus, InvestigationStatus, Severity
from app.core.time import utcnow
from app.models import Alert, AuditLog, Event, Incident, IngestionBatch, Investigation, User

RangeKey = Literal["24h", "7d", "30d", "all"]
RANGES: dict[str, timedelta | None] = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "all": None}
ACTIVITY_PREFIXES = ("log.", "alert.", "investigation.", "incident.", "case.", "rule.", "shift.", "sla.", "detection.", "evidence.", "report.", "intel.", "scenario.")
_SEV_ORDER = [s.value for s in Severity]


# Portable SQL for the two date operations the dashboard needs. Timestamps are stored as naive UTC
# (see app.db.types.UTCDateTime), so no session time zone is involved on either backend.

class _SecondsBetween(FunctionElement):
    type = Float()
    inherit_cache = True


@compiles(_SecondsBetween)
def _seconds_sqlite(element, compiler, **kw):
    later, earlier = (compiler.process(c, **kw) for c in element.clauses)
    return f"((julianday({later}) - julianday({earlier})) * 86400.0)"


@compiles(_SecondsBetween, "postgresql")
def _seconds_pg(element, compiler, **kw):
    later, earlier = (compiler.process(c, **kw) for c in element.clauses)
    return f"EXTRACT(EPOCH FROM ({later} - {earlier}))"


class _TimeBucket(FunctionElement):
    """Truncate a timestamp to a unit and render it as 'YYYY-MM-DD HH:MM:SS' text.

    One subclass per unit: the unit is part of the class (and so of SQLAlchemy's statement cache
    key), never a bound value, which the cache would ignore.
    """
    type = String()
    inherit_cache = True
    unit = "hour"


class _HourBucket(_TimeBucket):
    inherit_cache = True
    unit = "hour"


class _DayBucket(_TimeBucket):
    inherit_cache = True
    unit = "day"


class _SecondBucket(_TimeBucket):
    inherit_cache = True
    unit = "second"


_SQLITE_FMT = {"hour": "%Y-%m-%d %H:00:00", "day": "%Y-%m-%d 00:00:00", "second": "%Y-%m-%d %H:%M:%S"}


@compiles(_TimeBucket)
def _bucket_sqlite(element, compiler, **kw):
    (column,) = list(element.clauses)
    return f"strftime('{_SQLITE_FMT[element.unit]}', {compiler.process(column, **kw)})"


@compiles(_TimeBucket, "postgresql")
def _bucket_pg(element, compiler, **kw):
    (column,) = list(element.clauses)
    return f"to_char(date_trunc('{element.unit}', {compiler.process(column, **kw)}), 'YYYY-MM-DD HH24:MI:SS')"


def _seconds_between(later, earlier):
    return _SecondsBetween(later, earlier)


def _bucket_expr(column, hourly: bool):
    return _HourBucket(column) if hourly else _DayBucket(column)


def _buckets(start: datetime, end: datetime, hourly: bool) -> list[datetime]:
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    cur = start.replace(minute=0, second=0, microsecond=0)
    if not hourly:
        cur = cur.replace(hour=0)
    out = []
    while cur <= end and len(out) < 800:
        out.append(cur)
        cur += step
    return out


def _series(db: Session, column, conds, start: datetime, end: datetime, hourly: bool, group_col=None) -> list[dict[str, Any]]:
    bucket = _bucket_expr(column, hourly)
    cols = [bucket, func.count()] if group_col is None else [bucket, group_col, func.count()]
    stmt = select(*cols).select_from(column.table).where(*conds).group_by(*([bucket] if group_col is None else [bucket, group_col]))
    counts: dict[str, dict[str, int]] = {}
    for row in db.execute(stmt):
        key = row[0]
        if group_col is None:
            counts.setdefault(key, {})["count"] = row[1]
        else:
            counts.setdefault(key, {})[row[1]] = row[2]
    series = []
    for b in _buckets(start, end, hourly):
        key = b.strftime("%Y-%m-%d %H:00:00")
        entry = {"bucket": b.isoformat(), **counts.get(key, {})}
        if group_col is None:
            entry.setdefault("count", 0)
        series.append(entry)
    return series


def build_dashboard(db: Session, range_key: RangeKey) -> dict[str, Any]:
    now = utcnow()
    delta = RANGES[range_key]
    win_start = now - delta if delta else None

    def in_window(column):
        return [column >= win_start, column <= now] if win_start else []

    # ---- events
    ev_conds = in_window(Event.timestamp)
    total_events = db.scalar(select(func.count(Event.id)).where(*ev_conds)) or 0
    first_ev, last_ev = db.execute(select(func.min(Event.timestamp), func.max(Event.timestamp)).where(*ev_conds)).one()
    if delta:
        span_seconds = delta.total_seconds()
        series_start, series_end = win_start, now
    elif first_ev is not None:
        first_ev = _aware(first_ev)
        last_ev = _aware(last_ev)
        span_seconds = max((last_ev - first_ev).total_seconds(), 1.0)
        series_start, series_end = first_ev, last_ev
    else:
        span_seconds, series_start, series_end = 0.0, None, None

    avg_eps = (total_events / span_seconds) if total_events and span_seconds else None
    peak_eps = None
    if total_events:
        per_second = _SecondBucket(Event.timestamp)
        sub = select(func.count().label("c")).select_from(Event).where(*ev_conds).group_by(per_second).subquery()
        peak_eps = db.scalar(select(func.max(sub.c.c)))

    hourly = bool(series_start and (series_end - series_start) <= timedelta(hours=72))

    # ---- alerts
    al_conds = in_window(Alert.created_at)
    total_alerts = db.scalar(select(func.count(Alert.id)).where(*al_conds)) or 0
    sev_counts = dict(db.execute(select(Alert.severity, func.count()).where(*al_conds).group_by(Alert.severity)).all())
    mttd = db.scalar(
        select(func.avg(_seconds_between(Alert.created_at, Alert.first_event_at))).where(*al_conds, Alert.first_event_at.is_not(None))
    )
    mttd_samples = db.scalar(select(func.count(Alert.id)).where(*al_conds, Alert.first_event_at.is_not(None))) or 0

    # ---- investigations / incidents
    open_investigations = db.scalar(
        select(func.count(Investigation.id)).where(Investigation.status == InvestigationStatus.OPEN.value)
    ) or 0
    active_incidents = db.scalar(
        select(func.count(Incident.id)).where(Incident.status.in_([IncidentStatus.ACTIVE.value, IncidentStatus.CONTAINED.value]))
    ) or 0
    res_conds = [Incident.resolved_at.is_not(None), *in_window(Incident.resolved_at)]
    resolved_incidents = db.scalar(select(func.count(Incident.id)).where(*res_conds)) or 0
    mttr = db.scalar(select(func.avg(_seconds_between(Incident.resolved_at, Incident.detected_at))).where(*res_conds))

    # ---- distributions and series
    event_sev = dict(db.execute(select(Event.severity, func.count()).where(*ev_conds).group_by(Event.severity)).all())
    by_category = [
        {"category": c, "count": n}
        for c, n in db.execute(select(Event.category, func.count()).where(*ev_conds).group_by(Event.category).order_by(func.count().desc()))
    ]
    by_origin = dict(db.execute(select(Event.origin, func.count()).where(*ev_conds).group_by(Event.origin)).all())

    event_series = _series(db, Event.timestamp, ev_conds, series_start, series_end, hourly) if series_start else []
    alert_series = (
        _series(db, Alert.created_at, al_conds, series_start, series_end, hourly, group_col=Alert.severity) if series_start and total_alerts else []
    )

    notable = list(db.scalars(
        select(Event).where(*ev_conds, Event.severity != Severity.INFORMATIONAL.value).order_by(Event.timestamp.desc(), Event.id.desc()).limit(8)
    ))
    recent_alerts = list(db.scalars(select(Alert).where(*al_conds).order_by(Alert.created_at.desc()).limit(8)))

    activity_stmt = (
        select(AuditLog, User.full_name)
        .join(User, User.id == AuditLog.actor_user_id, isouter=True)
        .where(or_(*[AuditLog.action.like(p + "%") for p in ACTIVITY_PREFIXES]), *in_window(AuditLog.occurred_at))
        .order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .limit(10)
    )
    activity = [
        {"public_id": a.public_id, "occurred_at": a.occurred_at, "actor": name or a.actor_username, "action": a.action,
         "outcome": a.outcome, "target_id": a.target_id, "details": a.details}
        for a, name in db.execute(activity_stmt)
    ]

    all_first, all_last = db.execute(select(func.min(Event.timestamp), func.max(Event.timestamp))).one()
    last_ingest = db.scalar(select(func.max(IngestionBatch.completed_at)).where(IngestionBatch.accepted_records > 0))

    return {
        "range": range_key,
        "generated_at": now,
        "window_start": win_start,
        "window_end": now,
        "bucket": "hour" if hourly else "day",
        "metrics": {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "critical_alerts": sev_counts.get(Severity.CRITICAL.value, 0),
            "high_alerts": sev_counts.get(Severity.HIGH.value, 0),
            "open_investigations": open_investigations,
            "active_incidents": active_incidents,
            "resolved_incidents": resolved_incidents,
            "mttd_seconds": float(mttd) if mttd is not None else None,
            "mttd_sample_size": mttd_samples,
            "mttr_seconds": float(mttr) if mttr is not None else None,
            "mttr_sample_size": resolved_incidents if mttr is not None else 0,
            "avg_eps": avg_eps,
            "peak_eps": peak_eps,
            "eps_window_seconds": span_seconds,
        },
        "event_trend": event_series,
        "alert_trend": alert_series,
        "alert_severity": [{"severity": s, "count": sev_counts.get(s, 0)} for s in _SEV_ORDER],
        "event_severity": [{"severity": s, "count": event_sev.get(s, 0)} for s in _SEV_ORDER],
        "events_by_category": by_category,
        "events_by_origin": by_origin,
        "recent_events": notable,
        "recent_alerts": recent_alerts,
        "analyst_activity": activity,
        "data_coverage": {
            "first_event_at": _aware(all_first) if all_first else None,
            "last_event_at": _aware(all_last) if all_last else None,
            "last_ingestion_at": last_ingest,
            "events_in_database": db.scalar(select(func.count(Event.id))) or 0,
        },
    }


def _aware(dt):
    """Aggregates may bypass the column type and come back naive or as text."""
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
