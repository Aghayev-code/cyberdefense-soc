from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.core.enums import DataOrigin, EventStatus, LogCategory, Severity
from app.core.permissions import Permission
from app.db.session import get_db
from app.models import Event, IngestionBatch, User
from app.schemas.logs import EventBatchRef, EventDetail, EventSummary, Page
from app.services import events as event_service

router = APIRouter(prefix="/events", tags=["events"])


def _filters(
    q: str | None = Query(None, max_length=200),
    start: datetime | None = None,
    end: datetime | None = None,
    category: list[LogCategory] = Query(default_factory=list),
    origin: list[DataOrigin] = Query(default_factory=list),
    severity: list[Severity] = Query(default_factory=list),
    status: list[EventStatus] = Query(default_factory=list),
    event_type: list[str] = Query(default_factory=list, max_length=20),
    event_code: str | None = Query(None, max_length=32),
    source_ip: str | None = Query(None, max_length=45),
    destination_ip: str | None = Query(None, max_length=45),
    ip: str | None = Query(None, max_length=45),
    username: str | None = Query(None, max_length=128),
    hostname: str | None = Query(None, max_length=255),
    batch: str | None = Query(None, max_length=20),
    db: Session = Depends(get_db),
) -> event_service.EventFilters:
    for dt in (start, end):
        if dt is not None and dt.tzinfo is None:
            raise api_error(422, "invalid_time", "start/end must include a timezone offset (e.g. 2026-12-12T08:00:00Z).")
    batch_id = None
    if batch:
        batch_id = db.scalar(select(IngestionBatch.id).where(IngestionBatch.public_id == batch))
        if batch_id is None:
            batch_id = -1  # unknown batch: match nothing
    return event_service.EventFilters(
        q=(q or "").strip() or None, start=start, end=end,
        categories=[c.value for c in category], origins=[o.value for o in origin],
        severities=[s.value for s in severity], statuses=[s.value for s in status],
        event_types=[e.strip() for e in event_type if e.strip()], event_code=(event_code or "").strip() or None,
        source_ip=(source_ip or "").strip() or None, destination_ip=(destination_ip or "").strip() or None,
        ip=(ip or "").strip() or None, username=(username or "").strip() or None,
        hostname=(hostname or "").strip() or None, batch_id=batch_id,
    )


@router.get("", response_model=Page[EventSummary])
def list_events(
    filters: event_service.EventFilters = Depends(_filters),
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(50, ge=1, le=200),
    sort: str = Query("desc", pattern="^(asc|desc)$"),
    _: User = Depends(require_permission(Permission.EVENTS_READ)),
    db: Session = Depends(get_db),
):
    total, rows = event_service.search(db, filters, page=page, page_size=page_size, ascending=sort == "asc")
    items = []
    for e in rows:
        s = EventSummary.model_validate(e)
        s.has_warnings = bool(e.parse_warnings)
        items.append(s)
    return Page[EventSummary](total=total, page=page, page_size=page_size, items=items)


@router.get("/facets")
def event_facets(
    filters: event_service.EventFilters = Depends(_filters),
    _: User = Depends(require_permission(Permission.EVENTS_READ)),
    db: Session = Depends(get_db),
):
    return event_service.facets(db, filters)


@router.get("/{public_id}", response_model=EventDetail)
def get_event(public_id: str, _: User = Depends(require_permission(Permission.EVENTS_READ)), db: Session = Depends(get_db)):
    e = db.scalar(select(Event).where(Event.public_id == public_id))
    if e is None:
        raise api_error(404, "not_found", "Event not found.")
    data = EventSummary.model_validate(e).model_dump()
    data["has_warnings"] = bool(e.parse_warnings)
    return EventDetail(
        **data,
        record_number=e.record_number, protocol=e.protocol, process_name=e.process_name, command_line=e.command_line,
        http_method=e.http_method, url=e.url, http_status=e.http_status, user_agent=e.user_agent,
        bytes_out=e.bytes_out, bytes_in=e.bytes_in, raw_message=e.raw_message, parse_warnings=e.parse_warnings,
        extra=e.extra, batch=EventBatchRef.model_validate(e.batch), related_alert_ids=[a.public_id for a in e.alerts],
    )
