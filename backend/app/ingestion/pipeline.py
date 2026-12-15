"""Ingestion pipeline: file -> records -> normalized events + rejection report."""
import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from fastapi import Request
from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import BatchStatus, DataOrigin, LogCategory, LogFormat
from app.core.time import utcnow
from app.ingestion.normalizers import NORMALIZERS, Context, RecordRejected
from app.ingestion.readers import FileValidationError, decode, detect_format, read_records
from app.models import Event, IngestionBatch, IngestionError, User
from app.models.logs import _event_id
from app.services import audit

logger = logging.getLogger("soc.ingestion")

MAX_STORED_ERRORS = 500
_CHUNK = 1000


class IngestionFailed(Exception):
    def __init__(self, batch: IngestionBatch):
        super().__init__(batch.error_message)
        self.batch = batch


@dataclass
class IngestRequest:
    content: bytes
    filename: str
    category: LogCategory
    origin: DataOrigin
    file_format: LogFormat | None = None
    default_timezone: str = "UTC"
    default_hostname: str | None = None
    notes: str | None = None


def ingest(db: Session, settings: Settings, req: IngestRequest, user: User | None, request: Request | None = None) -> IngestionBatch:
    started = utcnow()
    batch = IngestionBatch(
        origin=req.origin.value,
        category=req.category.value,
        file_format=(req.file_format.value if req.file_format else "unknown"),
        filename=req.filename[:255],
        file_size_bytes=len(req.content),
        sha256=hashlib.sha256(req.content).hexdigest(),
        default_timezone=req.default_timezone,
        default_hostname=req.default_hostname,
        status=BatchStatus.FAILED.value,
        notes=req.notes,
        uploaded_by_id=user.id if user else None,
        started_at=started,
    )
    db.add(batch)
    db.flush()

    try:
        text = decode(req.content)
        fmt = req.file_format or detect_format(req.filename, text)
        batch.file_format = fmt.value
        records = list(read_records(text, fmt))
        if len(records) > settings.max_records_per_upload:
            raise FileValidationError(
                f"The file contains {len(records)} records; the limit is {settings.max_records_per_upload}."
            )
        if not records:
            raise FileValidationError("The file contains no log records.")
    except FileValidationError as exc:
        return _fail(db, batch, str(exc), user, request)

    ctx = Context(default_tz=ZoneInfo(req.default_timezone), default_hostname=req.default_hostname, now=datetime.now(timezone.utc))
    normalizer = NORMALIZERS[req.category]
    rows: list[dict] = []
    errors = 0
    warnings = 0
    first = last = None
    ingested_at = utcnow()
    for rec in records:
        reason = rec.error
        if reason is None:
            try:
                values = normalizer(rec.data, ctx)
            except RecordRejected as exc:
                reason = str(exc)
            except Exception as exc:  # defensive: never let one bad record abort the batch
                logger.exception("Unexpected normalizer failure in batch %s record %s", batch.public_id, rec.number)
                reason = f"unexpected parsing error ({type(exc).__name__})"
        if reason is not None:
            errors += 1
            if errors <= MAX_STORED_ERRORS:
                db.add(IngestionError(batch_id=batch.id, record_number=rec.number, raw_excerpt=rec.raw[:500], reason=reason[:500]))
            continue
        if values.get("parse_warnings"):
            warnings += 1
        ts = values["timestamp"]
        first = ts if first is None or ts < first else first
        last = ts if last is None or ts > last else last
        rows.append({
            **values,
            "public_id": _event_id(),
            "batch_id": batch.id,
            # Bulk inserts bypass the ORM's automatic workspace stamp: events follow their batch.
            "workspace_id": batch.workspace_id,
            "record_number": rec.number,
            "origin": req.origin.value,
            "category": req.category.value,
            "ingested_at": ingested_at,
            "raw_message": rec.raw,
        })

    for i in range(0, len(rows), _CHUNK):
        db.execute(insert(Event), rows[i : i + _CHUNK])

    batch.total_records = len(records)
    batch.accepted_records = len(rows)
    batch.rejected_records = errors
    batch.warning_records = warnings
    batch.first_event_at, batch.last_event_at = first, last
    batch.completed_at = utcnow()
    if not rows:
        batch.status = BatchStatus.FAILED.value
        batch.error_message = "No records could be parsed. Check that the selected log category and format match the file."
    else:
        batch.status = (BatchStatus.COMPLETED_WITH_ERRORS if errors else BatchStatus.COMPLETED).value
    audit.record(
        db,
        action=_audit_action(req.origin),
        outcome="success" if rows else "failure",
        request=request,
        actor=user,
        target_type="ingestion_batch",
        target_id=batch.public_id,
        details={"filename": batch.filename, "category": batch.category, "accepted": len(rows), "rejected": errors},
    )
    db.commit()
    logger.info("Batch %s: %s accepted, %s rejected", batch.public_id, len(rows), errors)
    if not rows:
        raise IngestionFailed(batch)
    return batch


def _audit_action(origin: DataOrigin) -> str:
    return {
        DataOrigin.IMPORTED: audit.AuditAction.LOG_INGEST,
        DataOrigin.SYNTHETIC: audit.AuditAction.LOG_SAMPLE_LOAD,
        DataOrigin.GENERATED: audit.AuditAction.LOG_GENERATE,
    }[origin]


def _fail(db: Session, batch: IngestionBatch, message: str, user: User | None, request: Request | None) -> IngestionBatch:
    batch.status = BatchStatus.FAILED.value
    batch.error_message = message
    batch.completed_at = utcnow()
    audit.record(
        db,
        action=audit.AuditAction.LOG_INGEST,
        outcome="failure",
        request=request,
        actor=user,
        target_type="ingestion_batch",
        target_id=batch.public_id,
        details={"filename": batch.filename, "reason": message},
    )
    db.commit()
    raise IngestionFailed(batch)
