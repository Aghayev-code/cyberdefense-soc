import hashlib
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import PurePath
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import api_error, require_permission
from app.core.config import Settings, get_settings
from app.core.enums import LOG_CATEGORY_LABELS, BatchStatus, DataOrigin, LogCategory, LogFormat
from app.core.permissions import Permission
from app.db.session import get_db
from app.ingestion import generator
from app.ingestion.pipeline import MAX_STORED_ERRORS, IngestionFailed, IngestRequest, ingest
from app.ingestion.samples import SAMPLES, SAMPLES_BY_KEY
from app.models import Event, IngestionBatch, IngestionError, User, alert_events
from app.schemas.logs import (
    BatchDetail,
    BatchSummary,
    GenerateRequest,
    GenerateResponse,
    IngestionErrorOut,
    Page,
    SampleOut,
)
from app.services import audit
from app.simulation.inject import inject, tag_events
from app.simulation.patterns import PATTERNS
from app.services.audit import AuditAction
from app.services.detection import detect_after_ingest

router = APIRouter(prefix="/ingestion", tags=["ingestion"])

_HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,253}$")


def batch_summary(b: IngestionBatch) -> BatchSummary:
    s = BatchSummary.model_validate(b)
    s.uploaded_by_name = b.uploaded_by.full_name if b.uploaded_by else None
    return s


def _failed(exc: IngestionFailed):
    b = exc.batch
    err = api_error(status.HTTP_422_UNPROCESSABLE_CONTENT, "ingestion_failed",
                    f"{b.error_message} (batch {b.public_id})")
    err.detail["batch_id"] = b.public_id  # lets the UI open the failed batch and its rejected records
    return err


@router.get("/options")
def options(_: User = Depends(require_permission(Permission.EVENTS_READ)), settings: Settings = Depends(get_settings)):
    return {
        "categories": [{"value": c.value, "label": LOG_CATEGORY_LABELS[c]} for c in LogCategory],
        "formats": [f.value for f in LogFormat],
        "accepted_extensions": [".json", ".jsonl", ".ndjson", ".csv", ".log", ".txt"],
        "max_upload_bytes": settings.max_upload_bytes,
        "max_records_per_upload": settings.max_records_per_upload,
        "max_generated_events": settings.max_generated_events,
        "generator_intensity": generator.INTENSITY,
        "generator_category_share": {c.value: share for c, share in generator.CATEGORY_SHARE.items()},
    }


# Multipart body = file + a few form fields; the 64 KiB covers boundaries and fields. Enforced while the
# body streams in, so an oversized upload is rejected before it is spooled to disk.
@router.post("/upload", response_model=BatchSummary, status_code=201, max_body_size=get_settings().max_upload_bytes + 64 * 1024)
async def upload(
    request: Request,
    file: Annotated[UploadFile, File()],
    category: Annotated[LogCategory, Form()],
    file_format: Annotated[LogFormat | None, Form()] = None,
    default_timezone: Annotated[str, Form(max_length=64)] = "UTC",
    default_hostname: Annotated[str | None, Form(max_length=255)] = None,
    allow_duplicate: Annotated[bool, Form()] = False,
    user: User = Depends(require_permission(Permission.LOGS_INGEST)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    try:
        ZoneInfo(default_timezone)
    except (ZoneInfoNotFoundError, ValueError):
        raise api_error(422, "invalid_timezone", "Unknown IANA timezone.")
    default_hostname = (default_hostname or "").strip() or None
    if default_hostname and not _HOSTNAME.match(default_hostname):
        raise api_error(422, "invalid_hostname", "Default hostname may contain letters, digits, dots and hyphens only.")
    filename = PurePath((file.filename or "upload").replace("\\", "/")).name
    filename = re.sub(r"[\x00-\x1f\x7f]", "", filename)[:200] or "upload"

    content = await file.read(settings.max_upload_bytes + 1)
    if len(content) > settings.max_upload_bytes:
        raise api_error(413, "file_too_large", f"The file exceeds the {settings.max_upload_bytes // (1024 * 1024)} MB upload limit.")

    digest = hashlib.sha256(content).hexdigest()
    if not allow_duplicate:
        existing = db.scalar(
            select(IngestionBatch).where(
                IngestionBatch.sha256 == digest,
                IngestionBatch.status != BatchStatus.FAILED.value,
                IngestionBatch.accepted_records > 0,
            )
        )
        if existing:
            raise api_error(409, "duplicate_file",
                            f"This exact file was already ingested as {existing.public_id}. Ingesting it again would "
                            "duplicate every event. Confirm to ingest anyway.")
    try:
        batch = ingest(
            db, settings,
            IngestRequest(content=content, filename=filename, category=category, origin=DataOrigin.IMPORTED,
                          file_format=file_format, default_timezone=default_timezone, default_hostname=default_hostname),
            user, request,
        )
    except IngestionFailed as exc:
        raise _failed(exc)
    detect_after_ingest(db, [batch], user)
    return batch_summary(batch)


@router.get("/batches", response_model=Page[BatchSummary])
def list_batches(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    origin: DataOrigin | None = None,
    _: User = Depends(require_permission(Permission.EVENTS_READ)),
    db: Session = Depends(get_db),
):
    conds = [IngestionBatch.origin == origin.value] if origin else []
    total = db.scalar(select(func.count(IngestionBatch.id)).where(*conds)) or 0
    rows = db.scalars(
        select(IngestionBatch).where(*conds).options(selectinload(IngestionBatch.uploaded_by))
        .order_by(IngestionBatch.started_at.desc(), IngestionBatch.id.desc())
        .offset((page - 1) * page_size).limit(page_size)
    )
    return Page[BatchSummary](total=total, page=page, page_size=page_size, items=[batch_summary(b) for b in rows])


def _get_batch(db: Session, public_id: str) -> IngestionBatch:
    batch = db.scalar(select(IngestionBatch).where(IngestionBatch.public_id == public_id))
    if batch is None:
        raise api_error(404, "not_found", "Ingestion batch not found.")
    return batch


@router.get("/batches/{public_id}", response_model=BatchDetail)
def get_batch(public_id: str, _: User = Depends(require_permission(Permission.EVENTS_READ)), db: Session = Depends(get_db)):
    batch = _get_batch(db, public_id)
    errors = db.scalars(
        select(IngestionError).where(IngestionError.batch_id == batch.id).order_by(IngestionError.record_number).limit(MAX_STORED_ERRORS)
    )
    return BatchDetail(
        **batch_summary(batch).model_dump(),
        errors=[IngestionErrorOut.model_validate(e) for e in errors],
        stored_error_limit=MAX_STORED_ERRORS,
    )


@router.delete("/batches/{public_id}")
def purge_batch(
    public_id: str,
    request: Request,
    user: User = Depends(require_permission(Permission.LOGS_PURGE)),
    db: Session = Depends(get_db),
):
    batch = _get_batch(db, public_id)
    linked = db.scalar(
        select(exists().where(alert_events.c.event_id == Event.id, Event.batch_id == batch.id))
    )
    if linked:
        raise api_error(409, "batch_has_evidence",
                        "Events from this batch are linked to alerts and are part of the evidence record; it cannot be purged.")
    events = db.scalar(select(func.count(Event.id)).where(Event.batch_id == batch.id)) or 0
    audit.record(db, action=AuditAction.LOG_PURGE, outcome="success", request=request, actor=user,
                 target_type="ingestion_batch", target_id=batch.public_id,
                 details={"filename": batch.filename, "events_deleted": events, "sha256": batch.sha256})
    db.delete(batch)
    db.commit()
    return {"message": f"Batch {public_id} and {events} events were purged."}


@router.get("/samples", response_model=list[SampleOut])
def list_samples(_: User = Depends(require_permission(Permission.EVENTS_READ)), db: Session = Depends(get_db)):
    out = []
    for s in SAMPLES:
        content = s.path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        loaded = db.scalars(
            select(IngestionBatch.public_id).where(IngestionBatch.sha256 == digest, IngestionBatch.accepted_records > 0)
        ).all()
        out.append(SampleOut(key=s.key, title=s.title, category=s.category.value, file_format=s.file_format.value,
                             filename=s.filename, description=s.description, size_bytes=len(content), sha256=digest,
                             loaded_batches=list(loaded)))
    return out


def _sample(key: str):
    sample = SAMPLES_BY_KEY.get(key)
    if sample is None:
        raise api_error(404, "not_found", "Sample dataset not found.")
    return sample


@router.get("/samples/{key}/download")
def download_sample(key: str, _: User = Depends(require_permission(Permission.EVENTS_READ))):
    sample = _sample(key)
    media = {"json": "application/json", "csv": "text/csv", "text": "text/plain"}[sample.file_format.value]
    return FileResponse(sample.path, media_type=media, filename=sample.filename)


@router.post("/samples/{key}/load", response_model=BatchSummary, status_code=201)
def load_sample(
    key: str,
    request: Request,
    user: User = Depends(require_permission(Permission.LOGS_INGEST)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    sample = _sample(key)
    content = sample.path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    existing = db.scalar(select(IngestionBatch).where(IngestionBatch.sha256 == digest, IngestionBatch.accepted_records > 0))
    if existing:
        raise api_error(409, "duplicate_file", f"This sample dataset is already loaded as {existing.public_id}.")
    try:
        batch = ingest(
            db, settings,
            IngestRequest(content=content, filename=sample.filename, category=sample.category, origin=DataOrigin.SYNTHETIC,
                          file_format=sample.file_format, default_hostname=sample.default_hostname,
                          notes=f"Synthetic sample dataset: {sample.title}"),
            user, request,
        )
    except IngestionFailed as exc:
        raise _failed(exc)
    detect_after_ingest(db, [batch], user)
    return batch_summary(batch)


@router.post("/generate", response_model=GenerateResponse, status_code=201)
def generate_lab_traffic(
    body: GenerateRequest,
    request: Request,
    user: User = Depends(require_permission(Permission.LOGS_INGEST)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    estimate = generator.estimate_events(body.hours, body.intensity, body.categories)
    if estimate > settings.max_generated_events:
        raise api_error(422, "too_many_events",
                        f"This run would generate about {estimate} events; the limit is {settings.max_generated_events}. "
                        "Reduce the hours, intensity or categories.")
    end = datetime.now(timezone.utc)
    files = generator.generate(body.hours, body.intensity, body.categories, seed=body.seed, end=end)
    injections = []
    if body.simulated_activity:
        rng = random.Random(body.seed)
        chosen = rng.sample(list(PATTERNS.values()), body.simulated_activity)
        files, injections = inject(db, files, chosen, end - timedelta(hours=body.hours), end - timedelta(minutes=16), rng)
    run_note = f"Lab generator: {body.hours}h, {body.intensity} intensity" + (f", seed {body.seed}" if body.seed is not None else "")
    batches = []
    for f in files:
        try:
            batch = ingest(
                db, settings,
                IngestRequest(content=f.content, filename=f.filename, category=f.category, origin=DataOrigin.GENERATED,
                              file_format=f.file_format, default_hostname="WEB-01" if f.category is LogCategory.WEB else None,
                              notes=run_note),
                user, request,
            )
        except IngestionFailed as exc:  # pragma: no cover - generator output always parses
            raise _failed(exc)
        if injections:
            tag_events(db, batch, injections)
            db.commit()
        batches.append(batch)
    run = detect_after_ingest(db, batches, user)
    summaries = [batch_summary(b) for b in batches]
    return GenerateResponse(batches=summaries, total_accepted=sum(b.accepted_records for b in batches),
                            simulated_activity=len(injections), alerts_created=run.alerts_created if run else 0)
