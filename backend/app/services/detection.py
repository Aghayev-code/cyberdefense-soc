"""Glue between ingestion and the detection engine."""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.engine import run_detection
from app.models import Alert, DetectionRun, IngestionBatch, User


def detect_after_ingest(db: Session, batches: list[IngestionBatch], user: User | None) -> DetectionRun | None:
    """Run enabled rules for the log sources just ingested, as a SIEM does on arrival of new data."""
    cats = sorted({b.category for b in batches if b.accepted_records > 0})
    if not cats:
        return None
    run = run_detection(db, trigger="ingestion", user=user, categories=cats)
    per_cat = Counter(db.scalars(select(Alert.category).where(Alert.detection_run_id == run.id)))
    for b in batches:  # attribute the run's alerts to the batch of the same log source
        b.alerts_created = per_cat.pop(b.category, 0)
    db.commit()
    return run
