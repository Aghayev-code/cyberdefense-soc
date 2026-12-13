"""Shared test helpers."""
import random
from datetime import datetime, timedelta, timezone

from app.core.config import get_settings
from app.core.enums import DataOrigin, LogCategory
from app.ingestion import generator
from app.ingestion.pipeline import IngestRequest, ingest
from app.services.detection import detect_after_ingest
from app.simulation.inject import inject, tag_events
from app.simulation.patterns import PATTERNS


def ingest_generated(db, *, patterns=(), seed=11, hours=12, user=None):
    """Generate lab traffic (optionally with simulated activity), ingest it and run detection."""
    end = datetime.now(timezone.utc)
    files = generator.generate(hours, "normal", list(LogCategory), seed=seed, end=end)
    injections = []
    if patterns:
        files, injections = inject(db, files, [PATTERNS[p] for p in patterns], end - timedelta(hours=hours),
                                   end - timedelta(minutes=16), random.Random(seed))
    batches = []
    for f in files:
        b = ingest(db, get_settings(), IngestRequest(content=f.content, filename=f.filename, category=f.category,
                                                     origin=DataOrigin.GENERATED, file_format=f.file_format,
                                                     default_hostname="WEB-01" if f.category is LogCategory.WEB else None), user)
        tag_events(db, b, injections)
        db.commit()
        batches.append(b)
    return detect_after_ingest(db, batches, user)
