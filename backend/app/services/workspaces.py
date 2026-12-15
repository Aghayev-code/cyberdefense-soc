"""Personal workspaces for self-registered analysts, with a small starter dataset."""
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import DataOrigin, LogCategory
from app.db.workspace_scope import set_workspace
from app.ingestion import generator
from app.ingestion.pipeline import IngestRequest, ingest
from app.models import User, Workspace
from app.services.detection import detect_after_ingest
from app.simulation.inject import inject, tag_events
from app.simulation.patterns import PATTERNS

# Kept small on purpose (about 2,400 synthetic log lines): enough for a realistic first shift
# without letting many sign-ups fill a small database.
STARTER_HOURS = 6
# Three real attacks plus one benign look-alike, so the queue holds both true and false positives.
STARTER_PATTERNS = ("brute_force_compromise", "encoded_powershell", "web_attack", "admin_maintenance")


def create_personal_workspace(db: Session, user: User) -> Workspace:
    ws = Workspace(name=f"{user.full_name} - personal lab"[:120], kind="personal")
    db.add(ws)
    db.flush()
    user.workspace_id = ws.id
    return ws


def seed_starter_data(db: Session, settings: Settings, user: User, *, seed: int | None = None) -> int:
    """Generate synthetic lab traffic with simulated activity into the user's workspace and run detection.

    Returns the number of alerts raised. All data is synthetic; nothing is executed or contacted.
    """
    set_workspace(db, user.workspace_id)
    rng = random.Random(seed)
    end = datetime.now(timezone.utc)
    files = generator.generate(STARTER_HOURS, "normal", list(LogCategory), seed=rng.randrange(1 << 30), end=end)
    files, injections = inject(db, files, [PATTERNS[k] for k in STARTER_PATTERNS],
                               end - timedelta(hours=STARTER_HOURS), end - timedelta(minutes=16), rng)
    batches = []
    for f in files:
        batch = ingest(db, settings,
                       IngestRequest(content=f.content, filename=f.filename, category=f.category, origin=DataOrigin.GENERATED,
                                     file_format=f.file_format,
                                     default_hostname="WEB-01" if f.category is LogCategory.WEB else None,
                                     notes="Starter lab data for a new personal workspace"),
                       user)
        tag_events(db, batch, injections)
        db.commit()
        batches.append(batch)
    run = detect_after_ingest(db, batches, user)
    return run.alerts_created if run else 0
