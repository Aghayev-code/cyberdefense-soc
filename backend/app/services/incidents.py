"""Incident handling. Phase 6 replaces this hook with incident creation for escalated investigations."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import Investigation, User


def on_investigation_submitted(db: Session, inv: Investigation, user: User) -> None:  # pragma: no cover - Phase 6
    return None
