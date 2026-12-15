"""Workspaces: who sees which SOC data.

Staff accounts share the team workspace (id 1). Everyone who signs up on their own gets a personal
workspace, so strangers never see or change each other's alerts, investigations or cases.
Every table that holds workspace data uses `WorkspaceScoped`; app/db/workspace_scope.py filters
those tables to the signed-in user's workspace automatically.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utcnow
from app.db.base import Base
from app.db.types import UTCDateTime

TEAM_WORKSPACE_ID = 1


def _workspace_public_id() -> str:
    return f"WSP-{uuid.uuid4().hex[:10].upper()}"


class Workspace(Base):
    __tablename__ = "workspaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_workspace_public_id)
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(16), default="personal")  # team | personal
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class WorkspaceScoped:
    """Mixin for tables whose rows belong to one workspace."""

    workspace_id: Mapped[int] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True, server_default=str(TEAM_WORKSPACE_ID)
    )
