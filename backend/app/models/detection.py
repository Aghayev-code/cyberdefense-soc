"""Detection rules, detection runs and hidden simulation ground truth."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.time import utcnow
from app.db.base import Base
from app.models.workspace import WorkspaceScoped
from app.db.types import UTCDateTime


def _pid(prefix: str):
    return lambda: f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(32), unique=True)          # CDS-DR-001 / SIG-xxxxxxxx
    sigma_id: Mapped[str] = mapped_column(String(36), unique=True)
    source: Mapped[str] = mapped_column(String(16))                         # native | sigma
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    author: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[str] = mapped_column(String(16), default="experimental")
    level: Mapped[str] = mapped_column(String(16))                          # alert severity
    confidence: Mapped[str] = mapped_column(String(8), default="medium")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    logsource: Mapped[dict[str, Any]] = mapped_column(JSON)
    category: Mapped[str] = mapped_column(String(24), index=True)
    implicit: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    detection: Mapped[dict[str, Any]] = mapped_column(JSON)
    condition: Mapped[str] = mapped_column(Text)
    aggregation: Mapped[dict[str, Any]] = mapped_column(JSON)               # func, field, group_by, op
    threshold: Mapped[int] = mapped_column(Integer)
    timeframe_seconds: Mapped[int] = mapped_column(Integer)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    mitre: Mapped[list[str]] = mapped_column(JSON, default=list)
    falsepositives: Mapped[list[str]] = mapped_column(JSON, default=list)
    references: Mapped[list[str]] = mapped_column(JSON, default=list)
    source_yaml: Mapped[str | None] = mapped_column(Text, nullable=True)    # as imported (sigma rules)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_match_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    updated_by = relationship("User")


class DetectionRun(WorkspaceScoped, Base):
    __tablename__ = "detection_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("RUN"))
    trigger: Mapped[str] = mapped_column(String(16))                        # ingestion | manual | scenario
    triggered_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    rules_evaluated: Mapped[int] = mapped_column(Integer, default=0)
    events_examined: Mapped[int] = mapped_column(Integer, default=0)
    alerts_created: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default="completed")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    triggered_by = relationship("User")


class SimulatedActivity(WorkspaceScoped, Base):
    """Ground truth for injected lab activity. Never serialized to clients before an investigation is submitted."""

    __tablename__ = "simulated_activities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("SIM"))
    pattern: Mapped[str] = mapped_column(String(48))
    expected_verdict: Mapped[str] = mapped_column(String(24))
    escalation_required: Mapped[bool] = mapped_column(Boolean, default=False)
    key_facts: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    scenario_key: Mapped[str | None] = mapped_column(String(48), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
