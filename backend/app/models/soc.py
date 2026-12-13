"""Core SOC records: alerts, investigations and incidents.

Phase 2 introduces only the fields the dashboard metrics depend on. Detection
(Phase 3), alert lifecycle and SLA (Phase 4), investigations (Phase 5) and
incident/case management (Phase 6) extend these tables via migrations.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from typing import Any

from sqlalchemy import JSON, Boolean, Column, Float, ForeignKey, Integer, String, Table, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AlertStatus, IncidentStatus, InvestigationStatus
from app.core.time import utcnow
from app.db.base import Base
from app.db.types import UTCDateTime

alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", ForeignKey("events.id", ondelete="RESTRICT"), primary_key=True),
)


def _pid(prefix: str):
    return lambda: f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("ALT"))
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default=AlertStatus.NEW.value, index=True)
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rule_db_id: Mapped[int | None] = mapped_column(ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detection_run_id: Mapped[int | None] = mapped_column(ForeignKey("detection_runs.id", ondelete="SET NULL"), nullable=True)
    confidence: Mapped[str] = mapped_column(String(8), default="medium", server_default="medium")
    category: Mapped[str | None] = mapped_column(String(24), nullable=True)   # log source of the evidence
    event_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    aggregate_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    group_key: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    mitre: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    entity_user: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    entity_host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    entity_src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    entity_dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # Time of the earliest event that triggered the alert (for MTTD).
    first_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    assigned_to_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # ---- triage (Phase 4)
    priority: Mapped[str] = mapped_column(String(4), default="P3", server_default="P3", index=True)
    priority_score: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    priority_factors: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, server_default="[]")
    ack_due_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    sla_due_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    acknowledged_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    escalated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    resolution: Mapped[str | None] = mapped_column(String(24), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    events = relationship("Event", secondary=alert_events, back_populates="alerts", order_by="Event.timestamp")
    rule = relationship("DetectionRule")
    assignee = relationship("User", foreign_keys=[assigned_to_id])
    activities = relationship("AlertActivity", back_populates="alert", order_by="AlertActivity.created_at", cascade="all, delete-orphan")


class AlertActivity(Base):
    """Append-only lifecycle history of an alert: status changes, assignment and analyst notes."""

    __tablename__ = "alert_activities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(32))
    from_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    alert = relationship("Alert", back_populates="activities")
    actor = relationship("User")


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("INV"))
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="RESTRICT"), index=True)
    analyst_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(16), default=InvestigationStatus.OPEN.value, index=True)
    opened_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # ---- workspace (Phase 5)
    playbook_key: Mapped[str | None] = mapped_column(String(32), nullable=True)
    checklist: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    notes: Mapped[str] = mapped_column(Text, default="", server_default="")
    notes_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    mitre_selected: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    # ---- submission
    verdict: Mapped[str | None] = mapped_column(String(24), nullable=True)
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    escalate: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    escalation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # ---- mentor evaluation (computed at submission; never returned before it)
    graded: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    score_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_classification: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_evidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_justification: Mapped[int | None] = mapped_column(Integer, nullable=True)
    escalation_quality: Mapped[str | None] = mapped_column(String(16), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evaluation: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    simulation_id: Mapped[int | None] = mapped_column(ForeignKey("simulated_activities.id", ondelete="SET NULL"), nullable=True)
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    alert = relationship("Alert")
    analyst = relationship("User", foreign_keys=[analyst_id])
    evidence = relationship("EvidenceItem", back_populates="investigation", order_by="EvidenceItem.collected_at")


class EvidenceItem(Base):
    """Evidence is immutable once collected: corrections are made by retracting (with a reason) and collecting again."""

    __tablename__ = "evidence_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("EVD"))
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="RESTRICT"), index=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="RESTRICT"), index=True)
    evidence_type: Mapped[str] = mapped_column(String(24))
    source: Mapped[str] = mapped_column(String(200))           # original source (log source, TI feed, inventory, analyst)
    source_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)  # e.g. event public id, indicator value
    event_id: Mapped[int | None] = mapped_column(ForeignKey("events.id", ondelete="RESTRICT"), nullable=True, index=True)
    content: Mapped[str] = mapped_column(Text)                 # snapshot at collection time
    description: Mapped[str] = mapped_column(Text)
    related_finding: Mapped[str] = mapped_column(String(300), default="")
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    collected_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64))
    retracted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    retraction_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    investigation = relationship("Investigation", back_populates="evidence")
    collected_by = relationship("User", foreign_keys=[collected_by_id])
    custody = relationship("CustodyEntry", back_populates="evidence", order_by="CustodyEntry.at")


class CustodyEntry(Base):
    """Append-only chain-of-custody log for an evidence item."""

    __tablename__ = "evidence_custody"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence_items.id", ondelete="RESTRICT"), index=True)
    action: Mapped[str] = mapped_column(String(24))  # collected | verified | retracted | exported
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    sha256: Mapped[str] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    evidence = relationship("EvidenceItem", back_populates="custody")
    actor = relationship("User")


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("INC"))
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default=IncidentStatus.ACTIVE.value, index=True)
    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    # When the underlying activity was first detected (earliest related alert), for MTTR.
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
