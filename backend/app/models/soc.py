"""Core SOC records: alerts, investigations and incidents.

Phase 2 introduces only the fields the dashboard metrics depend on. Detection
(Phase 3), alert lifecycle and SLA (Phase 4), investigations (Phase 5) and
incident/case management (Phase 6) extend these tables via migrations.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from typing import Any

from sqlalchemy import JSON, Boolean, Column, Float, ForeignKey, Integer, String, Table, Text, UniqueConstraint
from sqlalchemy import false as sa_false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AlertStatus, IncidentStatus, InvestigationStatus
from app.core.time import utcnow
from app.db.base import Base
from app.models.workspace import WorkspaceScoped
from app.db.types import UTCDateTime

alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", ForeignKey("events.id", ondelete="RESTRICT"), primary_key=True),
)


def _pid(prefix: str):
    return lambda: f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


class Alert(WorkspaceScoped, Base):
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


class Investigation(WorkspaceScoped, Base):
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
    # Analyst's judgement of automatically correlated events: {event public id: {"meaningful": bool, "note": str, "at": iso}}.
    correlation_judgements: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, server_default="[]")
    decisions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    conclusion: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")  # structured report (draft until submitted)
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


class EvidenceItem(WorkspaceScoped, Base):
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
    # ---- analyst annotations: change over time, recorded in custody, never part of the integrity hash
    relevance: Mapped[str | None] = mapped_column(String(16), nullable=True)  # confirmed | supporting | unverified | irrelevant
    important: Mapped[bool] = mapped_column(Boolean, default=False, server_default=sa_false())
    analyst_notes: Mapped[str] = mapped_column(Text, default="", server_default="")
    finding_ids: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")

    investigation = relationship("Investigation", back_populates="evidence")
    event = relationship("Event")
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


incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column("incident_id", ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
)


class Incident(WorkspaceScoped, Base):
    """A confirmed security incident, raised when an investigation is escalated (Phase 6)."""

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
    # ---- Phase 6
    description: Mapped[str] = mapped_column(Text, default="", server_default="")
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    affected_hosts: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    affected_users: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    techniques: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    impact: Mapped[str] = mapped_column(Text, default="", server_default="")
    resolution_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    contained_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, default=utcnow, onupdate=utcnow)

    investigation = relationship("Investigation")
    owner = relationship("User", foreign_keys=[owner_id])
    created_by = relationship("User", foreign_keys=[created_by_id])
    alerts = relationship("Alert", secondary=incident_alerts, order_by="Alert.created_at")
    updates = relationship("IncidentUpdate", back_populates="incident", order_by="IncidentUpdate.created_at")


class IncidentUpdate(Base):
    """Append-only incident timeline: status changes, containment actions and notes."""

    __tablename__ = "incident_updates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    kind: Mapped[str] = mapped_column(String(24))  # created | status | containment | note | owner | link
    from_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    incident = relationship("Incident", back_populates="updates")
    actor = relationship("User")


case_alerts = Table(
    "case_alerts", Base.metadata,
    Column("case_id", ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
)
case_incidents = Table(
    "case_incidents", Base.metadata,
    Column("case_id", ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True),
    Column("incident_id", ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
)
case_evidence = Table(
    "case_evidence", Base.metadata,
    Column("case_id", ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True),
    Column("evidence_id", ForeignKey("evidence_items.id", ondelete="CASCADE"), primary_key=True),
)


class Case(WorkspaceScoped, Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("CASE"))
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)  # open | in_progress | pending_review | closed
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    final_verdict: Mapped[str | None] = mapped_column(String(24), nullable=True)
    final_assessment: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    closed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    owner = relationship("User", foreign_keys=[owner_id])
    created_by = relationship("User", foreign_keys=[created_by_id])
    closed_by = relationship("User", foreign_keys=[closed_by_id])
    alerts = relationship("Alert", secondary=case_alerts, order_by="Alert.created_at")
    incidents = relationship("Incident", secondary=case_incidents, order_by="Incident.created_at")
    evidence = relationship("EvidenceItem", secondary=case_evidence, order_by="EvidenceItem.collected_at")
    entries = relationship("CaseEntry", back_populates="case", order_by="CaseEntry.created_at")


class CaseEntry(Base):
    """Append-only case timeline and notes."""

    __tablename__ = "case_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    kind: Mapped[str] = mapped_column(String(24))  # created | note | status | link | evidence | assessment | report
    text: Mapped[str] = mapped_column(Text, default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    case = relationship("Case", back_populates="entries")
    actor = relationship("User")


class Report(WorkspaceScoped, Base):
    """An incident/case report. Narrative sections are written by the analyst; factual sections are
    assembled from stored records when the report is rendered."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("RPT"))
    title: Mapped[str] = mapped_column(String(200))
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    sections: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="draft", index=True)  # draft | final
    quality_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    finalized_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)  # frozen facts at finalization
    pdf_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    case = relationship("Case")
    incident = relationship("Incident")
    created_by = relationship("User")


class Shift(WorkspaceScoped, Base):
    __tablename__ = "shifts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("SHF"))
    analyst_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)  # active | ended
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    planned_end_at: Mapped[datetime] = mapped_column(UTCDateTime)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    handover_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    handover_to_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    acknowledged_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    analyst = relationship("User", foreign_keys=[analyst_id])
    handover_to = relationship("User", foreign_keys=[handover_to_id])
    acknowledged_by = relationship("User", foreign_keys=[acknowledged_by_id])


class ScenarioRun(Base):
    """One attempt by an analyst at a training scenario (Phase 7)."""

    __tablename__ = "scenario_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_pid("RUN"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    scenario_key: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="in_progress", index=True)  # in_progress | completed
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    investigation_id: Mapped[int | None] = mapped_column(ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    simulation_id: Mapped[int | None] = mapped_column(ForeignKey("simulated_activities.id", ondelete="SET NULL"), nullable=True)
    events_generated: Mapped[int] = mapped_column(Integer, default=0)

    user = relationship("User")
    alert = relationship("Alert")
    investigation = relationship("Investigation")


class LearningAttempt(Base):
    """A submitted knowledge check for one Learning Center topic, graded on the server."""

    __tablename__ = "learning_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    topic_key: Mapped[str] = mapped_column(String(32), index=True)
    answers: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    correct: Mapped[int] = mapped_column(Integer)
    total: Mapped[int] = mapped_column(Integer)
    passed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class TrackAttempt(Base):
    """A graded lesson check, lab or SOC scenario of a learning-track module (e.g. Networking), or a self-reported
    Packet Tracer task (part "pt"; never graded or rewarded)."""

    __tablename__ = "track_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    track: Mapped[str] = mapped_column(String(32))
    module: Mapped[str] = mapped_column(String(32))
    part: Mapped[str] = mapped_column(String(16))  # lesson | lab | soc | pt (v1: theory | practice)
    item: Mapped[str] = mapped_column(String(48), default="", server_default="")  # lesson key or Packet Tracer task id
    answers: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    correct: Mapped[int] = mapped_column(Integer)
    total: Mapped[int] = mapped_column(Integer)
    passed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class WrittenAnswer(Base):
    """An analyst's own answer to a Learning Center written question, kept so it can be reread and improved."""

    __tablename__ = "written_answers"
    __table_args__ = (UniqueConstraint("user_id", "topic_key", "question_id", name="uq_written_answer"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    topic_key: Mapped[str] = mapped_column(String(32))
    question_id: Mapped[str] = mapped_column(String(16))
    answer: Mapped[str] = mapped_column(Text)
    covered: Mapped[list[int]] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class TrackReport(Base):
    """A capstone incident report of a learning track (ten sections). Learning history of one analyst, so it is not
    workspace-scoped. The rubric result of each submission is also stored as a track attempt (part "report")."""

    __tablename__ = "track_reports"
    __table_args__ = (UniqueConstraint("user_id", "track", "module", name="uq_track_report"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    track: Mapped[str] = mapped_column(String(32))
    module: Mapped[str] = mapped_column(String(32))
    sections: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="draft")  # draft | submitted
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)          # latest submission
    best_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rubric: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)  # per-section result of the latest submission
    submissions: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    submitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class Certificate(Base):
    """A track certificate, stored when first earned so that it can be verified later by its id."""

    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("user_id", "track", name="uq_certificate_user_track"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cert_id: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    track: Mapped[str] = mapped_column(String(32))
    full_name: Mapped[str] = mapped_column(String(120))        # name on the certificate when it was issued
    completed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class XpEntry(Base):
    """XP ledger: one row per piece of evaluated work. XP is never awarded for clicks or speed."""

    __tablename__ = "xp_ledger"
    __table_args__ = (UniqueConstraint("user_id", "source_type", "source_ref", name="uq_xp_source"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    source_type: Mapped[str] = mapped_column(String(24))      # investigation | report | learning
    source_ref: Mapped[str] = mapped_column(String(40))       # public id or topic key
    points: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(200))
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime)  # when the work was done
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
