from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.time import utcnow
from app.db.base import Base
from app.models.workspace import WorkspaceScoped
from app.db.types import UTCDateTime


def _batch_id() -> str:
    return f"ING-{uuid.uuid4().hex[:10].upper()}"


def _event_id() -> str:
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


class IngestionBatch(WorkspaceScoped, Base):
    """One ingestion job: an uploaded file, a sample dataset load or a generator run."""

    __tablename__ = "ingestion_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_batch_id)
    origin: Mapped[str] = mapped_column(String(16), index=True)
    category: Mapped[str] = mapped_column(String(24))
    file_format: Mapped[str] = mapped_column(String(8))
    filename: Mapped[str] = mapped_column(String(255))
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    default_timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    default_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(24))
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    total_records: Mapped[int] = mapped_column(Integer, default=0)
    accepted_records: Mapped[int] = mapped_column(Integer, default=0)
    rejected_records: Mapped[int] = mapped_column(Integer, default=0)
    warning_records: Mapped[int] = mapped_column(Integer, default=0)
    first_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Alerts raised by the detection run that followed this ingestion.
    alerts_created: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    uploaded_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    uploaded_by = relationship("User")
    errors: Mapped[list[IngestionError]] = relationship(
        back_populates="batch", cascade="all, delete-orphan", order_by="IngestionError.record_number"
    )


class IngestionError(Base):
    """A rejected record. The first N rejections of a batch are kept for review."""

    __tablename__ = "ingestion_errors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[int] = mapped_column(ForeignKey("ingestion_batches.id", ondelete="CASCADE"), index=True)
    record_number: Mapped[int] = mapped_column(Integer)
    raw_excerpt: Mapped[str] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(String(500))

    batch: Mapped[IngestionBatch] = relationship(back_populates="errors")


class Event(WorkspaceScoped, Base):
    """Normalized security event. `raw_message` always holds the original record unchanged."""

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_timestamp_id", "timestamp", "id"),
        Index("ix_events_category_timestamp", "category", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, default=_event_id)
    batch_id: Mapped[int] = mapped_column(ForeignKey("ingestion_batches.id", ondelete="CASCADE"), index=True)
    record_number: Mapped[int] = mapped_column(Integer)
    origin: Mapped[str] = mapped_column(String(16), index=True)
    category: Mapped[str] = mapped_column(String(24))
    data_source: Mapped[str] = mapped_column(String(64))

    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    event_type: Mapped[str] = mapped_column(String(48), index=True)
    event_code: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16), index=True)

    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    process_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Bytes sent from source to destination / from destination back to source.
    bytes_out: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    bytes_in: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    message: Mapped[str] = mapped_column(Text)
    raw_message: Mapped[str] = mapped_column(Text)
    parse_warnings: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    extra: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # Hidden ground truth link for injected lab activity; never exposed through the events API.
    simulation_id: Mapped[int | None] = mapped_column(ForeignKey("simulated_activities.id", ondelete="SET NULL"), nullable=True, index=True)

    batch: Mapped[IngestionBatch] = relationship()
    alerts = relationship("Alert", secondary="alert_events", back_populates="events", viewonly=True)
