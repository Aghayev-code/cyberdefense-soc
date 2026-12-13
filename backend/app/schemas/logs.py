from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator

from app.core.enums import LogCategory
from app.schemas.common import ORMModel, StrictModel


class BatchSummary(ORMModel):
    public_id: str
    origin: str
    category: str
    file_format: str
    filename: str
    file_size_bytes: int
    sha256: str | None
    default_timezone: str
    default_hostname: str | None
    status: str
    error_message: str | None
    total_records: int
    accepted_records: int
    rejected_records: int
    warning_records: int
    first_event_at: datetime | None
    last_event_at: datetime | None
    notes: str | None
    uploaded_by_name: str | None = None
    started_at: datetime
    completed_at: datetime | None
    alerts_created: int = 0


class IngestionErrorOut(ORMModel):
    record_number: int
    raw_excerpt: str
    reason: str


class BatchDetail(BatchSummary):
    errors: list[IngestionErrorOut]
    stored_error_limit: int


class Page[T](StrictModel):
    total: int
    page: int
    page_size: int
    items: list[T]


class EventSummary(ORMModel):
    public_id: str
    timestamp: datetime
    ingested_at: datetime
    origin: str
    category: str
    data_source: str
    event_type: str
    event_code: str | None
    action: str
    status: str
    severity: str
    source_ip: str | None
    source_port: int | None
    destination_ip: str | None
    destination_port: int | None
    username: str | None
    hostname: str | None
    message: str
    has_warnings: bool = False


class EventBatchRef(ORMModel):
    public_id: str
    filename: str
    origin: str
    file_format: str


class EventDetail(EventSummary):
    record_number: int
    protocol: str | None
    process_name: str | None
    command_line: str | None
    http_method: str | None
    url: str | None
    http_status: int | None
    user_agent: str | None
    bytes_out: int | None
    bytes_in: int | None
    raw_message: str
    parse_warnings: list[str] | None
    extra: dict[str, Any] | None
    batch: EventBatchRef
    related_alert_ids: list[str]


class GenerateRequest(StrictModel):
    hours: int = Field(ge=1, le=72)
    intensity: Literal["low", "normal", "high"] = "normal"
    categories: list[LogCategory] = Field(min_length=1)
    seed: int | None = Field(default=None, ge=0, le=2**31 - 1)
    # Number of randomly selected, unlabeled simulated activity patterns to inject (malicious or benign look-alikes).
    simulated_activity: int = Field(default=0, ge=0, le=6)

    @field_validator("categories")
    @classmethod
    def _unique(cls, v: list[LogCategory]) -> list[LogCategory]:
        return list(dict.fromkeys(v))


class GenerateResponse(StrictModel):
    batches: list[BatchSummary]
    total_accepted: int
    simulated_activity: int = 0
    alerts_created: int = 0


class SampleOut(StrictModel):
    key: str
    title: str
    category: str
    file_format: str
    filename: str
    description: str
    size_bytes: int
    sha256: str
    loaded_batches: list[str]
