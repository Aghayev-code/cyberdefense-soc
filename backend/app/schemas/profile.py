from datetime import datetime
from typing import Any

from app.schemas.common import (
    ExperienceLevel,
    ExplanationLanguage,
    FullName,
    ORMModel,
    StrictModel,
    TimezoneName,
)


class ProfileUpdate(StrictModel):
    """Fields an analyst may change themselves. Role, title and email are provisioned by the SOC."""

    full_name: FullName | None = None
    timezone: TimezoneName | None = None
    explanation_language: ExplanationLanguage | None = None
    experience_level: ExperienceLevel | None = None


class ProfileSetup(StrictModel):
    full_name: FullName
    timezone: TimezoneName
    explanation_language: ExplanationLanguage
    experience_level: ExperienceLevel


class AuditEntry(ORMModel):
    public_id: str
    occurred_at: datetime
    action: str
    outcome: str
    ip_address: str | None
    user_agent: str | None
    details: dict[str, Any] | None
