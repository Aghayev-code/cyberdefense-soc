from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import StrictModel

RoleValue = Literal["trainee_analyst", "junior_analyst", "senior_analyst", "soc_manager", "admin"]


class UserCreate(StrictModel):
    # Usernames are stored lower-case; the pattern is checked after lower-casing in the endpoint.
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(min_length=2, max_length=120)
    job_title: str | None = Field(default=None, max_length=120)
    role: RoleValue = "junior_analyst"


class RoleChange(StrictModel):
    role: RoleValue


class AdminUser(BaseModel):
    public_id: str
    username: str
    email: str
    full_name: str
    job_title: str
    role: str
    role_label: str
    is_active: bool
    must_change_password: bool
    onboarding_completed: bool
    locked: bool
    locked_until: datetime | None
    failed_login_attempts: int
    last_login_at: datetime | None
    password_changed_at: datetime | None
    created_at: datetime
    active_sessions: int
    is_you: bool
    is_owner: bool
    workspace: str  # "team" or "personal"


class TemporaryPasswordResponse(BaseModel):
    """Returned once, right after creating a user or resetting a password. Never stored in plain text."""

    user: AdminUser
    temporary_password: str
