from datetime import datetime

from pydantic import Field

from app.schemas.common import ORMModel, StrictModel


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    # Policy is enforced in the endpoint (needs the username); length bound here.
    new_password: str = Field(min_length=1, max_length=128)


class SignupRequest(StrictModel):
    invite_code: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(min_length=2, max_length=120)
    # Policy is enforced in the endpoint (needs the username); length bound here.
    password: str = Field(min_length=1, max_length=128)


class SignupConfig(StrictModel):
    enabled: bool


class MentorSummary(ORMModel):
    public_id: str
    full_name: str
    job_title: str


class CurrentUser(ORMModel):
    public_id: str
    username: str
    email: str
    full_name: str
    job_title: str
    department: str
    role: str
    role_label: str
    permissions: list[str]
    timezone: str
    explanation_language: str
    experience_level: str | None
    must_change_password: bool
    onboarding_completed: bool
    onboarding_completed_at: datetime | None
    lab_policy_acknowledged_at: datetime | None
    last_login_at: datetime | None
    password_changed_at: datetime | None
    created_at: datetime
    mentor: MentorSummary | None


class SessionInfo(ORMModel):
    id: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    current: bool = False


class MessageResponse(StrictModel):
    message: str
