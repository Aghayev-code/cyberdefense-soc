from datetime import datetime

from app.schemas.common import StrictModel
from app.schemas.profile import ProfileSetup


class OnboardingStepState(StrictModel):
    key: str
    title: str
    completed: bool
    completed_at: datetime | None


class OnboardingState(StrictModel):
    steps: list[OnboardingStepState]
    completed: bool
    completed_at: datetime | None
    next_step: str | None


class StepCompletionRequest(StrictModel):
    acknowledge_policy: bool | None = None
    profile: ProfileSetup | None = None
