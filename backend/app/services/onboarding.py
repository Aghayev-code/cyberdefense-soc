"""Onboarding flow for a new Junior SOC Analyst.

The step content (text shown to the analyst) lives in the frontend; the backend
owns the ordered step definitions, validates progression and persists state.
"""
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.time import utcnow
from app.models import OnboardingStepCompletion, User
from app.services import audit
from app.services.audit import AuditAction


@dataclass(frozen=True)
class StepDefinition:
    key: str
    title: str


STEPS: tuple[StepDefinition, ...] = (
    StepDefinition("welcome", "Welcome to CYBERDEFENSE SECURITY"),
    StepDefinition("meet_mentor", "Meet your mentor"),
    StepDefinition("role_responsibilities", "Your role and responsibilities"),
    StepDefinition("soc_workflow", "The SOC workflow"),
    StepDefinition("lab_policy", "Lab environment and acceptable use"),
    StepDefinition("profile_setup", "Set up your analyst profile"),
)
STEP_KEYS = tuple(s.key for s in STEPS)


class OnboardingError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def completed_keys(db: Session, user: User) -> dict[str, OnboardingStepCompletion]:
    rows = db.scalars(select(OnboardingStepCompletion).where(OnboardingStepCompletion.user_id == user.id))
    return {r.step_key: r for r in rows}


def complete_step(
    db: Session,
    user: User,
    step_key: str,
    request: Request | None,
    *,
    acknowledge_policy: bool | None = None,
    profile: dict | None = None,
) -> None:
    if user.onboarding_completed_at is not None:
        raise OnboardingError("Onboarding is already completed.", 409)
    if step_key not in STEP_KEYS:
        raise OnboardingError("Unknown onboarding step.", 404)

    done = completed_keys(db, user)
    index = STEP_KEYS.index(step_key)
    missing = [k for k in STEP_KEYS[:index] if k not in done]
    if missing:
        raise OnboardingError(f"Complete previous steps first: {', '.join(missing)}.", 409)

    if step_key == "lab_policy":
        if acknowledge_policy is not True:
            raise OnboardingError("You must acknowledge the lab environment policy to continue.", 422)
        if user.lab_policy_acknowledged_at is None:
            user.lab_policy_acknowledged_at = utcnow()
            audit.record(db, action=AuditAction.LAB_POLICY_ACK, outcome="success", request=request, actor=user)

    if step_key == "profile_setup":
        if not profile:
            raise OnboardingError("Profile details are required for this step.", 422)
        for field, value in profile.items():
            setattr(user, field, value)

    if step_key not in done:
        db.add(OnboardingStepCompletion(user_id=user.id, step_key=step_key))
        audit.record(
            db,
            action=AuditAction.ONBOARDING_STEP,
            outcome="success",
            request=request,
            actor=user,
            target_type="onboarding_step",
            target_id=step_key,
        )
    db.commit()


def finish(db: Session, user: User, request: Request | None) -> None:
    if user.onboarding_completed_at is not None:
        raise OnboardingError("Onboarding is already completed.", 409)
    done = completed_keys(db, user)
    missing = [k for k in STEP_KEYS if k not in done]
    if missing:
        raise OnboardingError(f"Onboarding steps not completed: {', '.join(missing)}.", 409)
    user.onboarding_completed_at = utcnow()
    audit.record(db, action=AuditAction.ONBOARDING_COMPLETE, outcome="success", request=request, actor=user)
    db.commit()
