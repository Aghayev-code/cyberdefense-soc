from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import api_error, get_active_user
from app.db.session import get_db
from app.models import User
from app.schemas.onboarding import OnboardingState, OnboardingStepState, StepCompletionRequest
from app.services import onboarding

router = APIRouter(prefix="/onboarding", tags=["onboarding"])


def _state(db: Session, user: User) -> OnboardingState:
    done = onboarding.completed_keys(db, user)
    steps = [
        OnboardingStepState(
            key=s.key,
            title=s.title,
            completed=s.key in done,
            completed_at=done[s.key].completed_at if s.key in done else None,
        )
        for s in onboarding.STEPS
    ]
    next_step = next((s.key for s in steps if not s.completed), None)
    return OnboardingState(
        steps=steps,
        completed=user.onboarding_completed_at is not None,
        completed_at=user.onboarding_completed_at,
        next_step=next_step,
    )


@router.get("", response_model=OnboardingState)
def get_state(user: User = Depends(get_active_user), db: Session = Depends(get_db)):
    return _state(db, user)


@router.post("/steps/{step_key}/complete", response_model=OnboardingState)
def complete_step(
    step_key: str,
    body: StepCompletionRequest,
    request: Request,
    user: User = Depends(get_active_user),
    db: Session = Depends(get_db),
):
    try:
        onboarding.complete_step(
            db,
            user,
            step_key,
            request,
            acknowledge_policy=body.acknowledge_policy,
            profile=body.profile.model_dump() if body.profile else None,
        )
    except onboarding.OnboardingError as exc:
        raise api_error(exc.status_code, "onboarding_error", exc.message)
    return _state(db, user)


@router.post("/complete", response_model=OnboardingState)
def finish(request: Request, user: User = Depends(get_active_user), db: Session = Depends(get_db)):
    try:
        onboarding.finish(db, user, request)
    except onboarding.OnboardingError as exc:
        raise api_error(exc.status_code, "onboarding_error", exc.message)
    return _state(db, user)
