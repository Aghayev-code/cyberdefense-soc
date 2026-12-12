from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.deps import api_error, get_active_user
from app.api.serializers import current_user_payload
from app.db.session import get_db
from app.models import User
from app.schemas.auth import CurrentUser
from app.schemas.profile import AuditEntry, ProfileUpdate
from app.services import audit
from app.services.audit import AuditAction

router = APIRouter(prefix="/profile", tags=["profile"])


@router.get("", response_model=CurrentUser)
def get_profile(user: User = Depends(get_active_user)):
    return current_user_payload(user)


@router.patch("", response_model=CurrentUser)
def update_profile(
    body: ProfileUpdate,
    request: Request,
    user: User = Depends(get_active_user),
    db: Session = Depends(get_db),
):
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise api_error(422, "no_changes", "No profile fields were provided.")
    changed = {}
    for field, value in changes.items():
        old = getattr(user, field)
        if old != value:
            changed[field] = {"from": old, "to": value}
            setattr(user, field, value)
    if changed:
        audit.record(
            db,
            action=AuditAction.PROFILE_UPDATE,
            outcome="success",
            request=request,
            actor=user,
            target_type="user",
            target_id=user.public_id,
            details={"changed_fields": changed},
        )
        db.commit()
    return current_user_payload(user)


@router.get("/activity", response_model=list[AuditEntry])
def my_activity(
    limit: int = Query(default=25, ge=1, le=100),
    user: User = Depends(get_active_user),
    db: Session = Depends(get_db),
):
    return audit.recent_for_user(db, user, limit)
