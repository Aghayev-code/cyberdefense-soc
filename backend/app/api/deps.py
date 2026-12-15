from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.permissions import Permission, has_permission
from app.db.session import get_db
from app.db.workspace_scope import set_workspace
from app.models import User, UserSession
from app.services import audit, auth
from app.services.audit import AuditAction


def api_error(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserSession:
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        raise api_error(status.HTTP_401_UNAUTHORIZED, "not_authenticated", "Authentication required.")
    session = auth.resolve_session(db, settings, token)
    if session is None:
        raise api_error(status.HTTP_401_UNAUTHORIZED, "session_expired", "Your session has expired. Sign in again.")
    return session


def get_current_user(session: UserSession = Depends(get_current_session), db: Session = Depends(get_db)) -> User:
    # From here on every query in this request only sees the user's own workspace.
    set_workspace(db, session.user.workspace_id)
    return session.user


def get_active_user(user: User = Depends(get_current_user)) -> User:
    """Authenticated user who is not blocked by a pending password change."""
    if user.must_change_password:
        raise api_error(
            status.HTTP_403_FORBIDDEN,
            "password_change_required",
            "You must change your temporary password before continuing.",
        )
    return user


def get_onboarded_user(user: User = Depends(get_active_user)) -> User:
    """For SOC work modules (Phase 2+): onboarding must be complete."""
    if user.onboarding_completed_at is None:
        raise api_error(status.HTTP_403_FORBIDDEN, "onboarding_required", "Complete onboarding first.")
    return user


def require_permission(permission: Permission) -> Callable[..., User]:
    def checker(
        request: Request,
        user: User = Depends(get_onboarded_user),
        db: Session = Depends(get_db),
    ) -> User:
        if not has_permission(user.role, permission):
            audit.record(
                db,
                action=AuditAction.PERMISSION_DENIED,
                outcome="failure",
                request=request,
                actor=user,
                details={"permission": permission.value, "path": request.url.path},
            )
            db.commit()
            raise api_error(status.HTTP_403_FORBIDDEN, "forbidden", "You do not have permission for this action.")
        return user

    return checker
