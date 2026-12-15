"""User administration (admin only): list, create, reset password, unlock, activate/deactivate.

Temporary passwords are generated server-side, returned exactly once in the response body and
never written to logs or audit records. Every change requires the user to set a new password at
the next sign-in.
"""

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.core.permissions import ROLE_LABELS, Permission, Role
from app.core.security import generate_temporary_password, hash_password
from app.core.time import utcnow
from app.db.session import get_db
from app.models import TEAM_WORKSPACE_ID, User, UserSession
from app.schemas.users import AdminUser, RoleChange, TemporaryPasswordResponse, UserCreate
from app.services import audit
from app.services.audit import AuditAction
from app.services.auth import revoke_other_sessions
from app.services.accounts import check_new_account, is_owner, mentor_for_juniors

router = APIRouter(prefix="/users", tags=["users"])

DEFAULT_TITLES = {
    Role.TRAINEE_ANALYST: "Junior SOC Analyst",
    Role.JUNIOR_ANALYST: "Junior SOC Analyst",
    Role.SENIOR_ANALYST: "Senior SOC Analyst",
    Role.SOC_MANAGER: "SOC Manager",
    Role.ADMIN: "Platform Administrator",
}

admin_only = require_permission(Permission.USERS_MANAGE)


def _session_counts(db: Session, user_ids: list[int]) -> dict[int, int]:
    if not user_ids:
        return {}
    now = utcnow()
    rows = db.execute(
        select(UserSession.user_id, func.count(UserSession.id))
        .where(UserSession.user_id.in_(user_ids), UserSession.revoked_at.is_(None), UserSession.expires_at > now)
        .group_by(UserSession.user_id)
    )
    return {uid: n for uid, n in rows}


def _payload(user: User, me: User, sessions: int) -> AdminUser:
    try:
        role_label = ROLE_LABELS[Role(user.role)]
    except ValueError:
        role_label = user.role
    now = utcnow()
    return AdminUser(
        public_id=user.public_id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        job_title=user.job_title,
        role=user.role,
        role_label=role_label,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        onboarding_completed=user.onboarding_completed_at is not None,
        locked=bool(user.locked_until and user.locked_until > now),
        locked_until=user.locked_until,
        failed_login_attempts=user.failed_login_attempts,
        last_login_at=user.last_login_at,
        password_changed_at=user.password_changed_at,
        created_at=user.created_at,
        active_sessions=sessions,
        is_you=user.id == me.id,
        is_owner=is_owner(user),
        workspace="team" if user.workspace_id == TEAM_WORKSPACE_ID else "personal",
    )


def _one(db: Session, user: User, me: User) -> AdminUser:
    return _payload(user, me, _session_counts(db, [user.id]).get(user.id, 0))


def _target(db: Session, public_id: str) -> User:
    user = db.scalar(select(User).where(User.public_id == public_id, User.is_system_account.is_(False)))
    if user is None:
        raise api_error(404, "user_not_found", "User not found.")
    return user


def _not_self(target: User, me: User, what: str) -> None:
    if target.id == me.id:
        raise api_error(409, "own_account", f"You cannot {what} your own account here. Use your profile instead.")
    if is_owner(target):
        raise api_error(403, "owner_protected", "The platform owner account cannot be changed by other administrators.")


@router.get("", response_model=list[AdminUser])
def list_users(me: User = Depends(admin_only), db: Session = Depends(get_db)):
    users = list(db.scalars(select(User).where(User.is_system_account.is_(False)).order_by(User.created_at, User.id)))
    counts = _session_counts(db, [u.id for u in users])
    return [_payload(u, me, counts.get(u.id, 0)) for u in users]


@router.post("", response_model=TemporaryPasswordResponse, status_code=201)
def create_user(body: UserCreate, request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    username = body.username.lower()
    email = body.email.lower()
    check_new_account(db, username, email)
    role = Role(body.role)
    mentor = mentor_for_juniors(db) if role in (Role.TRAINEE_ANALYST, Role.JUNIOR_ANALYST) else None
    temporary = generate_temporary_password()
    user = User(
        username=username,
        email=email,
        full_name=body.full_name,
        job_title=body.job_title or DEFAULT_TITLES[role],
        role=role.value,
        password_hash=hash_password(temporary),
        must_change_password=True,
        mentor_id=mentor.id if mentor else None,
    )
    db.add(user)
    db.flush()
    audit.record(db, action=AuditAction.USER_CREATE, outcome="success", request=request, actor=me,
                 target_type="user", target_id=user.public_id,
                 details={"username": username, "role": role.value})
    db.commit()
    return TemporaryPasswordResponse(user=_one(db, user, me), temporary_password=temporary)


@router.post("/{public_id}/reset-password", response_model=TemporaryPasswordResponse)
def reset_password(public_id: str, request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = _target(db, public_id)
    _not_self(user, me, "reset the password of")
    temporary = generate_temporary_password()
    user.password_hash = hash_password(temporary)
    user.must_change_password = True
    user.failed_login_attempts = 0
    user.locked_until = None
    revoked = revoke_other_sessions(db, user, None, "password_reset_by_admin")
    audit.record(db, action=AuditAction.USER_PASSWORD_RESET, outcome="success", request=request, actor=me,
                 target_type="user", target_id=user.public_id,
                 details={"username": user.username, "sessions_revoked": revoked})
    db.commit()
    return TemporaryPasswordResponse(user=_one(db, user, me), temporary_password=temporary)


@router.post("/{public_id}/unlock", response_model=AdminUser)
def unlock(public_id: str, request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = _target(db, public_id)
    user.failed_login_attempts = 0
    user.locked_until = None
    audit.record(db, action=AuditAction.USER_UNLOCK, outcome="success", request=request, actor=me,
                 target_type="user", target_id=user.public_id, details={"username": user.username})
    db.commit()
    return _one(db, user, me)


@router.post("/{public_id}/deactivate", response_model=AdminUser)
def deactivate(public_id: str, request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = _target(db, public_id)
    _not_self(user, me, "deactivate")
    user.is_active = False
    revoked = revoke_other_sessions(db, user, None, "account_deactivated")
    audit.record(db, action=AuditAction.USER_DEACTIVATE, outcome="success", request=request, actor=me,
                 target_type="user", target_id=user.public_id,
                 details={"username": user.username, "sessions_revoked": revoked})
    db.commit()
    return _one(db, user, me)


@router.post("/{public_id}/activate", response_model=AdminUser)
def activate(public_id: str, request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = _target(db, public_id)
    user.is_active = True
    audit.record(db, action=AuditAction.USER_ACTIVATE, outcome="success", request=request, actor=me,
                 target_type="user", target_id=user.public_id, details={"username": user.username})
    db.commit()
    return _one(db, user, me)


@router.post("/{public_id}/role", response_model=AdminUser)
def change_role(public_id: str, body: RoleChange, request: Request, me: User = Depends(admin_only),
                db: Session = Depends(get_db)):
    user = _target(db, public_id)
    _not_self(user, me, "change the role of")
    new = Role(body.role)
    old = user.role
    if old != new.value:
        user.role = new.value
        if user.job_title in DEFAULT_TITLES.values():  # keep custom titles, refresh default ones
            user.job_title = DEFAULT_TITLES[new]
        if new in (Role.TRAINEE_ANALYST, Role.JUNIOR_ANALYST) and user.mentor_id is None:
            mentor = mentor_for_juniors(db)
            user.mentor_id = mentor.id if mentor else None
        audit.record(db, action=AuditAction.USER_ROLE_CHANGE, outcome="success", request=request, actor=me,
                     target_type="user", target_id=user.public_id,
                     details={"username": user.username, "from": old, "to": new.value})
        db.commit()
    return _one(db, user, me)
