"""Authentication and session lifecycle."""
import logging
from dataclasses import dataclass
from datetime import timedelta

from fastapi import Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    generate_session_token,
    hash_password,
    hash_session_token,
    verify_password,
)
from app.core.time import utcnow
from app.models import User, UserSession
from app.services import audit
from app.services.audit import AuditAction

logger = logging.getLogger("soc.auth")

# Throttle last_seen_at writes to at most once per minute per session.
_LAST_SEEN_RESOLUTION = timedelta(seconds=60)


class AuthenticationError(Exception):
    """Generic failure; the message deliberately does not reveal the cause."""


@dataclass
class LoginResult:
    user: User
    session: UserSession
    token: str


def authenticate(db: Session, settings: Settings, username: str, password: str, request: Request | None) -> LoginResult:
    username = username.strip().lower()
    user = db.scalar(select(User).where(User.username == username))
    now = utcnow()

    def fail(reason: str, target: User | None = None) -> None:
        audit.record(
            db,
            action=AuditAction.LOGIN,
            outcome="failure",
            request=request,
            actor=target,
            actor_username=username,
            details={"reason": reason},
        )
        db.commit()
        logger.warning("Login failed for %r: %s", username, reason)
        raise AuthenticationError()

    if user is None:
        verify_password(password, None)  # timing equalisation
        fail("unknown_user")
    assert user is not None

    if user.is_system_account or not user.is_active:
        verify_password(password, None)
        fail("account_disabled", user)

    if user.locked_until and user.locked_until > now:
        verify_password(password, None)
        fail("account_locked", user)

    if not verify_password(password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
            user.failed_login_attempts = 0
            audit.record(
                db,
                action=AuditAction.LOGIN_LOCKOUT,
                outcome="success",
                request=request,
                actor=user,
                target_type="user",
                target_id=user.public_id,
                details={"locked_minutes": settings.account_lockout_minutes},
            )
        fail("invalid_password", user)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    token, session = _create_session(db, settings, user, request)
    audit.record(
        db,
        action=AuditAction.LOGIN,
        outcome="success",
        request=request,
        actor=user,
        details={"must_change_password": user.must_change_password},
    )
    db.commit()
    return LoginResult(user=user, session=session, token=token)


def _create_session(db: Session, settings: Settings, user: User, request: Request | None) -> tuple[str, UserSession]:
    token = generate_session_token()
    now = utcnow()
    session = UserSession(
        token_hash=hash_session_token(token),
        user_id=user.id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(minutes=settings.session_absolute_ttl_minutes),
        ip_address=audit.client_ip(request),
        user_agent=audit.client_user_agent(request),
    )
    db.add(session)
    db.flush()
    return token, session


def resolve_session(db: Session, settings: Settings, token: str) -> UserSession | None:
    session = db.scalar(select(UserSession).where(UserSession.token_hash == hash_session_token(token)))
    if session is None or session.revoked_at is not None:
        return None
    now = utcnow()
    if session.expires_at <= now:
        return None
    if now - session.last_seen_at > timedelta(minutes=settings.session_idle_timeout_minutes):
        session.revoked_at = now
        session.revoke_reason = "idle_timeout"
        db.commit()
        return None
    user = session.user
    if not user.is_active or user.is_system_account:
        return None
    if now - session.last_seen_at > _LAST_SEEN_RESOLUTION:
        session.last_seen_at = now
        db.commit()
    return session


def revoke_session(db: Session, session: UserSession, reason: str) -> None:
    session.revoked_at = utcnow()
    session.revoke_reason = reason
    db.flush()


def revoke_other_sessions(db: Session, user: User, keep_session_id: str | None, reason: str) -> int:
    stmt = (
        update(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
            UserSession.id != (keep_session_id or ""),
        )
        .values(revoked_at=utcnow(), revoke_reason=reason)
    )
    result = db.execute(stmt)
    return result.rowcount or 0


def active_sessions(db: Session, user: User) -> list[UserSession]:
    now = utcnow()
    stmt = (
        select(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None), UserSession.expires_at > now)
        .order_by(UserSession.created_at.desc())
    )
    return list(db.scalars(stmt))


def change_password(db: Session, user: User, new_password: str, current_session: UserSession, request: Request | None) -> int:
    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    user.password_changed_at = utcnow()
    revoked = revoke_other_sessions(db, user, current_session.id, "password_changed")
    audit.record(
        db,
        action=AuditAction.PASSWORD_CHANGE,
        outcome="success",
        request=request,
        actor=user,
        details={"other_sessions_revoked": revoked},
    )
    db.commit()
    return revoked
