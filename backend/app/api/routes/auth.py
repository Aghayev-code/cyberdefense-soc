import hmac

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import api_error, get_current_session, get_current_user
from app.api.serializers import current_user_payload
from app.core.config import Settings, get_settings
from app.core.permissions import Role
from app.core.ratelimit import LOGIN_FAILURES_PER_IP, PASSWORD_CHANGE_FAILURES, SIGNUP_ATTEMPTS_PER_IP
from app.core.security import hash_password, password_policy_errors, verify_password
from app.core.time import utcnow
from app.db.session import get_db
from app.models import User, UserSession
from app.schemas.auth import (
    ChangePasswordRequest,
    CurrentUser,
    LoginRequest,
    MessageResponse,
    SessionInfo,
    SignupConfig,
    SignupRequest,
)
from app.services.accounts import check_new_account, mentor_for_juniors
from app.services import audit, auth
from app.services.audit import AuditAction

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = (
    "Sign-in failed. Check your username and password. "
    "After repeated failures the account is temporarily locked."
)


def _too_many(db: Session, request: Request, retry_after: int, *, scope: str, actor: User | None = None,
              username: str | None = None) -> HTTPException:
    audit.record(db, action=AuditAction.RATE_LIMITED, outcome="failure", request=request, actor=actor,
                 actor_username=username, details={"scope": scope, "retry_after_seconds": retry_after})
    db.commit()
    return HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                         detail={"code": "too_many_attempts",
                                 "message": f"Too many failed attempts. Try again in {max(1, retry_after // 60 or 1)} minute(s)."},
                         headers={"Retry-After": str(retry_after)})


def _set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=settings.session_absolute_ttl_minutes * 60,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="strict",
        path="/api",
    )


def _clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/api",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="strict",
    )


@router.post("/login", response_model=CurrentUser)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    ip_key = audit.client_ip(request) or "unknown"
    if wait := LOGIN_FAILURES_PER_IP.retry_after(ip_key):
        raise _too_many(db, request, wait, scope="login_ip", username=body.username.strip().lower()[:64])
    try:
        result = auth.authenticate(db, settings, body.username, body.password, request)
    except auth.AuthenticationError:
        LOGIN_FAILURES_PER_IP.hit(ip_key)
        raise api_error(status.HTTP_401_UNAUTHORIZED, "invalid_credentials", GENERIC_LOGIN_ERROR)
    _set_session_cookie(response, settings, result.token)
    return current_user_payload(result.user)


def _signup_code(settings: Settings) -> str | None:
    code = (settings.signup_invite_code or "").strip()
    return code if len(code) >= 8 else None


@router.get("/signup", response_model=SignupConfig)
def signup_config(settings: Settings = Depends(get_settings)):
    return SignupConfig(enabled=_signup_code(settings) is not None)


@router.post("/signup", response_model=CurrentUser, status_code=201)
def signup(
    body: SignupRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    code = _signup_code(settings)
    if code is None:
        raise api_error(status.HTTP_403_FORBIDDEN, "signup_disabled", "Sign-up is not open. Ask the administrator for an account.")
    username = body.username.lower()
    ip_key = audit.client_ip(request) or "unknown"
    if wait := SIGNUP_ATTEMPTS_PER_IP.retry_after(ip_key):
        raise _too_many(db, request, wait, scope="signup_ip", username=username[:64])
    SIGNUP_ATTEMPTS_PER_IP.hit(ip_key)
    if not hmac.compare_digest(body.invite_code.strip().encode(), code.encode()):
        audit.record(db, action=AuditAction.SIGNUP, outcome="failure", request=request, actor_username=username[:64],
                     details={"reason": "invalid_invite_code"})
        db.commit()
        raise api_error(status.HTTP_403_FORBIDDEN, "invalid_invite_code", "The invite code is not valid.")
    email = body.email.lower()
    check_new_account(db, username, email)
    if errors := password_policy_errors(body.password, username=username):
        raise api_error(422, "weak_password", " ".join(errors))
    mentor = mentor_for_juniors(db)
    user = User(
        username=username,
        email=email,
        full_name=body.full_name,
        role=Role.JUNIOR_ANALYST.value,
        password_hash=hash_password(body.password),
        must_change_password=False,
        password_changed_at=utcnow(),
        mentor_id=mentor.id if mentor else None,
    )
    db.add(user)
    db.flush()
    token, _ = auth._create_session(db, settings, user, request)
    user.last_login_at = utcnow()
    audit.record(db, action=AuditAction.SIGNUP, outcome="success", request=request, actor=user,
                 target_type="user", target_id=user.public_id, details={"username": username})
    db.commit()
    _set_session_cookie(response, settings, token)
    return current_user_payload(user)


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    token = request.cookies.get(settings.session_cookie_name)
    if token:
        session = auth.resolve_session(db, settings, token)
        if session is not None:
            auth.revoke_session(db, session, "logout")
            audit.record(db, action=AuditAction.LOGOUT, outcome="success", request=request, actor=session.user)
            db.commit()
    _clear_session_cookie(response, settings)
    return MessageResponse(message="Signed out.")


@router.get("/me", response_model=CurrentUser)
def me(user: User = Depends(get_current_user)):
    return current_user_payload(user)


@router.post("/change-password", response_model=CurrentUser)
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    if wait := PASSWORD_CHANGE_FAILURES.retry_after(user.public_id):
        raise _too_many(db, request, wait, scope="password_change", actor=user)
    if not verify_password(body.current_password, user.password_hash):
        PASSWORD_CHANGE_FAILURES.hit(user.public_id)
        audit.record(
            db,
            action=AuditAction.PASSWORD_CHANGE,
            outcome="failure",
            request=request,
            actor=user,
            details={"reason": "current_password_mismatch"},
        )
        db.commit()
        raise api_error(status.HTTP_400_BAD_REQUEST, "invalid_current_password", "Current password is incorrect.")
    if body.new_password == body.current_password:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "password_reused",
            "The new password must be different from the current password.",
        )
    errors = password_policy_errors(body.new_password, username=user.username)
    if errors:
        raise api_error(status.HTTP_422_UNPROCESSABLE_CONTENT, "password_policy", " ".join(errors))
    auth.change_password(db, user, body.new_password, session, request)
    return current_user_payload(user)


@router.get("/sessions", response_model=list[SessionInfo])
def list_sessions(session: UserSession = Depends(get_current_session), db: Session = Depends(get_db)):
    result = []
    for s in auth.active_sessions(db, session.user):
        info = SessionInfo.model_validate(s)
        info.current = s.id == session.id
        result.append(info)
    return result


@router.post("/sessions/revoke-others", response_model=MessageResponse)
def revoke_other_sessions(
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    count = auth.revoke_other_sessions(db, session.user, session.id, "revoked_by_user")
    audit.record(
        db,
        action=AuditAction.SESSIONS_REVOKED,
        outcome="success",
        request=request,
        actor=session.user,
        details={"count": count},
    )
    db.commit()
    return MessageResponse(message=f"{count} other session(s) signed out.")
