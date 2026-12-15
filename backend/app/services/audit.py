import ipaddress
from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AuditLog, User


class AuditAction:
    LOGIN = "auth.login"
    LOGIN_LOCKOUT = "auth.account_locked"
    RATE_LIMITED = "auth.rate_limited"
    LOGOUT = "auth.logout"
    SIGNUP = "auth.signup"
    PASSWORD_CHANGE = "auth.password_change"
    SESSIONS_REVOKED = "auth.sessions_revoked"
    PROFILE_UPDATE = "profile.update"
    ONBOARDING_STEP = "onboarding.step_completed"
    ONBOARDING_COMPLETE = "onboarding.completed"
    LAB_POLICY_ACK = "policy.lab_acknowledged"
    PERMISSION_DENIED = "authz.permission_denied"
    LOG_INGEST = "log.ingest"
    LOG_SAMPLE_LOAD = "log.sample_load"
    LOG_GENERATE = "log.generate"
    LOG_PURGE = "log.purge"
    RULE_UPDATE = "rule.update"
    RULE_IMPORT = "rule.import"
    RULE_DELETE = "rule.delete"
    DETECTION_RUN = "detection.run"
    USER_CREATE = "user.create"
    USER_PASSWORD_RESET = "user.password_reset"
    USER_UNLOCK = "user.unlock"
    USER_DEACTIVATE = "user.deactivate"
    USER_ACTIVATE = "user.activate"
    USER_ROLE_CHANGE = "user.role_change"


def client_ip(request: Request | None) -> str | None:
    """Client address for audit records and per-IP rate limits.

    Behind N trusted proxies that append to X-Forwarded-For, the real client is the N-th entry from
    the right. Anything to its left was sent by the client and could be forged, so it is never used.
    If the header is missing or shorter than expected, the TCP peer is used (fails closed: a
    misconfiguration groups clients together rather than letting one client choose its address).
    """
    if request is None:
        return None
    peer = request.client.host if request.client else None
    settings = get_settings()
    if settings.client_ip_header:
        value = (request.headers.get(settings.client_ip_header) or "").strip()
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass  # header missing or malformed: fall through to the next method
    hops = settings.trusted_proxy_hops
    if hops:
        chain = [p.strip() for p in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if p.strip()]
        if len(chain) >= hops:
            candidate = chain[-hops]
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                return peer
    return peer


def client_user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    ua = request.headers.get("user-agent")
    return ua[:255] if ua else None


def record(
    db: Session,
    *,
    action: str,
    outcome: str,
    request: Request | None = None,
    actor: User | None = None,
    actor_username: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        action=action,
        outcome=outcome,
        actor_user_id=actor.id if actor else None,
        actor_username=(actor.username if actor else actor_username),
        target_type=target_type,
        target_id=target_id,
        ip_address=client_ip(request),
        user_agent=client_user_agent(request),
        details=details,
    )
    db.add(entry)
    return entry


def recent_for_user(db: Session, user: User, limit: int = 25) -> list[AuditLog]:
    stmt = (
        select(AuditLog)
        .where(AuditLog.actor_user_id == user.id)
        .order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .limit(limit)
    )
    return list(db.scalars(stmt))
