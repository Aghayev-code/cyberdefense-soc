from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog, User


class AuditAction:
    LOGIN = "auth.login"
    LOGIN_LOCKOUT = "auth.account_locked"
    RATE_LIMITED = "auth.rate_limited"
    LOGOUT = "auth.logout"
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


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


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
