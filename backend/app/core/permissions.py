"""Role and permission foundation.

Roles are intentionally coarse; fine-grained permissions are checked by the API
(`require_permission`). Later phases attach their endpoints to these permissions.
"""
from enum import StrEnum


class Role(StrEnum):
    # Self-registered through open sign-up: junior analyst work without log upload.
    TRAINEE_ANALYST = "trainee_analyst"
    JUNIOR_ANALYST = "junior_analyst"
    SENIOR_ANALYST = "senior_analyst"
    SOC_MANAGER = "soc_manager"
    ADMIN = "admin"


ROLE_LABELS: dict[Role, str] = {
    Role.TRAINEE_ANALYST: "Junior SOC Analyst (Self-registered)",
    Role.JUNIOR_ANALYST: "Junior SOC Analyst (Tier 1)",
    Role.SENIOR_ANALYST: "Senior SOC Analyst (Tier 2)",
    Role.SOC_MANAGER: "SOC Manager",
    Role.ADMIN: "Platform Administrator",
}


class Permission(StrEnum):
    PROFILE_MANAGE_OWN = "profile:manage_own"
    EVENTS_READ = "events:read"
    LOGS_INGEST = "logs:ingest"
    # Deleting ingested logs breaks evidence integrity; restricted to SOC management.
    LOGS_PURGE = "logs:purge"
    ALERTS_READ = "alerts:read"
    ALERTS_TRIAGE = "alerts:triage"
    ALERTS_ASSIGN = "alerts:assign"
    SLA_MANAGE = "sla:manage"
    INVESTIGATIONS_WORK = "investigations:work"
    INVESTIGATIONS_REVIEW = "investigations:review"
    INCIDENTS_MANAGE = "incidents:manage"
    INTEL_MANAGE = "intel:manage"
    CASES_MANAGE = "cases:manage"
    RULES_READ = "rules:read"
    RULES_MANAGE = "rules:manage"
    REPORTS_CREATE = "reports:create"
    SHIFTS_HANDOVER = "shifts:handover"
    TRAINING_ACCESS = "training:access"
    AUDIT_READ = "audit:read"
    USERS_MANAGE = "users:manage"


_JUNIOR = {
    Permission.PROFILE_MANAGE_OWN,
    Permission.EVENTS_READ,
    Permission.LOGS_INGEST,
    Permission.ALERTS_READ,
    Permission.ALERTS_TRIAGE,
    Permission.INVESTIGATIONS_WORK,
    Permission.CASES_MANAGE,
    Permission.RULES_READ,
    Permission.REPORTS_CREATE,
    Permission.SHIFTS_HANDOVER,
    Permission.TRAINING_ACCESS,
}
# Open sign-up accounts: everything a junior does except uploading or generating logs, so strangers
# cannot fill the shared database. An administrator can promote them on the Users page.
_TRAINEE = _JUNIOR - {Permission.LOGS_INGEST}
_SENIOR = _JUNIOR | {
    Permission.ALERTS_ASSIGN,
    Permission.SLA_MANAGE,
    Permission.INVESTIGATIONS_REVIEW,
    Permission.INCIDENTS_MANAGE,
    Permission.INTEL_MANAGE,
    Permission.RULES_MANAGE,
}
_MANAGER = _SENIOR | {Permission.AUDIT_READ, Permission.LOGS_PURGE}

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.TRAINEE_ANALYST: frozenset(_TRAINEE),
    Role.JUNIOR_ANALYST: frozenset(_JUNIOR),
    Role.SENIOR_ANALYST: frozenset(_SENIOR),
    Role.SOC_MANAGER: frozenset(_MANAGER),
    Role.ADMIN: frozenset(Permission),
}


def permissions_for(role: str) -> frozenset[Permission]:
    try:
        return ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()


def has_permission(role: str, permission: Permission) -> bool:
    return permission in permissions_for(role)
