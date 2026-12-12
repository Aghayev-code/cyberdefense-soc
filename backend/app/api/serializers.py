from app.core.permissions import ROLE_LABELS, Role, permissions_for
from app.models import User
from app.schemas.auth import CurrentUser, MentorSummary


def current_user_payload(user: User) -> CurrentUser:
    try:
        role_label = ROLE_LABELS[Role(user.role)]
    except ValueError:
        role_label = user.role
    return CurrentUser(
        public_id=user.public_id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        job_title=user.job_title,
        department=user.department,
        role=user.role,
        role_label=role_label,
        permissions=sorted(p.value for p in permissions_for(user.role)),
        timezone=user.timezone,
        explanation_language=user.explanation_language,
        experience_level=user.experience_level,
        must_change_password=user.must_change_password,
        onboarding_completed=user.onboarding_completed_at is not None,
        onboarding_completed_at=user.onboarding_completed_at,
        lab_policy_acknowledged_at=user.lab_policy_acknowledged_at,
        last_login_at=user.last_login_at,
        password_changed_at=user.password_changed_at,
        created_at=user.created_at,
        mentor=MentorSummary.model_validate(user.mentor) if user.mentor else None,
    )
