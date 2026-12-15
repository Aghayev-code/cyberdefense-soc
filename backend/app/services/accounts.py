"""Shared checks for creating accounts (admin Users page and open sign-up)."""
import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import api_error
from app.models import User
from app.services.organization import MENTOR_USERNAME

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
# The platform owner: the first administrator created by the production bootstrap. Other admins can
# never demote, deactivate or reset this account, so handing out admin rights cannot lock the owner out.
OWNER_USERNAME = "admin"
# Names the bootstrap and the mentor persona use; nobody may register them (e.g. before the bootstrap runs).
RESERVED_USERNAMES = frozenset({MENTOR_USERNAME, OWNER_USERNAME, "analyst", "lead"})


def is_owner(user: User) -> bool:
    return user.username == OWNER_USERNAME and not user.is_system_account


def check_new_account(db: Session, username: str, email: str) -> None:
    """Raise a 409/422 API error when the (already lower-cased) username or email cannot be used."""
    if not USERNAME_RE.match(username):
        raise api_error(422, "invalid_username",
                        "Username must be 3-64 characters: lower-case letters, digits, dot, dash or underscore.")
    if username in RESERVED_USERNAMES:
        raise api_error(409, "username_taken", "That username is already in use.")
    if db.scalar(select(User.id).where(User.username == username)):
        raise api_error(409, "username_taken", "That username is already in use.")
    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise api_error(409, "email_taken", "That email address is already in use.")


def mentor_for_juniors(db: Session) -> User | None:
    return db.scalar(select(User).where(User.username == MENTOR_USERNAME))
