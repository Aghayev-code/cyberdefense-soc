"""Management commands.

    python -m app.manage seed-demo [--reset-demo-password]
    python -m app.manage create-user --username j.doe --email j.doe@cyberdefense.lab \
        --full-name "Jane Doe" [--role junior_analyst]
"""
import argparse
import getpass
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.permissions import Role
from app.core.security import (
    UNUSABLE_PASSWORD,
    generate_temporary_password,
    hash_password,
    password_policy_errors,
)
from app.db.session import SessionLocal
from app.models import User
from app.services.organization import MENTOR_PROFILE, MENTOR_USERNAME

DEMO_USERNAME = "demo.analyst"
LEAD_USERNAME = "demo.lead"


def ensure_mentor(db: Session) -> User:
    mentor = db.scalar(select(User).where(User.username == MENTOR_USERNAME))
    if mentor is None:
        mentor = User(
            username=MENTOR_USERNAME,
            email=MENTOR_PROFILE["email"],
            full_name=MENTOR_PROFILE["full_name"],
            job_title=MENTOR_PROFILE["job_title"],
            role=Role.SENIOR_ANALYST.value,
            password_hash=UNUSABLE_PASSWORD,
            is_system_account=True,
            explanation_language="en",
        )
        db.add(mentor)
        db.flush()
    return mentor


def seed_demo(db: Session, *, reset_password: bool = False, password: str | None = None) -> tuple[User, str | None]:
    """Create the mentor persona and the demo analyst. Returns (user, temp_password or None)."""
    settings = get_settings()
    if settings.is_production:
        raise RuntimeError("Refusing to create the demo account when APP_ENV=production.")

    mentor = ensure_mentor(db)
    user = db.scalar(select(User).where(User.username == DEMO_USERNAME))
    temp_password: str | None = None

    if user is None or reset_password:
        temp_password = password or settings.demo_initial_password or generate_temporary_password()
        errors = password_policy_errors(temp_password)
        if errors:
            raise ValueError("DEMO_INITIAL_PASSWORD violates the password policy: " + " ".join(errors))

    if user is None:
        user = User(
            username=DEMO_USERNAME,
            email="demo.analyst@cyberdefense.lab",
            full_name="Demo Analyst",
            job_title="Junior SOC Analyst",
            role=Role.JUNIOR_ANALYST.value,
            password_hash=hash_password(temp_password),
            must_change_password=True,
            mentor_id=mentor.id,
        )
        db.add(user)
    elif reset_password:
        user.password_hash = hash_password(temp_password)
        user.must_change_password = True
        user.failed_login_attempts = 0
        user.locked_until = None
    db.commit()
    return user, temp_password


def seed_demo_lead(db: Session, *, reset_password: bool = False, password: str | None = None) -> tuple[User, str | None]:
    """Senior analyst / shift lead demo account: tunes rules, assigns alerts, reviews escalations."""
    settings = get_settings()
    if settings.is_production:
        raise RuntimeError("Refusing to create demo accounts when APP_ENV=production.")
    user = db.scalar(select(User).where(User.username == LEAD_USERNAME))
    temp: str | None = None
    if user is None or reset_password:
        temp = password or settings.demo_lead_initial_password or generate_temporary_password()
        errors = password_policy_errors(temp)
        if errors:
            raise ValueError("DEMO_LEAD_INITIAL_PASSWORD violates the password policy: " + " ".join(errors))
    if user is None:
        user = User(username=LEAD_USERNAME, email="demo.lead@cyberdefense.lab", full_name="Demo Shift Lead",
                    job_title="Senior SOC Analyst (Shift Lead)", role=Role.SENIOR_ANALYST.value,
                    password_hash=hash_password(temp), must_change_password=True)
        db.add(user)
    elif reset_password:
        user.password_hash = hash_password(temp)
        user.must_change_password = True
        user.failed_login_attempts = 0
        user.locked_until = None
    db.commit()
    return user, temp


def _cmd_seed_demo(args) -> int:
    from app.detection.engine import sync_native_rules

    with SessionLocal() as db:
        try:
            user, temp = seed_demo(db, reset_password=args.reset_demo_password)
            lead, lead_temp = seed_demo_lead(db, reset_password=args.reset_demo_password)
        except (RuntimeError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        added = sync_native_rules(db)
        from app.services.alerts import sync_directory

        sync_directory(db)
        from app.investigation.intel import sync_intel

        sync_intel(db)
        db.commit()
    print("Mentor persona: Michael Carter (system account, cannot sign in)")
    for account, password, role in ((user, temp, "Junior SOC Analyst"), (lead, lead_temp, "Senior SOC Analyst / Shift Lead")):
        if password:
            print(f"Demo account ready -> username: {account.username} ({role})")
            print(f"Temporary password: {password}")
        else:
            print(f"Demo account '{account.username}' already exists (use --reset-demo-password to reset).")
    print("Temporary passwords must be changed at first sign-in. Do not reuse them anywhere.")
    print(f"Detection rules: {added} native rule(s) installed")
    return 0


def _cmd_create_user(args) -> int:
    username = args.username.strip().lower()
    password = getpass.getpass("Temporary password: ")
    errors = password_policy_errors(password, username=username)
    if errors:
        print("ERROR: " + " ".join(errors), file=sys.stderr)
        return 1
    with SessionLocal() as db:
        if db.scalar(select(User).where((User.username == username) | (User.email == args.email))):
            print("ERROR: username or email already exists", file=sys.stderr)
            return 1
        mentor = ensure_mentor(db)
        db.add(
            User(
                username=username,
                email=args.email,
                full_name=args.full_name,
                role=args.role,
                password_hash=hash_password(password),
                must_change_password=True,
                mentor_id=mentor.id if args.role == Role.JUNIOR_ANALYST.value else None,
            )
        )
        db.commit()
    print(f"User '{username}' created; password change required at first sign-in.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    p_seed = sub.add_parser("seed-demo", help="Create mentor persona and demo analyst account")
    p_seed.add_argument("--reset-demo-password", action="store_true")
    p_seed.set_defaults(func=_cmd_seed_demo)
    p_user = sub.add_parser("create-user", help="Provision an analyst account")
    p_user.add_argument("--username", required=True)
    p_user.add_argument("--email", required=True)
    p_user.add_argument("--full-name", required=True)
    p_user.add_argument("--role", choices=[r.value for r in Role], default=Role.JUNIOR_ANALYST.value)
    p_user.set_defaults(func=_cmd_create_user)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
