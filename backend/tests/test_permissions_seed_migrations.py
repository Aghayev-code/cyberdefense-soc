from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from app.api.deps import require_permission
from app.core.permissions import Permission, Role, has_permission, permissions_for
from app.core.security import password_policy_errors, verify_password
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.manage import DEMO_USERNAME, seed_demo
from app.models import AuditLog, User
from tests.conftest import NEW_PASSWORD, login, make_user

BACKEND = Path(__file__).resolve().parents[1]


def test_role_hierarchy():
    junior, senior = permissions_for("junior_analyst"), permissions_for("senior_analyst")
    manager, admin = permissions_for("soc_manager"), permissions_for("admin")
    assert junior < senior < manager < admin
    assert not has_permission(Role.JUNIOR_ANALYST, Permission.RULES_MANAGE)
    assert has_permission(Role.SENIOR_ANALYST, Permission.RULES_MANAGE)
    assert has_permission(Role.ADMIN, Permission.USERS_MANAGE)
    assert permissions_for("unknown-role") == frozenset()


def test_require_permission_dependency(client, db):
    """Endpoints of later phases will be guarded like this one."""

    @app.get("/api/_test/rules-manage")
    def _guarded(user: User = Depends(require_permission(Permission.RULES_MANAGE))):
        return {"ok": True}

    try:
        from app.core.time import utcnow

        make_user(db, password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
        login(client, password=NEW_PASSWORD)
        r = client.get("/api/_test/rules-manage")
        assert r.status_code == 403 and r.json()["detail"]["code"] == "forbidden"
        assert db.scalar(select(AuditLog).where(AuditLog.action == "authz.permission_denied")) is not None
        user = db.scalar(select(User).where(User.username == "j.analyst"))
        user.role = Role.SENIOR_ANALYST.value
        db.commit()
        assert client.get("/api/_test/rules-manage").status_code == 200
    finally:
        app.router.routes[:] = [r for r in app.router.routes if getattr(r, "path", "") != "/api/_test/rules-manage"]


def test_work_modules_require_onboarding(client, db):
    @app.get("/api/_test/work")
    def _guarded(user: User = Depends(require_permission(Permission.ALERTS_READ))):
        return {"ok": True}

    try:
        make_user(db, password=NEW_PASSWORD, must_change=False)
        login(client, password=NEW_PASSWORD)
        r = client.get("/api/_test/work")
        assert r.status_code == 403 and r.json()["detail"]["code"] == "onboarding_required"
    finally:
        app.router.routes[:] = [r for r in app.router.routes if getattr(r, "path", "") != "/api/_test/work"]


def test_seed_demo_creates_temp_password_account(db):
    user, temp = seed_demo(db, password="Seed-Demo-Pass1!")
    assert user.username == DEMO_USERNAME and user.must_change_password is True
    assert verify_password("Seed-Demo-Pass1!", user.password_hash)
    assert user.mentor.full_name == "Michael Carter"
    # Idempotent: second run does not reset the password
    _, temp2 = seed_demo(db)
    assert temp2 is None


def test_seed_demo_generated_password_meets_policy(db):
    _, temp = seed_demo(db)
    assert temp and password_policy_errors(temp) == []


def test_seed_demo_refused_in_production(db, monkeypatch):
    from app.core import config

    monkeypatch.setattr(config.Settings, "is_production", property(lambda self: True))
    with pytest.raises(RuntimeError):
        seed_demo(db)


def test_production_requires_secure_cookie():
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(app_env="production", session_cookie_secure=False)


def test_migrations_match_models(tmp_path):
    url = f"sqlite:///{tmp_path / 'migrated.db'}"
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    tables = set(inspect(create_engine(url)).get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables)
