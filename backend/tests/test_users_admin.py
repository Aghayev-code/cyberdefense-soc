"""Admin-only user management: list, create, reset password, unlock, deactivate."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.core.time import utcnow
from app.main import app
from app.manage import bootstrap
from app.models import AuditLog, User
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user


@pytest.fixture
def admin_client(client, db):
    make_user(db, username="root.admin", password=NEW_PASSWORD, must_change=False,
              onboarding_completed_at=utcnow(), role="admin")
    assert login(client, username="root.admin", password=NEW_PASSWORD).status_code == 200
    return client


def test_non_admins_cannot_manage_users(analyst_client, lead_client):
    for c in (analyst_client, lead_client):
        assert c.get("/api/users").status_code == 403
        r = c.post("/api/users", json={"username": "x.user", "email": "x@lab.test", "full_name": "X User"})
        assert r.status_code == 403
    assert TestClient(app, headers=CLIENT_HEADERS).get("/api/users").status_code == 401


def test_admin_creates_user_who_must_change_temporary_password(admin_client, db):
    r = admin_client.post("/api/users", json={"username": "N.Huseynova", "email": "N.Huseynova@Lab.test",
                                               "full_name": "Nigar Huseynova", "role": "junior_analyst"})
    assert r.status_code == 201, r.text
    body = r.json()
    temp = body["temporary_password"]
    assert body["user"]["username"] == "n.huseynova" and body["user"]["email"] == "n.huseynova@lab.test"
    assert body["user"]["must_change_password"] and body["user"]["job_title"] == "Junior SOC Analyst"
    created = db.query(User).filter_by(username="n.huseynova").one()
    assert created.mentor_id and temp not in created.password_hash

    # The list never contains a password or hash, and hides the mentor system account.
    listing = admin_client.get("/api/users")
    assert listing.status_code == 200
    text = listing.text
    assert temp not in text and "password_hash" not in text and "argon2" not in text and "m.carter" not in text
    me = next(u for u in listing.json() if u["username"] == "root.admin")
    assert me["is_you"] and me["active_sessions"] == 1

    # The temporary password is never written to the audit trail.
    entry = db.query(AuditLog).filter_by(action="user.create").one()
    assert temp not in str(entry.details) and entry.target_id == created.public_id

    # Duplicates and bad usernames are rejected.
    dup = admin_client.post("/api/users", json={"username": "n.huseynova", "email": "o@lab.test", "full_name": "Other"})
    assert dup.status_code == 409 and dup.json()["detail"]["code"] == "username_taken"
    dup = admin_client.post("/api/users", json={"username": "other", "email": "N.HUSEYNOVA@lab.test", "full_name": "Other"})
    assert dup.status_code == 409 and dup.json()["detail"]["code"] == "email_taken"
    bad = admin_client.post("/api/users", json={"username": "a b", "email": "ab@lab.test", "full_name": "A B"})
    assert bad.status_code == 422
    assert admin_client.post("/api/users", json={"username": "zz.top", "email": "zz@lab.test", "full_name": "Z",
                                                  "role": "superuser"}).status_code == 422

    # The new user can sign in with the temporary password and is forced to change it.
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        r = login(c, username="n.huseynova", password=temp)
        assert r.status_code == 200 and r.json()["must_change_password"] is True
        assert c.get("/api/events").status_code == 403


def test_reset_password_unlock_and_deactivate(admin_client, db):
    target = make_user(db, username="t.user", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        assert login(c, username="t.user", password=NEW_PASSWORD).status_code == 200

        r = admin_client.post(f"/api/users/{target.public_id}/reset-password")
        assert r.status_code == 200
        temp = r.json()["temporary_password"]
        assert r.json()["user"]["must_change_password"] and r.json()["user"]["active_sessions"] == 0
        assert c.get("/api/auth/me").status_code == 401  # old session revoked
        assert login(c, username="t.user", password=NEW_PASSWORD).status_code == 401
        assert login(c, username="t.user", password=temp).status_code == 200
    assert temp not in str(db.query(AuditLog).filter_by(action="user.password_reset").one().details)

    db.refresh(target)
    target.locked_until = utcnow() + timedelta(minutes=10)
    target.failed_login_attempts = 3
    db.commit()
    assert next(u for u in admin_client.get("/api/users").json() if u["username"] == "t.user")["locked"]
    r = admin_client.post(f"/api/users/{target.public_id}/unlock")
    assert r.status_code == 200 and r.json()["locked"] is False and r.json()["failed_login_attempts"] == 0

    r = admin_client.post(f"/api/users/{target.public_id}/deactivate")
    assert r.status_code == 200 and r.json()["is_active"] is False
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        assert login(c, username="t.user", password=temp).status_code == 401
    assert admin_client.post(f"/api/users/{target.public_id}/activate").json()["is_active"] is True

    assert admin_client.post("/api/users/USR-NOPE/unlock").status_code == 404


def test_admin_cannot_reset_or_deactivate_own_account(admin_client, db):
    me = db.query(User).filter_by(username="root.admin").one()
    for action in ("reset-password", "deactivate"):
        r = admin_client.post(f"/api/users/{me.public_id}/{action}")
        assert r.status_code == 409 and r.json()["detail"]["code"] == "own_account"


def test_bootstrap_creates_first_admin_only_from_secret(db, settings, monkeypatch):
    monkeypatch.setattr(settings, "bootstrap_analyst_password", None)
    monkeypatch.setattr(settings, "bootstrap_lead_password", None)
    monkeypatch.setattr(settings, "bootstrap_admin_password", None)
    notes = bootstrap(db)
    assert db.query(User).filter_by(username="admin").count() == 0
    assert any("BOOTSTRAP_ADMIN_PASSWORD is not set" in n for n in notes)

    monkeypatch.setattr(settings, "bootstrap_admin_password", "Root-Console#2026x")
    notes = bootstrap(db)
    admin = db.query(User).filter_by(username="admin").one()
    assert admin.role == "admin" and admin.must_change_password and admin.mentor_id is None
    assert not any("Root-Console" in n for n in notes)


def test_owner_account_is_protected_from_other_admins(admin_client, db):
    owner = make_user(db, username="admin", password=NEW_PASSWORD, must_change=False,
                      onboarding_completed_at=utcnow(), role="admin")
    row = next(u for u in admin_client.get("/api/users").json() if u["username"] == "admin")
    assert row["is_owner"] and not row["is_you"]
    for action, body in (("reset-password", None), ("deactivate", None), ("role", {"role": "junior_analyst"})):
        r = admin_client.post(f"/api/users/{owner.public_id}/{action}", json=body)
        assert r.status_code == 403 and r.json()["detail"]["code"] == "owner_protected", action
    db.refresh(owner)
    assert owner.role == "admin" and owner.is_active
    # The owner can still manage other admins.
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        assert login(c, username="admin", password=NEW_PASSWORD).status_code == 200
        other = db.query(User).filter_by(username="root.admin").one()
        r = c.post(f"/api/users/{other.public_id}/role", json={"role": "senior_analyst"})
        assert r.status_code == 200 and r.json()["role"] == "senior_analyst"


def test_reserved_usernames_cannot_be_registered(admin_client):
    for name in ("admin", "analyst", "lead", "m.carter"):
        r = admin_client.post("/api/users", json={"username": name, "email": f"{name}@x.test", "full_name": "Someone"})
        assert r.status_code == 409, name
