"""Invite-code sign-up: disabled by default, code required, always a junior analyst."""
import pytest

from app.manage import ensure_mentor
from app.models import AuditLog, User
from tests.conftest import NEW_PASSWORD

CODE = "Lab-Invite-2026"
BODY = {"invite_code": CODE, "username": "S.Mammadli", "email": "s.mammadli@lab.test",
        "full_name": "Samir Mammadli", "password": NEW_PASSWORD}


@pytest.fixture
def open_signup(settings, monkeypatch):
    monkeypatch.setattr(settings, "signup_invite_code", CODE)


def test_signup_is_disabled_without_an_invite_code(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "signup_invite_code", None)
    assert client.get("/api/auth/signup").json() == {"enabled": False}
    r = client.post("/api/auth/signup", json=BODY)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "signup_disabled"
    monkeypatch.setattr(settings, "signup_invite_code", "short")  # too short to be safe -> still disabled
    assert client.get("/api/auth/signup").json() == {"enabled": False}


def test_signup_requires_the_code_and_creates_a_signed_in_junior(client, db, open_signup):
    ensure_mentor(db)
    db.commit()
    assert client.get("/api/auth/signup").json() == {"enabled": True}
    bad = client.post("/api/auth/signup", json={**BODY, "invite_code": "wrong-code-123"})
    assert bad.status_code == 403 and bad.json()["detail"]["code"] == "invalid_invite_code"
    assert db.query(User).filter_by(username="s.mammadli").count() == 0
    # Clients cannot pick their own role.
    assert client.post("/api/auth/signup", json={**BODY, "role": "admin"}).status_code == 422

    r = client.post("/api/auth/signup", json=BODY)
    assert r.status_code == 201, r.text
    me = r.json()
    assert me["username"] == "s.mammadli" and me["role"] == "junior_analyst"
    assert not me["must_change_password"] and not me["onboarding_completed"]
    assert "users:manage" not in me["permissions"] and me["mentor"]
    assert client.get("/api/auth/me").json()["username"] == "s.mammadli"  # session cookie set

    stored = db.query(User).filter_by(username="s.mammadli").one()
    assert NEW_PASSWORD not in stored.password_hash
    for entry in db.query(AuditLog).filter_by(action="auth.signup").all():
        assert NEW_PASSWORD not in str(entry.details) and CODE not in str(entry.details)

    dup = client.post("/api/auth/signup", json={**BODY, "email": "other@lab.test"})
    assert dup.status_code == 409 and dup.json()["detail"]["code"] == "username_taken"
    weak = client.post("/api/auth/signup", json={**BODY, "username": "weak.user", "email": "w@lab.test", "password": "short"})
    assert weak.status_code == 422 and weak.json()["detail"]["code"] == "weak_password"


def test_signup_attempts_are_rate_limited_per_ip(client, open_signup):
    for i in range(10):
        client.post("/api/auth/signup", json={**BODY, "invite_code": f"guess-{i:06d}"})
    r = client.post("/api/auth/signup", json=BODY)
    assert r.status_code == 429
