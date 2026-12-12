from datetime import timedelta

from sqlalchemy import select

from app.core.time import utcnow
from app.models import AuditLog, User, UserSession
from tests.conftest import NEW_PASSWORD, TEMP_PASSWORD, login, make_user


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["database"] == "ok"


def test_password_is_hashed_with_argon2(db):
    user = make_user(db)
    assert user.password_hash.startswith("$argon2id$")
    assert TEMP_PASSWORD not in user.password_hash


def test_login_success_sets_secure_cookie(client, db):
    make_user(db)
    r = login(client)
    assert r.status_code == 200
    body = r.json()
    assert body["username"] == "j.analyst"
    assert body["must_change_password"] is True
    assert body["mentor"]["full_name"] == "Michael Carter"
    assert "password_hash" not in body
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api" in cookie
    # Only the hash of the token is stored
    token = client.cookies.get("cds_session")
    assert db.scalar(select(UserSession).where(UserSession.token_hash == token)) is None
    assert client.get("/api/auth/me").status_code == 200


def test_login_username_is_case_insensitive(client, db):
    make_user(db)
    assert login(client, username="J.Analyst").status_code == 200


def test_invalid_and_unknown_user_return_same_generic_error(client, db):
    make_user(db)
    bad_pw = login(client, password="wrong-password")
    unknown = login(client, username="nobody")
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json() == unknown.json()
    failures = db.scalars(select(AuditLog).where(AuditLog.action == "auth.login", AuditLog.outcome == "failure")).all()
    assert {f.details["reason"] for f in failures} == {"invalid_password", "unknown_user"}


def test_account_lockout_after_repeated_failures(client, db, settings):
    make_user(db)
    for _ in range(settings.max_failed_login_attempts):
        assert login(client, password="wrong").status_code == 401
    # Correct password is now refused while locked
    assert login(client).status_code == 401
    user = db.scalar(select(User).where(User.username == "j.analyst"))
    db.refresh(user)
    assert user.locked_until is not None
    assert db.scalar(select(AuditLog).where(AuditLog.action == "auth.account_locked")) is not None
    # After the lockout window passes, login works again
    user.locked_until = utcnow() - timedelta(seconds=1)
    db.commit()
    assert login(client).status_code == 200


def test_system_account_cannot_login(client, db):
    make_user(db)  # also creates mentor
    assert login(client, username="m.carter", password="anything").status_code == 401


def test_inactive_user_cannot_login(client, db):
    make_user(db, is_active=False)
    assert login(client).status_code == 401


def test_unauthenticated_requests_rejected(client):
    for path in ("/api/auth/me", "/api/profile", "/api/onboarding", "/api/organization", "/api/profile/activity"):
        r = client.get(path)
        assert r.status_code == 401, path
        assert r.json()["detail"]["code"] == "not_authenticated"


def test_forged_cookie_rejected(client):
    client.cookies.set("cds_session", "forged-token", path="/api")
    r = client.get("/api/auth/me")
    assert r.status_code == 401
    assert r.json()["detail"]["code"] == "session_expired"


def test_csrf_header_required_for_unsafe_methods(client, db):
    make_user(db)
    r = client.post(
        "/api/auth/login",
        json={"username": "j.analyst", "password": TEMP_PASSWORD},
        headers={"X-SOC-Client": ""},
    )
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "csrf_check_failed"


def test_temporary_password_blocks_access_until_changed(client, db):
    make_user(db)
    login(client)
    for path in ("/api/profile", "/api/onboarding"):
        r = client.get(path)
        assert r.status_code == 403
        assert r.json()["detail"]["code"] == "password_change_required"


def test_change_password_validation(client, db):
    make_user(db)
    login(client)
    url = "/api/auth/change-password"
    r = client.post(url, json={"current_password": "wrong", "new_password": NEW_PASSWORD})
    assert r.status_code == 400
    r = client.post(url, json={"current_password": TEMP_PASSWORD, "new_password": TEMP_PASSWORD})
    assert r.json()["detail"]["code"] == "password_reused"
    for weak in ("short1!A", "alllowercase-123!", "ALLUPPERCASE-123!", "NoDigits-here!!", "NoSpecial12345a", "J.analyst-Pass1!"):
        r = client.post(url, json={"current_password": TEMP_PASSWORD, "new_password": weak})
        assert r.status_code == 422, weak
        assert r.json()["detail"]["code"] == "password_policy"


def test_change_password_success_revokes_other_sessions(client, db, SessionTesting):
    from fastapi.testclient import TestClient

    from app.main import app

    make_user(db)
    other = TestClient(app, headers={"X-SOC-Client": "web"})
    assert login(other).status_code == 200
    login(client)
    r = client.post("/api/auth/change-password", json={"current_password": TEMP_PASSWORD, "new_password": NEW_PASSWORD})
    assert r.status_code == 200
    assert r.json()["must_change_password"] is False
    # Current session keeps working; the other one is revoked
    assert client.get("/api/profile").status_code == 200
    assert other.get("/api/auth/me").status_code == 401
    # Old password no longer works; new one does
    client.post("/api/auth/logout")
    assert login(client, password=TEMP_PASSWORD).status_code == 401
    assert login(client, password=NEW_PASSWORD).status_code == 200


def test_logout_revokes_server_side_session(client, db):
    make_user(db)
    login(client)
    token = client.cookies.get("cds_session")
    assert client.post("/api/auth/logout").status_code == 200
    client.cookies.set("cds_session", token, path="/api")  # replay the old cookie
    assert client.get("/api/auth/me").status_code == 401


def test_expired_and_idle_sessions_rejected(client, db):
    make_user(db)
    login(client)
    s = db.scalars(select(UserSession)).one()
    s.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    assert client.get("/api/auth/me").status_code == 401

    login(client)
    s2 = db.scalars(select(UserSession).where(UserSession.id != s.id)).one()
    s2.last_seen_at = utcnow() - timedelta(hours=5)
    db.commit()
    assert client.get("/api/auth/me").status_code == 401
    db.refresh(s2)
    assert s2.revoke_reason == "idle_timeout"


def test_list_and_revoke_sessions(active_client, db):
    from fastapi.testclient import TestClient

    from app.main import app

    other = TestClient(app, headers={"X-SOC-Client": "web"})
    login(other, password=NEW_PASSWORD)
    sessions = active_client.get("/api/auth/sessions").json()
    assert len(sessions) == 2
    assert sum(s["current"] for s in sessions) == 1
    r = active_client.post("/api/auth/sessions/revoke-others")
    assert r.status_code == 200
    assert other.get("/api/auth/me").status_code == 401
    assert len(active_client.get("/api/auth/sessions").json()) == 1


def test_security_headers(client):
    r = client.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
