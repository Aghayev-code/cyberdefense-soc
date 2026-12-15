"""Open sign-up: anyone can register as a trainee analyst (no log upload); admins can promote."""
from app.core.time import utcnow
from app.manage import ensure_mentor
from app.models import AuditLog, User
from tests.conftest import NEW_PASSWORD, login, make_user

BODY = {"username": "S.Mammadli", "email": "s.mammadli@lab.test", "full_name": "Samir Mammadli", "password": NEW_PASSWORD}


def test_signup_can_be_closed(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "signup_enabled", False)
    assert client.get("/api/auth/signup").json() == {"enabled": False}
    r = client.post("/api/auth/signup", json=BODY)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "signup_disabled"


def test_open_signup_creates_a_signed_in_trainee_without_log_upload(client, db):
    ensure_mentor(db)
    db.commit()
    assert client.get("/api/auth/signup").json() == {"enabled": True}
    # Clients cannot pick their own role or smuggle extra fields.
    assert client.post("/api/auth/signup", json={**BODY, "role": "admin"}).status_code == 422

    r = client.post("/api/auth/signup", json=BODY)
    assert r.status_code == 201, r.text
    me = r.json()
    assert me["username"] == "s.mammadli" and me["role"] == "trainee_analyst" and me["job_title"] == "Junior SOC Analyst"
    assert not me["must_change_password"] and not me["onboarding_completed"] and me["mentor"]
    assert "logs:ingest" not in me["permissions"] and "users:manage" not in me["permissions"]
    assert {"events:read", "alerts:triage", "investigations:work", "training:access"} <= set(me["permissions"])
    assert client.get("/api/auth/me").json()["username"] == "s.mammadli"  # session cookie set

    stored = db.query(User).filter_by(username="s.mammadli").one()
    assert NEW_PASSWORD not in stored.password_hash
    for entry in db.query(AuditLog).filter_by(action="auth.signup").all():
        assert NEW_PASSWORD not in str(entry.details)

    # After onboarding the trainee can work but cannot upload logs.
    stored.onboarding_completed_at = utcnow()
    db.commit()
    assert client.get("/api/events").status_code == 200
    up = client.post("/api/ingestion/upload", files={"file": ("a.log", b"x")}, data={"category": "linux_auth"})
    assert up.status_code == 403

    dup = client.post("/api/auth/signup", json={**BODY, "email": "other@lab.test"})
    assert dup.status_code == 409 and dup.json()["detail"]["code"] == "username_taken"
    weak = client.post("/api/auth/signup", json={**BODY, "username": "weak.user", "email": "w@lab.test", "password": "short"})
    assert weak.status_code == 422 and weak.json()["detail"]["code"] == "weak_password"


def test_signup_attempts_are_rate_limited_per_ip(client):
    for i in range(10):
        client.post("/api/auth/signup", json={**BODY, "username": f"bot{i:03d}", "email": f"b{i}@lab.test", "password": "x"})
    r = client.post("/api/auth/signup", json=BODY)
    assert r.status_code == 429


def test_admin_promotes_a_trainee_to_junior(client, db):
    make_user(db, username="root.admin", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow(), role="admin")
    trainee = make_user(db, username="t.rainee", password=NEW_PASSWORD, must_change=False, role="trainee_analyst",
                        job_title="Junior SOC Analyst")
    assert login(client, username="root.admin", password=NEW_PASSWORD).status_code == 200
    r = client.post(f"/api/users/{trainee.public_id}/role", json={"role": "junior_analyst"})
    assert r.status_code == 200 and r.json()["role"] == "junior_analyst"
    entry = db.query(AuditLog).filter_by(action="user.role_change").one()
    assert entry.details["from"] == "trainee_analyst" and entry.details["to"] == "junior_analyst"
    assert client.post(f"/api/users/{trainee.public_id}/role", json={"role": "root"}).status_code == 422
    me = db.query(User).filter_by(username="root.admin").one()
    assert client.post(f"/api/users/{me.public_id}/role", json={"role": "junior_analyst"}).status_code == 409
