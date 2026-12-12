from sqlalchemy import select

from app.models import AuditLog, OnboardingStepCompletion, User

STEP = "/api/onboarding/steps/{}/complete"
PROFILE = {
    "full_name": "Aysel Məmmədova",
    "timezone": "Asia/Baku",
    "explanation_language": "az",
    "experience_level": "security_student",
}


def test_profile_read_and_update_persists(active_client, db):
    r = active_client.patch("/api/profile", json={"full_name": "Rəşad  Əliyev", "timezone": "Europe/London"})
    assert r.status_code == 200
    assert r.json()["full_name"] == "Rəşad Əliyev"  # whitespace normalised
    user = db.scalar(select(User).where(User.username == "j.analyst"))
    db.refresh(user)
    assert user.full_name == "Rəşad Əliyev" and user.timezone == "Europe/London"
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "profile.update"))
    assert set(entry.details["changed_fields"]) == {"full_name", "timezone"}
    activity = active_client.get("/api/profile/activity").json()
    assert activity[0]["action"] == "profile.update"


def test_profile_update_validation(active_client):
    cases = [
        {"full_name": "x"},
        {"full_name": "<script>alert(1)</script>"},
        {"timezone": "Mars/Olympus"},
        {"explanation_language": "fr"},
        {"experience_level": "expert"},
        {},
    ]
    for body in cases:
        assert active_client.patch("/api/profile", json=body).status_code == 422, body


def test_profile_cannot_escalate_role_or_change_provisioned_fields(active_client):
    for body in ({"role": "admin"}, {"email": "x@y.z"}, {"job_title": "CISO"}, {"must_change_password": True}):
        r = active_client.patch("/api/profile", json=body)
        assert r.status_code == 422, body
    assert active_client.get("/api/profile").json()["role"] == "junior_analyst"


def test_onboarding_initial_state(active_client):
    state = active_client.get("/api/onboarding").json()
    assert state["completed"] is False
    assert state["next_step"] == "welcome"
    assert [s["key"] for s in state["steps"]] == [
        "welcome", "meet_mentor", "role_responsibilities", "soc_workflow", "lab_policy", "profile_setup"
    ]


def test_onboarding_enforces_order_and_requirements(active_client):
    r = active_client.post(STEP.format("soc_workflow"), json={})
    assert r.status_code == 409
    assert active_client.post(STEP.format("nonexistent"), json={}).status_code == 404
    for key in ("welcome", "meet_mentor", "role_responsibilities", "soc_workflow"):
        assert active_client.post(STEP.format(key), json={}).status_code == 200
    assert active_client.post(STEP.format("lab_policy"), json={}).status_code == 422
    assert active_client.post(STEP.format("lab_policy"), json={"acknowledge_policy": False}).status_code == 422
    assert active_client.post("/api/onboarding/complete").status_code == 409
    assert active_client.post(STEP.format("lab_policy"), json={"acknowledge_policy": True}).status_code == 200
    assert active_client.post(STEP.format("profile_setup"), json={}).status_code == 422
    bad = {**PROFILE, "timezone": "Nowhere/Land"}
    assert active_client.post(STEP.format("profile_setup"), json={"profile": bad}).status_code == 422


def test_onboarding_full_flow_persists(active_client, db):
    for key in ("welcome", "meet_mentor", "role_responsibilities", "soc_workflow"):
        active_client.post(STEP.format(key), json={})
    active_client.post(STEP.format("lab_policy"), json={"acknowledge_policy": True})
    r = active_client.post(STEP.format("profile_setup"), json={"profile": PROFILE})
    assert r.status_code == 200 and r.json()["next_step"] is None
    r = active_client.post("/api/onboarding/complete")
    assert r.status_code == 200 and r.json()["completed"] is True

    user = db.scalar(select(User).where(User.username == "j.analyst"))
    db.refresh(user)
    assert user.onboarding_completed_at is not None
    assert user.lab_policy_acknowledged_at is not None
    assert user.full_name == "Aysel Məmmədova" and user.timezone == "Asia/Baku"
    assert db.scalars(select(OnboardingStepCompletion).where(OnboardingStepCompletion.user_id == user.id)).all().__len__() == 6
    me = active_client.get("/api/auth/me").json()
    assert me["onboarding_completed"] is True
    # Cannot redo onboarding
    assert active_client.post("/api/onboarding/complete").status_code == 409
    assert active_client.post(STEP.format("welcome"), json={}).status_code == 409


def test_repeating_a_step_is_idempotent(active_client, db):
    active_client.post(STEP.format("welcome"), json={})
    assert active_client.post(STEP.format("welcome"), json={}).status_code == 200
    assert len(db.scalars(select(OnboardingStepCompletion)).all()) == 1


def test_organization_exposes_mentor(active_client):
    body = active_client.get("/api/organization").json()
    assert body["company"]["name"] == "CYBERDEFENSE SECURITY"
    assert body["mentor"]["full_name"] == "Michael Carter"
    assert "password_hash" not in body["mentor"]
