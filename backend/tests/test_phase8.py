"""Phase 8: integration and security checks across the whole API."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models import SimulatedActivity
from app.services.scenarios import MAX_STARTS_PER_HOUR
from app.simulation.scenarios import SCENARIOS
from tests.test_phase6 import _other_junior

# Strings that would reveal ground truth if they appeared in a response before submission.
HIDDEN_KEYS = ("expected_verdict", "escalation_required", "key_facts", "simulation_id", "key_points", "mentor_feedback",
               "expected_timeline", "expected_evidence", "common_mistakes")


def _assert_no_spoilers(text: str, extra: tuple[str, ...]) -> None:
    for needle in HIDDEN_KEYS + extra:
        assert needle not in text, f"{needle!r} leaked"


def test_no_api_response_reveals_the_answer_before_submission(analyst_client, db):
    run = analyst_client.post("/api/scenarios/SCN-06/start").json()["run"]
    inv, alert_id = run["investigation_id"], run["alert_id"]
    facts = db.scalar(select(SimulatedActivity).where(SimulatedActivity.scenario_key == "SCN-06")).key_facts
    secrets = ("privileged_misuse", *facts["key_points"], *SCENARIOS[5].answer.timeline)

    alert = analyst_client.get(f"/api/alerts/{alert_id}").json()
    event_id = alert["events"][0]["public_id"]
    user = alert["entity_user"] or facts["actor"]
    urls = [
        "/api/dashboard", "/api/alerts", "/api/alerts/summary", f"/api/alerts/{alert_id}", "/api/events", "/api/events/facets",
        f"/api/events/{event_id}", "/api/investigations", f"/api/investigations/{inv}",
        f"/api/investigations/{inv}/correlation?field=username&value={user}", f"/api/investigations/{inv}/intel?value={user}",
        "/api/scenarios", "/api/scenarios/SCN-06", "/api/mitre/techniques", "/api/playbooks", "/api/incidents",
        "/api/performance/me", "/api/learning/topics", "/api/profile/activity", "/api/ingestion/batches",
    ]
    for url in urls:
        r = analyst_client.get(url)
        assert r.status_code == 200, (url, r.status_code, r.text[:200])
        _assert_no_spoilers(r.text, secrets)
    # after submission the scenario debrief carries the answer
    analyst_client.post(f"/api/investigations/{inv}/submit", json={
        "verdict": "true_positive", "justification": "Non-admin account created a new admin account and cleared the log.",
        "escalate": True, "escalation_reason": "Unauthorized privileged change followed by log clearing."})
    assert "expected_verdict" in analyst_client.get("/api/scenarios/SCN-06").text


def test_scenario_runs_are_private_and_rate_limited(analyst_client, db):
    run = analyst_client.post("/api/scenarios/SCN-07/start").json()["run"]
    other = _other_junior(db)
    try:
        assert other.get("/api/scenarios/SCN-07").json()["runs"] == []
        r = other.post(f"/api/investigations/{run['investigation_id']}/evidence/observation",
                       json={"description": "not mine", "observation": "trying to write into another analyst's work"})
        assert r.status_code in (403, 422)
        assert other.post(f"/api/investigations/{run['investigation_id']}/submit", json={
            "verdict": "false_positive", "justification": "x" * 60, "escalate": False}).status_code in (403, 404)
    finally:
        other.__exit__(None, None, None)
    for s in SCENARIOS[:MAX_STARTS_PER_HOUR]:
        if s.key != "SCN-07":
            analyst_client.post(f"/api/scenarios/{s.key}/start")
    r = analyst_client.post(f"/api/scenarios/{SCENARIOS[-1].key}/start")
    assert r.status_code == 429 and r.json()["detail"]["code"] == "too_many_runs"


@pytest.mark.parametrize("method,url,body", [
    ("get", "/api/scenarios", None), ("post", "/api/scenarios/SCN-01/start", None), ("get", "/api/learning/topics", None),
    ("post", "/api/learning/topics/siem/check", {"answers": {}}), ("get", "/api/detection/lab/datasets", None),
    ("post", "/api/learning/topics/siem/written/w1", {"answer": "bir iki üç dörd"}),
    ("post", "/api/detection/lab/run", {"rule_id": "CDS-DR-001", "dataset": "LAB-DS-01"}), ("get", "/api/performance/me", None),
])
def test_phase7_endpoints_require_a_session_and_the_csrf_header(client, method, url, body):
    r = getattr(client, method)(url, **({"json": body} if body is not None else {}))
    assert r.status_code == 401
    if method == "post":
        with TestClient(app) as bare:  # no X-SOC-Client header
            assert bare.post(url, json=body).status_code == 403


def test_learning_check_rejects_unknown_questions_and_topics(analyst_client):
    assert analyst_client.post("/api/learning/topics/nope/check", json={"answers": {"q1": 0}}).status_code == 404
    r = analyst_client.post("/api/learning/topics/siem/check", json={"answers": {"q1": 0, "q2": 0, "q3": 0, "q4": 1, "q5": 0, "q9": 1}})
    assert r.status_code == 422
    assert analyst_client.post("/api/learning/topics/siem/check", json={"answers": {"q1": 0}, "extra": 1}).status_code == 422


def test_lab_rejects_out_of_range_overrides(analyst_client):
    analyst_client.get("/api/detection/lab/datasets")
    for body in ({"timeframe_seconds": 10}, {"timeframe_seconds": 999_999}, {"threshold": -1}):
        r = analyst_client.post("/api/detection/lab/run", json={"rule_id": "CDS-DR-002", "dataset": "LAB-DS-03", **body})
        assert r.status_code == 422
    assert analyst_client.post("/api/detection/lab/run", json={"rule_id": "NOPE-1", "dataset": "LAB-DS-03"}).status_code == 404
