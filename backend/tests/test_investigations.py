import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.time import utcnow
from app.main import app
from app.models import Alert, Event, EvidenceItem, Investigation, SimulatedActivity, alert_events
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user, upload
from tests.helpers import ingest_generated

LEAKS = ("expected_verdict", "key_points", "escalation_required", "simulation", "mentor_explanation")


def _alert_for(db, pattern: str, rule: str) -> Alert:
    sim = db.scalar(select(SimulatedActivity).where(SimulatedActivity.pattern == pattern))
    return db.scalar(select(Alert).join(alert_events, alert_events.c.alert_id == Alert.id).join(Event, Event.id == alert_events.c.event_id)
                     .where(Event.simulation_id == sim.id, Alert.rule_id == rule))


def _start(client, alert: Alert) -> str:
    r = client.post(f"/api/alerts/{alert.public_id}/investigate")
    assert r.status_code == 200, r.text
    return r.json()["investigation_id"]


def _sim(db, pattern):
    return db.scalar(select(SimulatedActivity).where(SimulatedActivity.pattern == pattern))


def _beyond_event(db, alert: Alert, sim) -> Event:
    in_alert = set(db.scalars(select(alert_events.c.event_id).where(alert_events.c.alert_id == alert.id)))
    return next(e for e in db.scalars(select(Event).where(Event.simulation_id == sim.id).order_by(Event.timestamp)) if e.id not in in_alert)


@pytest.fixture
def ps_case(db):
    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    return _alert_for(db, "encoded_powershell", "CDS-DR-003")


def test_workspace_has_panels_and_no_answer_key(analyst_client, db, ps_case):
    inv = _start(analyst_client, ps_case)
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    for key in ("alert_detail", "timeline", "source_info", "destination_info", "host_info", "playbook", "evidence", "mitre_catalog", "notes"):
        assert key in w
    assert w["playbook"]["key"] == "PB-02-powershell" and w["can_edit"] is True
    assert w["evaluation"] is None and w["submission"] is None and w["verdict"] is None
    raw = json.dumps(w).lower()
    for leak in LEAKS:
        assert leak not in raw, leak
    for point in _sim(db, "encoded_powershell").key_facts["key_points"]:
        assert point.lower() not in raw
    # listing does not reveal results either
    item = analyst_client.get("/api/investigations").json()["items"][0]
    assert item["public_id"] == inv and item["score_total"] is None


def test_strong_true_positive_investigation_flow(analyst_client, db, ps_case):
    sim = _sim(db, "encoded_powershell")
    facts = sim.key_facts
    inv = _start(analyst_client, ps_case)
    alert_events_ids = [e["public_id"] for e in analyst_client.get(f"/api/alerts/{ps_case.public_id}").json()["events"]]
    r = analyst_client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": alert_events_ids[0],
                            "description": "Process creation: PowerShell from WINWORD with encoded command", "related_finding": "Execution"})
    assert r.status_code == 200
    ev = r.json()["evidence"][0]
    assert ev["sha256"] and len(ev["sha256"]) == 64 and ev["custody"][0]["action"] == "collected"
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": alert_events_ids[0], "description": "dup again"}).status_code == 409
    # pivot: correlation on the host finds the follow-up network connections
    corr = analyst_client.get(f"/api/investigations/{inv}/correlation", params={"field": "ip", "value": facts["destination_ip"], "minutes": 240}).json()
    assert corr["total"] >= 1
    beyond = [e for e in corr["events"] if not e["in_alert"] and e["destination_ip"] == facts["destination_ip"]]
    assert beyond
    for e in beyond[:2]:
        analyst_client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": e["public_id"], "description": "Outbound connection to C2 on 8443"})
    r = analyst_client.post(f"/api/investigations/{inv}/evidence/intel", json={"value": facts["destination_ip"], "description": "TI lookup of destination"})
    assert "malicious" in r.json()["evidence"][-1]["content"]
    r = analyst_client.patch(f"/api/investigations/{inv}", json={"notes": "parent WINWORD", "mitre_selected": ["T1059.001"],
                                                                 "checklist": {"pb2-parent": True, "pb2-user": True, "pb2-network": True, "pb2-intel": True}})
    assert r.status_code == 200 and r.json()["checklist"]["pb2-parent"]["done"] is True
    assert analyst_client.patch(f"/api/investigations/{inv}", json={"checklist": {"bogus": True}}).status_code == 422
    assert analyst_client.patch(f"/api/investigations/{inv}", json={"mitre_selected": ["T9999"]}).status_code == 422
    # validation of the submission
    assert analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "true_positive", "justification": "short", "escalate": False}).status_code == 422
    assert analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "true_positive", "justification": "x" * 60, "escalate": True,
                                                                          "escalation_reason": "short"}).status_code == 422
    ev_ids = [e["public_id"] for e in analyst_client.get(f"/api/investigations/{inv}").json()["evidence"]]
    justification = (f"On {facts['host']} user {facts['user']} opened a document and {facts['parent_process']} launched PowerShell with a hidden "
                     f"window and an encoded command (4688, {ev_ids[0]}). Minutes later the host connected to {facts['destination_ip']} on "
                     f"port 8443 ({ev_ids[1]}), which threat intelligence lists as a C2 server ({ev_ids[-1]}). This is malicious execution.")
    r = analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "true_positive", "justification": justification,
                                                                       "escalate": True, "escalation_reason": "Host likely compromised; needs containment by IR."})
    assert r.status_code == 200, r.text
    w = r.json()
    e = w["evaluation"]
    assert e["graded"] and e["expected_verdict"] == "true_positive" and e["escalation_quality"] == "correct"
    assert e["components"]["classification"]["points"] == 40
    assert e["outcome"] == "correct_strong", e
    assert e["total"] >= 85 and e["explanation"]["az"] and e["key_points"]
    assert w["alert_detail"]["status"] == "escalated" and w["alert_detail"]["resolution"] == "true_positive"
    assert w["can_edit"] is False
    # record is frozen
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/observation", json={"content": "late note", "description": "late addition"}).status_code == 409
    assert analyst_client.patch(f"/api/investigations/{inv}", json={"notes": "x"}).status_code == 409
    assert db.scalar(select(Investigation).where(Investigation.public_id == inv)).duration_seconds >= 0


def test_benign_activity_called_malicious_is_incorrect(analyst_client, db):
    ingest_generated(db, patterns=["admin_maintenance"], seed=12)
    alert = _alert_for(db, "admin_maintenance", "CDS-DR-003")
    inv = _start(analyst_client, alert)
    r = analyst_client.post(f"/api/investigations/{inv}/submit", json={
        "verdict": "true_positive", "escalate": True, "escalation_reason": "Bypass flag is suspicious, needs IR review now.",
        "justification": "PowerShell ran with ExecutionPolicy Bypass on a server, this looks like an attack by it.admin."})
    e = r.json()["evaluation"]
    assert e["outcome"] == "incorrect_conclusion" and e["components"]["classification"]["points"] == 0
    assert e["escalation_quality"] == "unnecessary" and e["expected_verdict"] == "benign_positive"
    assert "CHG-2026-1182" in e["explanation"]["en"]


def test_missed_escalation_and_bp_fp_partial_credit(analyst_client, db):
    ingest_generated(db, patterns=["brute_force_compromise", "service_account_lockout"], seed=14)
    bf = _alert_for(db, "brute_force_compromise", "CDS-DR-001")
    inv = _start(analyst_client, bf)
    e = analyst_client.post(f"/api/investigations/{inv}/submit", json={
        "verdict": "true_positive", "escalate": False,
        "justification": "Many failed logons followed by a success from the same source, account looks compromised."}).json()["evaluation"]
    assert e["outcome"] == "incorrect_escalation" and e["escalation_penalty"] == 15
    lock = _alert_for(db, "service_account_lockout", "CDS-DR-006")
    inv2 = _start(analyst_client, lock)
    e2 = analyst_client.post(f"/api/investigations/{inv2}/submit", json={
        "verdict": "benign_positive", "escalate": False,
        "justification": "svc_sql lockouts all come from SRV-APP01 after a password reset; stale credential, no attack."}).json()["evaluation"]
    assert e2["components"]["classification"]["points"] == 20 and e2["outcome"] == "incorrect_conclusion"
    assert e2["components"]["justification"]["entities_mentioned"]


def test_evidence_custody_retract_and_tamper_detection(analyst_client, db, ps_case):
    inv = _start(analyst_client, ps_case)
    r = analyst_client.post(f"/api/investigations/{inv}/evidence/observation", json={
        "content": "The document was opened from the Downloads folder.", "description": "User interview note", "related_finding": "Initial access"})
    evd = r.json()["evidence"][0]["public_id"]
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/{evd}/verify").json()["intact"] is True
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/{evd}/retract", json={"reason": "no"}).status_code == 422
    r = analyst_client.post(f"/api/investigations/{inv}/evidence/{evd}/retract", json={"reason": "Recorded against the wrong host"})
    item = r.json()["evidence"][0]
    assert item["retracted_at"] and [c["action"] for c in item["custody"]] == ["collected", "verified", "retracted"]
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/{evd}/retract", json={"reason": "again please"}).status_code == 409
    # silent alteration is detected
    row = db.scalar(select(EvidenceItem).where(EvidenceItem.public_id == evd))
    row.content = "edited"
    db.commit()
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/{evd}/verify").json()["intact"] is False
    r = analyst_client.post(f"/api/investigations/{inv}/evidence/context", json={"kind": "asset", "key": ps_case.entity_host, "description": "Host record"})
    assert r.status_code == 200 and r.json()["evidence"][-1]["evidence_type"] == "asset_context"
    assert analyst_client.post(f"/api/investigations/{inv}/evidence/context", json={"kind": "identity", "key": "nobody.here", "description": "x x x"}).status_code == 404


def test_access_control_between_analysts_and_review(analyst_client, lead_client, db, ps_case):
    inv = _start(analyst_client, ps_case)
    make_user(db, username="j.other", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    with TestClient(app, headers=CLIENT_HEADERS) as other:
        assert login(other, username="j.other", password=NEW_PASSWORD).status_code == 200
        assert other.get(f"/api/investigations/{inv}").status_code == 404
        assert other.get("/api/investigations").json()["total"] == 0
    assert lead_client.get(f"/api/investigations/{inv}").status_code == 200
    assert lead_client.patch(f"/api/investigations/{inv}", json={"notes": "lead edit"}).status_code == 403
    assert lead_client.get("/api/investigations", params={"scope": "all"}).json()["total"] == 1
    assert lead_client.post(f"/api/investigations/{inv}/review", json={"note": "Good start"}).status_code == 409
    analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "inconclusive", "escalate": True,
                        "escalation_reason": "Need tier 2 to decode and assess the command.", "justification": "Encoded PowerShell, could not determine intent from available logs."})
    r = lead_client.post(f"/api/investigations/{inv}/review", json={"note": "Pivot on the destination IP next time."})
    assert r.status_code == 200 and r.json()["review"]["note"].startswith("Pivot")
    assert analyst_client.post(f"/api/investigations/{inv}/review", json={"note": "self review"}).status_code == 403


def test_ungraded_when_no_answer_key(analyst_client, db):
    line = json.dumps({"TimeCreated": "2026-12-12T08:00:00Z", "EventID": 1102, "Computer": "SRV-DC01", "SubjectUserName": "it.admin",
                       "Channel": "Security", "Provider": "Microsoft-Windows-Eventlog"})
    r = upload(analyst_client, line + "\n", "clear.jsonl", "windows")
    assert r.status_code == 201 and r.json()["alerts_created"] == 1
    alert = db.scalar(select(Alert).where(Alert.rule_id == "CDS-DR-009"))
    inv = _start(analyst_client, alert)
    e = analyst_client.post(f"/api/investigations/{inv}/submit", json={
        "verdict": "inconclusive", "escalate": False, "justification": "Audit log cleared on SRV-DC01 by it.admin; no change record available to me."}).json()["evaluation"]
    assert e["graded"] is False and e["outcome"] == "ungraded" and e["total"] is None


def test_threat_intel_and_playbooks(analyst_client, lead_client, db):
    inds = analyst_client.get("/api/threat-intel/indicators").json()
    assert any(i["value"] == "198.51.100.21" and i["verdict"] == "benign" for i in inds)
    look = analyst_client.get("/api/threat-intel/lookup", params={"value": "203.0.113.66"}).json()
    assert look["type"] == "ip" and look["matches"][0]["verdict"] == "malicious"
    assert "Absence of intelligence" in analyst_client.get("/api/threat-intel/lookup", params={"value": "192.0.2.99"}).json()["summary"]
    body = {"value": "203.0.113.250", "verdict": "suspicious", "confidence": "low", "description": "Seen scanning the VPN portal"}
    assert analyst_client.post("/api/threat-intel/indicators", json=body).status_code == 403
    r = lead_client.post("/api/threat-intel/indicators", json=body)
    assert r.status_code == 201 and r.json()["indicator_type"] == "ip"
    assert lead_client.post("/api/threat-intel/indicators", json=body).status_code == 409
    assert lead_client.post("/api/threat-intel/indicators", json={**body, "value": "not a thing"}).status_code == 422
    r = lead_client.patch(f"/api/threat-intel/indicators/{r.json()['public_id']}", json={"active": False, "reason": "False report"})
    assert r.json()["active"] is False
    pbs = analyst_client.get("/api/playbooks").json()
    assert len(pbs) == 7 and all(p["checks"] and p["escalation_criteria"] and p["outcomes"] for p in pbs)
