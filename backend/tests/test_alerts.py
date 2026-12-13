from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.time import utcnow
from app.models import Alert, AlertActivity, AuditLog, Investigation, SlaPolicy, User
from app.services import alerts as svc
from tests.helpers import ingest_generated


def _alert(db, **kw) -> Alert:
    svc.sync_directory(db)
    now = utcnow()
    a = Alert(title=kw.pop("title", "Test alert"), severity=kw.pop("severity", "medium"), confidence=kw.pop("confidence", "medium"),
              rule_id="CDS-DR-TEST", first_event_at=now - timedelta(minutes=5), created_at=kw.pop("created_at", now), **kw)
    db.add(a)
    db.flush()
    svc.apply_triage(db, a, a.created_at)
    db.commit()
    return a


# ---------------------------------------------------------------- priority model

def test_priority_high_end_is_p1_with_explained_factors(db):
    a = _alert(db, severity="critical", confidence="high", entity_host="SRV-DC01", entity_user="it.admin",
               entity_src_ip="203.0.113.5", mitre=["T1041"])
    f = {x["factor"]: x for x in a.priority_factors}
    assert set(f) == {"severity", "confidence", "asset", "context", "impact"}
    assert f["severity"]["points"] == 40 and f["confidence"]["points"] == 15 and f["asset"]["points"] == 25
    assert f["context"]["points"] == 15 and "privileged" in f["context"]["explanation"]
    assert f["impact"]["points"] == 10 and "exfiltration" in f["impact"]["explanation"]
    assert a.priority_score == 100 and a.priority == "P1"


def test_priority_low_end_is_p4(db):
    a = _alert(db, severity="low", confidence="low", entity_host="WS-003", entity_user="j.smith", mitre=["T1595"])
    assert a.priority == "P4" and a.priority_score == 10 + 5 + 5 + 0 + 2


def test_unknown_asset_and_related_alerts_raise_context(db):
    first = _alert(db, severity="medium", entity_host="LAPTOP-X", entity_user="nobody")
    assert {x["factor"]: x["points"] for x in first.priority_factors}["asset"] == svc.UNKNOWN_ASSET_POINTS
    second = _alert(db, severity="medium", entity_host="LAPTOP-X", entity_user="nobody")
    ctx = {x["factor"]: x for x in second.priority_factors}["context"]
    assert ctx["points"] == 5 and "1 other open alert" in ctx["explanation"]


# ---------------------------------------------------------------- SLA

def test_sla_deadlines_and_states(db):
    a = _alert(db, severity="critical", confidence="high", entity_host="SRV-DC01", mitre=["T1041"])
    assert a.priority == "P1"
    assert a.ack_due_at - a.created_at == timedelta(minutes=15)
    assert a.sla_due_at - a.created_at == timedelta(minutes=240)
    t = a.created_at
    assert svc.sla_state(a, t + timedelta(minutes=10)) | {} == svc.sla_state(a, t + timedelta(minutes=10))
    s = svc.sla_state(a, t + timedelta(minutes=10))
    assert s["status"] == "on_track" and s["ack_status"] == "pending"
    s = svc.sla_state(a, t + timedelta(minutes=20))
    assert s["ack_status"] == "breached" and "Not acknowledged within SLA" in svc.needs_attention(a, s)
    assert svc.sla_state(a, t + timedelta(minutes=200))["status"] == "at_risk"
    assert svc.sla_state(a, t + timedelta(minutes=241))["status"] == "breached"
    # escalation stops the response clock
    a.status, a.acknowledged_at, a.escalated_at = "escalated", t + timedelta(minutes=5), t + timedelta(minutes=60)
    s = svc.sla_state(a, t + timedelta(days=2))
    assert s["status"] == "met" and s["ack_status"] == "met" and svc.needs_attention(a, s) == []


def test_generated_alerts_get_priority_sla_and_creation_activity(db):
    ingest_generated(db, patterns=["privileged_misuse", "web_attack"], seed=4)
    alerts = list(db.scalars(select(Alert)))
    assert alerts
    for a in alerts:
        assert a.priority in svc.PRIORITIES and a.sla_due_at and a.ack_due_at
        assert sum(f["points"] for f in a.priority_factors) >= a.priority_score
        assert db.scalar(select(AlertActivity).where(AlertActivity.alert_id == a.id, AlertActivity.action == "created"))
    # privileged misuse touches a privileged group and a log clear: never the lowest priority
    assert min(a.priority for a in alerts if a.rule_id in ("CDS-DR-004", "CDS-DR-009")) in ("P1", "P2")


# ---------------------------------------------------------------- API

@pytest.fixture
def queue(db):
    ingest_generated(db, patterns=["password_spray", "web_attack", "encoded_powershell"], seed=8)
    return [a.public_id for a in db.scalars(select(Alert).order_by(Alert.id))]


def test_queue_listing_filters_and_summary(analyst_client, queue):
    body = analyst_client.get("/api/alerts").json()
    assert body["total"] == len(queue)
    item = body["items"][0]
    for k in ("priority", "sla", "attention", "assigned_to", "rule_title", "investigation_id"):
        assert k in item
    prios = [i["priority"] for i in body["items"]]
    assert prios == sorted(prios)
    assert analyst_client.get("/api/alerts", params={"assigned": "me"}).json()["total"] == 0
    assert analyst_client.get("/api/alerts", params={"assigned": "unassigned"}).json()["total"] == len(queue)
    p = item["priority"]
    assert all(i["priority"] == p for i in analyst_client.get("/api/alerts", params={"priority": p}).json()["items"])
    s = analyst_client.get("/api/alerts/summary").json()
    assert s["open"] == len(queue) and s["unassigned"] == len(queue) and s["by_status"]["new"] == len(queue)
    assert analyst_client.get("/api/alerts", params={"view": "closed"}).json()["total"] == 0


def test_detail_has_context_and_hides_ground_truth(analyst_client, queue):
    d = analyst_client.get(f"/api/alerts/{queue[0]}").json()
    assert d["events"] and d["events_total"] >= len(d["events"])
    assert d["rule"]["rule_id"] and d["priority_factors"] and d["activity"][0]["action"] == "created"
    raw = str(d).lower()
    for leak in ("simulation", "expected_verdict", "true_positive", "benign_positive", "escalation_required", "key_facts"):
        assert leak not in raw
    assert analyst_client.get("/api/alerts/ALT-NOPE").status_code == 404


def test_acknowledge_assign_rules_for_junior_and_lead(analyst_client, lead_client, db, queue):
    a0, a1 = queue[0], queue[1]
    r = analyst_client.post(f"/api/alerts/{a0}/acknowledge", json={})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "acknowledged" and body["assigned_to"]["username"] == "j.analyst"
    assert body["sla"]["ack_status"] == "met"
    assert analyst_client.post(f"/api/alerts/{a0}/acknowledge", json={}).status_code == 409
    lead = db.scalar(select(User).where(User.username == "s.lead"))
    junior = db.scalar(select(User).where(User.username == "j.analyst"))
    # junior cannot assign to someone else or take an alert held by someone else
    assert analyst_client.post(f"/api/alerts/{a1}/assign", json={"assignee": lead.public_id}).status_code == 403
    assert lead_client.post(f"/api/alerts/{a1}/assign", json={"assignee": lead.public_id}).status_code == 200
    r = analyst_client.post(f"/api/alerts/{a1}/assign", json={"assignee": junior.public_id})
    assert r.status_code == 403 and "another analyst" in r.json()["detail"]["message"]
    # lead reassigns to the junior; junior can release their own
    assert lead_client.post(f"/api/alerts/{a1}/assign", json={"assignee": junior.public_id, "note": "Take this one"}).status_code == 200
    r = analyst_client.post(f"/api/alerts/{a1}/assign", json={"assignee": None})
    assert r.status_code == 200 and r.json()["assigned_to"] is None
    acts = [x["action"] for x in r.json()["activity"]]
    assert acts[-3:] == ["assigned", "assigned", "unassigned"]
    mentor = db.scalar(select(User).where(User.username == "m.carter"))
    assert lead_client.post(f"/api/alerts/{a1}/assign", json={"assignee": mentor.public_id}).status_code == 422
    assert db.scalar(select(AuditLog).where(AuditLog.action == "alert.assign", AuditLog.target_id == a1))
    analysts = analyst_client.get("/api/analysts").json()
    assert {u["username"] for u in analysts} == {"j.analyst", "s.lead"}


def test_start_investigation_and_dashboard_metric(analyst_client, lead_client, db, queue):
    a0 = queue[0]
    r = analyst_client.post(f"/api/alerts/{a0}/investigate")
    assert r.status_code == 200
    inv = r.json()["investigation_id"]
    assert inv.startswith("INV-") and r.json()["alert"]["status"] == "investigating"
    assert r.json()["alert"]["investigation_id"] == inv
    again = analyst_client.post(f"/api/alerts/{a0}/investigate")
    assert again.json()["investigation_id"] == inv
    assert db.scalar(select(Investigation).where(Investigation.public_id == inv)).status == "open"
    assert analyst_client.get("/api/dashboard").json()["metrics"]["open_investigations"] == 1
    # someone else's alert
    lead_client.post(f"/api/alerts/{queue[1]}/acknowledge", json={})
    assert analyst_client.post(f"/api/alerts/{queue[1]}/investigate").status_code == 403


def test_notes_close_reopen_permissions(analyst_client, lead_client, db, queue):
    a0 = queue[0]
    assert analyst_client.post(f"/api/alerts/{a0}/notes", json={"note": "hm"}).status_code == 422
    r = analyst_client.post(f"/api/alerts/{a0}/notes", json={"note": "Checked the source IP: external, RFC 5737 range."})
    assert r.json()["activity"][-1]["note"].startswith("Checked")
    assert analyst_client.post(f"/api/alerts/{a0}/close", json={"note": "Reviewed and closed"}).status_code == 403
    assert lead_client.post(f"/api/alerts/{a0}/close", json={"note": "Reviewed and closed"}).status_code == 409
    alert = db.scalar(select(Alert).where(Alert.public_id == a0))
    svc.acknowledge(db, alert, db.scalar(select(User).where(User.username == "s.lead")))
    svc.resolve(db, alert, db.scalar(select(User).where(User.username == "s.lead")), "false_positive", "test")
    db.commit()
    r = lead_client.post(f"/api/alerts/{a0}/close", json={"note": "Reviewed and closed"})
    assert r.status_code == 200 and r.json()["status"] == "closed" and r.json()["sla"]["status"] == "met"
    r = lead_client.post(f"/api/alerts/{a0}/reopen", json={"note": "New evidence arrived"})
    assert r.status_code == 200 and r.json()["status"] == "acknowledged" and r.json()["resolution"] is None


def test_bulk_acknowledge_reports_partial_failures(analyst_client, queue):
    analyst_client.post(f"/api/alerts/{queue[0]}/acknowledge", json={})
    r = analyst_client.post("/api/alerts/bulk", json={"action": "acknowledge", "alert_ids": queue[:3]})
    assert r.status_code == 200
    body = r.json()
    assert body["failed"] == 1 and body["succeeded"] == 2
    assert analyst_client.post("/api/alerts/bulk", json={"action": "acknowledge", "alert_ids": ["ALT-X"]}).status_code == 404


def test_sla_policy_update_recalculates_and_is_audited(analyst_client, lead_client, db, queue):
    pol = analyst_client.get("/api/sla-policy").json()
    assert [p["priority"] for p in pol["policies"]] == ["P1", "P2", "P3", "P4"] and len(pol["factors"]) == 5
    body = {"policies": [{"priority": p, "acknowledge_minutes": 5, "resolve_minutes": 60} for p in ("P1", "P2", "P3", "P4")],
            "reason": "Exercise: tighter targets"}
    assert analyst_client.put("/api/sla-policy", json=body).status_code == 403
    bad = {"policies": [{"priority": "P1", "acknowledge_minutes": 90, "resolve_minutes": 60}], "reason": "Invalid order"}
    assert lead_client.put("/api/sla-policy", json=bad).status_code == 422
    r = lead_client.put("/api/sla-policy", json=body)
    assert r.status_code == 200 and r.json()["alerts_recalculated"] == len(queue)
    assert lead_client.put("/api/sla-policy", json=body).status_code == 422  # unchanged
    a = db.scalar(select(Alert).where(Alert.public_id == queue[0]))
    db.refresh(a)
    assert a.sla_due_at - a.created_at == timedelta(minutes=60)
    assert db.scalar(select(SlaPolicy).where(SlaPolicy.priority == "P4")).resolve_minutes == 60
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "sla.update"))
    assert entry.details["reason"] == "Exercise: tighter targets"


def test_asset_lookup_accepts_fqdn_and_ip(db):
    svc.sync_directory(db)
    assert svc.asset_for(db, "SRV-DC01.cyberdefense.lab").hostname == "SRV-DC01"
    assert svc.asset_for(db, "ws-016").hostname == "WS-016"
    assert svc.asset_for(db, None, "10.20.0.20").hostname == "SRV-FILE01"
    assert svc.asset_for(db, "10.20.0.30").hostname == "SRV-SQL01"
    assert svc.asset_for(db, "unknown.example") is None
    assert svc.is_internal("203.0.113.7") is False and svc.is_internal("10.20.1.5") is True
