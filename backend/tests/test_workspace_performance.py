"""Investigation workspace, phase 6: skill statistics on the performance dashboard."""
from tests.helpers import ingest_generated
from tests.test_investigations import _alert_for, _start
from tests.test_workspace_evaluation import GOOD


def test_workspace_stats_are_separate_from_xp(analyst_client, db):
    p = analyst_client.get("/api/performance/me").json()
    w = p["workspace"]
    assert w["assessed"] == 0 and w["average_skills"] is None and w["trend"] == [] and w["weakest"] == []
    assert set(w["categories"]) == {"evidence_collection", "log_analysis", "correlation", "timeline", "decision_making", "classification", "reasoning"}
    assert w["by_difficulty"]["beginner"]["scenarios_total"] == 3 and w["by_difficulty"]["advanced"]["scenarios_total"] == 4

    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    alert = _alert_for(db, "encoded_powershell", "CDS-DR-003")
    inv = _start(analyst_client, alert)
    analyst_client.post(f"/api/investigations/{inv}/decisions/ps-1", json={"option": "b"})
    sub = analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "false_positive", "escalate": False, "conclusion": GOOD})
    assert sub.status_code == 200
    skills = sub.json()["evaluation"]["skills"]
    w = analyst_client.get("/api/performance/me").json()["workspace"]
    assert w["assessed"] == 1 and w["average_skills"] == skills["overall"]
    assert w["accuracy"]["classification"] == 0.0 and w["accuracy"]["decisions"] == skills["categories"]["decision_making"]["score"]
    assert w["trend"][0]["id"] == inv and w["improvement"] is None
    assert w["weakest"] and w["weakest"][0]["average"] <= w["weakest"][-1]["average"]
    texts = [m["text"]["en"] for m in w["frequent_mistakes"]]
    assert any("poor or no choice" in t for t in texts) and all(m["count"] >= 1 for m in w["frequent_mistakes"])


def test_escalation_carries_workspace_into_the_incident(analyst_client, db):
    from sqlalchemy import select
    from app.models import Alert, Event, alert_events

    r = analyst_client.post("/api/scenarios/SCN-12/start")
    inv = r.json().get("investigation_id") or r.json()["run"]["investigation_id"]
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    # find an event from another alert of the same host and judge it meaningful
    related = analyst_client.get(f"/api/investigations/{inv}/correlation/related", params={"minutes": 120}).json()["items"]
    other_alert_events = set(db.scalars(select(Event.public_id).join(alert_events, alert_events.c.event_id == Event.id)
                                        .join(Alert, Alert.id == alert_events.c.alert_id).where(Alert.public_id != w["alert"]["public_id"])))
    # network events only carry the workstation's IP; the asset inventory links them to the host
    assert any("inventory address of" in c["detail"] for i in related for c in i["criteria"] if c["key"] == "related_ip")
    pick = next(i["event"]["public_id"] for i in related if i["event"]["public_id"] in other_alert_events)
    analyst_client.put(f"/api/investigations/{inv}/correlation/judgements/{pick}", json={"meaningful": True})
    first = next(t["event"]["public_id"] for t in w["timeline"] if t["kind"] == "event")
    ev = analyst_client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": first, "description": "the download"}).json()
    analyst_client.post(f"/api/investigations/{inv}/findings", json={"text": "Unsigned download ran discovery commands"})
    analyst_client.patch(f"/api/investigations/{inv}/evidence/{ev['evidence'][0]['public_id']}", json={"finding_ids": ["F1"]})
    sub = analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "true_positive", "escalate": True,
                              "escalation_reason": "One intrusion across download, beaconing and upload alerts.", "conclusion": GOOD})
    inc_id = sub.json()["incident"]["public_id"]
    inc = analyst_client.get(f"/api/incidents/{inc_id}").json()
    assert len(inc["alerts"]) >= 2
    notes = "\n".join(u["note"] for u in inc["updates"])
    assert "Related alerts linked" in notes and "F1: Unsigned download ran discovery commands (evidence EVD-" in notes
    assert "Timeline from the investigation" in notes and "Recommended next steps" in notes
