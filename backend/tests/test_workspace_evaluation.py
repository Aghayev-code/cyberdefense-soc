"""Investigation workspace, phase 4: structured conclusion and seven-category evaluation."""
import json

import pytest
from sqlalchemy import select

from app.investigation import skills
from app.models import Event, SimulatedActivity, alert_events
from tests.helpers import ingest_generated
from tests.test_investigations import LEAKS, _alert_for, _start

GOOD = {
    "alert_summary": "CDS-DR-003 flagged encoded PowerShell on the workstation of the user.",
    "objective": "Decide whether the PowerShell execution was authorised or malicious.",
    "evidence_summary": "Process creation events, the parent process and the follow-on network connection.",
    "timeline_findings": "At 10:02 PowerShell started from winword.exe; one minute later the host connected out.",
    "related_events": "One outbound connection from the same host.",
    "reasoning": "Office spawning encoded PowerShell followed by an outbound connection is not normal administrative work for this user and host.",
    "next_steps": "Escalate to Tier 2 to isolate the host and review the document.",
}


@pytest.fixture
def case(db):
    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    return _alert_for(db, "encoded_powershell", "CDS-DR-003")


def _sim_events(db):
    sim = db.scalar(select(SimulatedActivity).where(SimulatedActivity.pattern == "encoded_powershell"))
    return sim, list(db.scalars(select(Event).where(Event.simulation_id == sim.id).order_by(Event.timestamp)))


def test_conclusion_draft_and_validation(analyst_client, db, case):
    inv = _start(analyst_client, case)
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    assert [p["key"] for p in w["conclusion_parts"]] == [k for k, _l, _n in skills.CONCLUSION_PARTS] and w["conclusion"] == {}
    r = analyst_client.patch(f"/api/investigations/{inv}", json={"conclusion_draft": {"objective": "Work out what ran"}})
    assert r.status_code == 200 and r.json()["conclusion"]["objective"] == "Work out what ran"
    assert analyst_client.get(f"/api/investigations/{inv}").json()["conclusion"]["objective"] == "Work out what ran"
    assert analyst_client.patch(f"/api/investigations/{inv}", json={"conclusion_draft": {"bogus": "x"}}).status_code == 422
    bad = analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "true_positive", "escalate": False,
                                                                         "conclusion": {**GOOD, "reasoning": "Too short."}})
    assert bad.status_code == 422 and "Analyst reasoning" in json.dumps(bad.json())
    assert analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "true_positive", "escalate": False}).status_code == 422


def test_seven_categories_after_submission_only(analyst_client, db, case):
    inv = _start(analyst_client, case)
    sim, events = _sim_events(db)
    alert_ids = set(db.scalars(select(alert_events.c.event_id).where(alert_events.c.alert_id == case.id)))
    unrelated = db.scalar(select(Event).where(Event.simulation_id.is_(None), Event.hostname.is_not(None)))
    # collect the first and last event of the activity, plus one unrelated event
    for e in (events[0], events[-1], unrelated):
        r = analyst_client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": e.public_id, "description": "collected"})
        assert r.status_code == 200, r.text
    ev = {x["source_ref"]: x["public_id"] for x in r.json()["evidence"]}
    analyst_client.post(f"/api/investigations/{inv}/findings", json={"text": "Office launched encoded PowerShell"})
    analyst_client.patch(f"/api/investigations/{inv}/evidence/{ev[events[0].public_id]}", json={"relevance": "confirmed", "finding_ids": ["F1"]})
    analyst_client.patch(f"/api/investigations/{inv}/evidence/{ev[events[-1].public_id]}", json={"relevance": "supporting"})
    analyst_client.patch(f"/api/investigations/{inv}/evidence/{ev[unrelated.public_id]}", json={"relevance": "confirmed", "important": True})
    # judge one related (correct) and one unrelated event as meaningful (wrong)
    other = next(e for e in events if e.id not in alert_ids) if any(e.id not in alert_ids for e in events) else events[1]
    analyst_client.put(f"/api/investigations/{inv}/correlation/judgements/{other.public_id}", json={"meaningful": True})
    analyst_client.put(f"/api/investigations/{inv}/correlation/judgements/{unrelated.public_id}", json={"meaningful": True})
    analyst_client.post(f"/api/investigations/{inv}/decisions/ps-1", json={"option": "a"})
    analyst_client.post(f"/api/investigations/{inv}/decisions/ps-2", json={"option": "c"})
    before = json.dumps(analyst_client.get(f"/api/investigations/{inv}").json())
    assert "skills" not in before and "missed_evidence" not in before and "quality_score" not in before
    for leak in LEAKS:
        assert leak not in before

    sub = analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": sim.expected_verdict, "escalate": bool(sim.escalation_required),
                              "escalation_reason": "Encoded PowerShell from Office followed by outbound traffic." if sim.escalation_required else None,
                              "conclusion": GOOD})
    assert sub.status_code == 200, sub.text
    w = sub.json()
    assert w["conclusion"]["reasoning"] == GOOD["reasoning"] and "Analyst reasoning:" in w["submission"]["justification"]
    sk = w["evaluation"]["skills"]
    assert set(sk["categories"]) == set(skills.CATEGORY_LABEL)
    c = sk["categories"]
    assert c["log_analysis"]["score"] == round(100 * (2 / 3))  # unrelated event wrongly marked confirmed
    assert c["correlation"]["score"] == 50
    assert c["decision_making"]["score"] == round(100 * 2 / 6)
    assert c["classification"]["score"] == 100
    assert c["reasoning"]["score"] >= 30 and "7 of 7" in c["reasoning"]["explanation"]["en"]
    assert c["evidence_collection"]["explanation"]["az"]
    assert c["timeline"]["score"] >= 40  # concrete time cited
    assert sk["overall"] == round(sum(v["score"] for v in c.values()) / 7)
    assert w["evaluation"]["quality_score"] == round((w["evaluation"]["total"] + sk["overall"]) / 2)
    assert any(d["quality"] == "poor" for d in sk["decisions"]) and all(d["best_option"] for d in sk["decisions"])
    assert len(sk["missed_evidence"]) == min(12, len(events) - 2)
    assert any("marked important" in u["en"] for u in sk["unnecessary_steps"])
    assert sk["recommended_topics"] and all(t["key"] and t["because"] in c for t in sk["recommended_topics"])
    assert "not interpreted by AI" in sk["note"]["en"]


def test_single_indicator_caps_classification(analyst_client, db, case):
    inv = _start(analyst_client, case)
    sim, events = _sim_events(db)
    analyst_client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": events[0].public_id, "description": "the one"})
    w = analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": sim.expected_verdict, "escalate": bool(sim.escalation_required),
                            "escalation_reason": "Encoded PowerShell from Office followed by outbound traffic." if sim.escalation_required else None,
                            "conclusion": GOOD}).json()
    cls = w["evaluation"]["skills"]["categories"]["classification"]
    assert cls["score"] == 60 and "single evidence item" in cls["explanation"]["en"]


def test_compose_justification_keeps_order():
    text = skills.compose_justification(GOOD, "True Positive")
    assert text.index("Alert summary:") < text.index("Analyst reasoning:") < text.index("Classification: True Positive") < text.index("Recommended next steps:")
    assert skills.conclusion_problems(GOOD) == [] and len(skills.conclusion_problems({})) == 7
