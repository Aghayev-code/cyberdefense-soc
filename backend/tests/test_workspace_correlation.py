"""Investigation workspace, phase 1: transparent correlation, pair explanations, analyst judgements, timeline."""
import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.time import utcnow
from app.investigation import correlation as corr
from app.main import app
from app.models import Alert, Event, SimulatedActivity, alert_events
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user
from tests.helpers import ingest_generated
from tests.test_investigations import LEAKS, _alert_for, _start


@pytest.fixture
def ps_case(db):
    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    return _alert_for(db, "encoded_powershell", "CDS-DR-003")


def _ev(**kw) -> Event:
    base = dict(public_id="EVT-X", event_type="authentication", action="logon", status="success", severity="low",
                message="", timestamp=utcnow(), username=None, hostname=None, source_ip=None, destination_ip=None,
                process_name=None, command_line=None, url=None, extra=None)
    base.update(kw)
    return Event(**base)


def test_time_or_type_alone_never_correlates():
    t = utcnow()
    a = _ev(username="a.user", hostname="WS-001", timestamp=t)
    b = _ev(username="b.user", hostname="WS-002", timestamp=t + timedelta(seconds=30))
    r = corr.explain_pair(a, b)
    assert r["correlated"] is False and r["score"] == 0 and r["confidence"] == "none"
    assert next(c for c in r["criteria"] if c["key"] == "time_proximity")["matched"] is True
    assert "not enough on its own" in r["summary"]


def test_pair_scores_are_the_documented_weights():
    t = utcnow()
    a = _ev(username="j.smith", hostname="WS-014.cyberdefense.lab", source_ip="10.0.0.5", timestamp=t)
    b = _ev(username="J.Smith", hostname="ws-014", event_type="process_execution", process_name="C:\\Windows\\powershell.exe",
            timestamp=t + timedelta(minutes=3))
    r = corr.explain_pair(a, b)
    got = {c["key"]: c["points"] for c in r["criteria"]}
    assert got["same_user"] == 30 and got["same_host"] == 25 and got["related_ip"] == 0
    assert got["time_proximity"] == 20 and got["relevant_event_type"] == 10
    assert r["score"] == 85 and r["confidence"] == "high" and r["correlated"] is True
    assert "not that the activity is malicious" in r["summary"]
    assert corr.confidence(34) == "low" and corr.confidence(35) == "medium" and corr.confidence(60) == "high"


def test_shared_hash_and_domain_are_indicators():
    h = "a" * 64
    a = _ev(command_line=f"certutil -hashfile x {h}", url="http://update-cdn.example.com/a")
    b = _ev(message=f"File hash {h}", url="https://update-cdn.example.com/b", timestamp=a.timestamp + timedelta(hours=3))
    r = corr.explain_pair(a, b)
    ind = next(c for c in r["criteria"] if c["key"] == "shared_indicator")
    assert ind["matched"] and h in ind["detail"]
    assert r["correlated"] and next(c for c in r["criteria"] if c["key"] == "time_proximity")["points"] == 0


def test_related_events_are_explained_and_reveal_no_answer(analyst_client, db, ps_case):
    inv = _start(analyst_client, ps_case)
    r = analyst_client.get(f"/api/investigations/{inv}/correlation/related", params={"minutes": 240})
    assert r.status_code == 200
    body = r.json()
    assert body["weights"] == corr.WEIGHTS and body["anchor_count"] >= 1 and body["total"] == len(body["items"]) > 0
    anchor_ids = set(db.scalars(select(Event.public_id).join(alert_events, alert_events.c.event_id == Event.id)
                                .where(alert_events.c.alert_id == ps_case.id)))
    scores = [i["score"] for i in body["items"]]
    assert scores == sorted(scores, reverse=True)
    for item in body["items"]:
        assert item["event"]["public_id"] not in anchor_ids
        assert any(c["matched"] for c in item["criteria"] if c["key"] in corr.ENTITY_CRITERIA)
        assert item["confidence"] in ("low", "medium", "high") and item["judgement"] is None
        assert item["group"] in ("authentication", "process", "network", "account", "system")
    raw = json.dumps(body).lower()
    for leak in LEAKS:
        assert leak not in raw, leak
    sim = db.scalar(select(SimulatedActivity).where(SimulatedActivity.pattern == "encoded_powershell"))
    for point in sim.key_facts["key_points"]:
        assert point.lower() not in raw
    assert analyst_client.get(f"/api/investigations/{inv}/correlation/related", params={"minutes": 2}).status_code == 422


def test_explain_endpoint(analyst_client, db, ps_case):
    inv = _start(analyst_client, ps_case)
    related = analyst_client.get(f"/api/investigations/{inv}/correlation/related").json()["items"]
    anchor = db.scalar(select(Event.public_id).join(alert_events, alert_events.c.event_id == Event.id)
                       .where(alert_events.c.alert_id == ps_case.id))
    r = analyst_client.get(f"/api/investigations/{inv}/correlation/explain", params={"a": anchor, "b": related[0]["event"]["public_id"]})
    assert r.status_code == 200 and r.json()["correlated"] is True and len(r.json()["criteria"]) == 7
    assert analyst_client.get(f"/api/investigations/{inv}/correlation/explain", params={"a": anchor, "b": anchor}).status_code == 422
    assert analyst_client.get(f"/api/investigations/{inv}/correlation/explain", params={"a": anchor, "b": "EVT-NOPE"}).status_code == 404


def test_judgements_feed_the_timeline_and_are_private(analyst_client, lead_client, db, ps_case):
    inv = _start(analyst_client, ps_case)
    item = analyst_client.get(f"/api/investigations/{inv}/correlation/related").json()["items"][0]
    eid = item["event"]["public_id"]
    url = f"/api/investigations/{inv}/correlation/judgements/{eid}"
    assert analyst_client.put(url, json={"meaningful": "yes"}).status_code == 422
    assert analyst_client.put(url, json={"meaningful": True, "note": "x" * 501}).status_code == 422
    r = analyst_client.put(url, json={"meaningful": True, "note": " Same host, minutes later "})
    assert r.status_code == 200 and r.json()["correlation_judgements"][eid]["note"] == "Same host, minutes later"
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    assert w["correlation_judgements"][eid]["meaningful"] is True
    row = next(t for t in w["timeline"] if t["kind"] == "event" and t["event"]["public_id"] == eid)
    assert row["correlated"] is True and row["in_alert"] is False and row["group"]
    assert all("group" in t for t in w["timeline"] if t["kind"] == "event")
    assert analyst_client.get(f"/api/investigations/{inv}/correlation/related").json()["items"][0]["judgement"]["meaningful"] is True
    # not meaningful: kept as a judgement but not on the timeline
    analyst_client.put(url, json={"meaningful": False})
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    assert not any(t["kind"] == "event" and t["event"]["public_id"] == eid for t in w["timeline"])
    assert analyst_client.put(url, json={"meaningful": None}).json()["correlation_judgements"] == {}
    assert analyst_client.put(f"/api/investigations/{inv}/correlation/judgements/EVT-NOPE", json={"meaningful": True}).status_code == 404
    # other analysts cannot see or change it; a lead can read but not write
    make_user(db, username="j.other", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    with TestClient(app, headers=CLIENT_HEADERS) as other:
        assert login(other, username="j.other", password=NEW_PASSWORD).status_code == 200
        assert other.get(f"/api/investigations/{inv}/correlation/related").status_code == 404
        assert other.put(url, json={"meaningful": True}).status_code == 404
    assert lead_client.get(f"/api/investigations/{inv}/correlation/related").status_code == 200
    assert lead_client.put(url, json={"meaningful": True}).status_code == 403
    # closed after submission
    analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "inconclusive", "escalate": False,
                        "justification": "Encoded PowerShell on the host; intent could not be determined from the available logs."})
    assert analyst_client.put(url, json={"meaningful": True}).status_code == 409
