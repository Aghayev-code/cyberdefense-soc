"""Investigation workspace, phase 2: evidence relevance, importance, notes, findings and a readable history."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.time import utcnow
from app.main import app
from app.models import AuditLog, Event, EvidenceItem, alert_events
from app.services import investigations as svc
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user
from tests.helpers import ingest_generated
from tests.test_investigations import _alert_for, _start


@pytest.fixture
def case(db):
    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    return _alert_for(db, "encoded_powershell", "CDS-DR-003")


def _collect(client, db, inv, alert) -> str:
    eid = db.scalar(select(Event.public_id).join(alert_events, alert_events.c.event_id == Event.id)
                    .where(alert_events.c.alert_id == alert.id))
    r = client.post(f"/api/investigations/{inv}/evidence/event", json={"event_id": eid, "description": "Encoded PowerShell launch"})
    assert r.status_code == 200, r.text
    return next(e for e in r.json()["evidence"] if e["source_ref"] == eid)


def test_annotations_change_history_but_not_the_hash(analyst_client, db, case):
    inv = _start(analyst_client, case)
    ev = _collect(analyst_client, db, inv, case)
    assert ev["relevance"] is None and ev["important"] is False and ev["finding_ids"] == [] and ev["analyst_notes"] == ""
    assert ev["observed_at"] and (ev["hostname"] or ev["username"])
    url = f"/api/investigations/{inv}/evidence/{ev['public_id']}"
    for bad in ({"relevance": "maybe"}, {"important": "yes"}, {"notes": "x" * 2001}, {"extra": 1}, {"finding_ids": ["F99"]}):
        assert analyst_client.patch(url, json=bad).status_code == 422, bad
    r = analyst_client.patch(url, json={"relevance": "confirmed", "important": True, "notes": "Launched by winword.exe"})
    assert r.status_code == 200
    got = next(e for e in r.json()["evidence"] if e["public_id"] == ev["public_id"])
    assert got["relevance"] == "confirmed" and got["important"] is True and got["analyst_notes"] == "Launched by winword.exe"
    assert got["sha256"] == ev["sha256"]
    ann = [c for c in got["custody"] if c["action"] == "annotated"]
    assert len(ann) == 1 and ann[0]["details"]["relevance"] == {"from": None, "to": "confirmed"}
    assert set(ann[0]["details"]) == {"relevance", "important", "notes"}
    # same values again: no new history entry
    again = analyst_client.patch(url, json={"relevance": "confirmed", "important": True}).json()
    assert sum(c["action"] == "annotated" for c in next(e for e in again["evidence"] if e["public_id"] == ev["public_id"])["custody"]) == 1
    cleared = analyst_client.patch(url, json={"relevance": "none"}).json()
    assert next(e for e in cleared["evidence"] if e["public_id"] == ev["public_id"])["relevance"] is None
    # integrity still verifies after annotations
    v = analyst_client.post(f"{url}/verify")
    assert v.status_code == 200 and v.json()["intact"] is True
    assert db.scalar(select(AuditLog).where(AuditLog.action == "evidence.annotate")) is not None


def test_findings_link_and_unlink(analyst_client, db, case):
    inv = _start(analyst_client, case)
    ev = _collect(analyst_client, db, inv, case)
    base = f"/api/investigations/{inv}/findings"
    assert analyst_client.post(base, json={"text": "abc"}).status_code == 422
    r = analyst_client.post(base, json={"text": "Office spawned encoded PowerShell"})
    assert r.status_code == 201 and r.json()["findings"][0]["id"] == "F1"
    analyst_client.post(base, json={"text": "Host reached an unknown domain"})
    url = f"/api/investigations/{inv}/evidence/{ev['public_id']}"
    w = analyst_client.patch(url, json={"finding_ids": ["F1", "F2", "F1"]}).json()
    assert next(e for e in w["evidence"] if e["public_id"] == ev["public_id"])["finding_ids"] == ["F1", "F2"]
    assert analyst_client.patch(f"{base}/F1", json={"text": "Word spawned encoded PowerShell"}).json()["findings"][0]["text"].startswith("Word")
    assert analyst_client.patch(f"{base}/F9", json={"text": "Nothing here at all"}).status_code == 404
    w = analyst_client.delete(f"{base}/F1").json()
    assert [f["id"] for f in w["findings"]] == ["F2"]
    item = next(e for e in w["evidence"] if e["public_id"] == ev["public_id"])
    assert item["finding_ids"] == ["F2"] and item["custody"][-1]["action"] == "annotated"
    # ids are not reused after a delete
    assert analyst_client.post(base, json={"text": "Third finding text"}).json()["findings"][-1]["id"] == "F3"
    assert analyst_client.delete(f"{base}/F1").status_code == 404


def test_limits_retracted_and_closed(analyst_client, db, case):
    inv = _start(analyst_client, case)
    ev = _collect(analyst_client, db, inv, case)
    for i in range(svc.MAX_FINDINGS):
        assert analyst_client.post(f"/api/investigations/{inv}/findings", json={"text": f"Finding number {i}"}).status_code == 201
    assert analyst_client.post(f"/api/investigations/{inv}/findings", json={"text": "One too many"}).status_code == 422
    url = f"/api/investigations/{inv}/evidence/{ev['public_id']}"
    analyst_client.post(f"{url}/retract", json={"reason": "Collected the wrong event by mistake"})
    assert analyst_client.patch(url, json={"important": True}).status_code == 409
    analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "inconclusive", "escalate": False,
                        "justification": "Encoded PowerShell on the host; intent could not be determined from the available logs."})
    assert analyst_client.post(f"/api/investigations/{inv}/findings", json={"text": "After submission"}).status_code == 409
    assert analyst_client.delete(f"/api/investigations/{inv}/findings/F1").status_code == 409


def test_annotations_are_private(analyst_client, lead_client, db, case):
    inv = _start(analyst_client, case)
    ev = _collect(analyst_client, db, inv, case)
    url = f"/api/investigations/{inv}/evidence/{ev['public_id']}"
    make_user(db, username="j.other", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    with TestClient(app, headers=CLIENT_HEADERS) as other:
        assert login(other, username="j.other", password=NEW_PASSWORD).status_code == 200
        assert other.patch(url, json={"important": True}).status_code == 404
        assert other.post(f"/api/investigations/{inv}/findings", json={"text": "Not my case at all"}).status_code == 404
    assert lead_client.patch(url, json={"important": True}).status_code == 403
    assert lead_client.post(f"/api/investigations/{inv}/findings", json={"text": "Lead cannot add"}).status_code == 403
    assert db.scalar(select(EvidenceItem.important).where(EvidenceItem.public_id == ev["public_id"])) is False
