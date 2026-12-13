"""Investigation workspace, phase 3: decision simulator."""
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.time import utcnow
from app.investigation import decisions as dec
from app.main import app
from app.models import AuditLog
from app.simulation.scenarios import SCENARIOS
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user
from tests.helpers import ingest_generated
from tests.test_investigations import LEAKS, _alert_for, _start


@pytest.fixture
def case(db):
    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    return _alert_for(db, "encoded_powershell", "CDS-DR-003")


def test_every_decision_set_is_well_formed():
    for family in dec.ALL:
        ids = [d.id for d in family]
        assert len(ids) == len(set(ids)) >= 2
        assert [d.stage for d in family][0] == "first_step" and family[-1].stage == "before_deciding"
        for d in family:
            q = [o.quality for o in d.options]
            assert q.count("best") == 1 and "poor" in q and len({o.id for o in d.options}) == len(d.options) >= 3
            assert all(o.why_az and o.consequence_az for o in d.options) and d.evidence_az and d.missing_az and d.next_az and d.hint_az
    # every scenario's rule has a dedicated decision set
    for s in SCENARIOS:
        assert dec.for_rule(s.rule_id) is not dec.GENERIC, s.key


def test_feedback_never_names_a_verdict():
    words = ("true positive", "false positive", "benign positive", "true_positive", "false_positive", "benign_positive")
    for family in dec.ALL:
        text = json.dumps([[o.why_az, o.consequence_az] for d in family for o in d.options] +
                          [[d.evidence_az, d.missing_az, d.next_az, d.hint_az] for d in family], ensure_ascii=False).lower()
        for w in words:
            assert w not in text, w


def test_decisions_hide_quality_until_answered(analyst_client, db, case):
    inv = _start(analyst_client, case)
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    ds = w["decisions"]
    assert [d["id"] for d in ds] == [d.id for d in dec.POWERSHELL]
    raw = json.dumps(ds)
    assert "quality" not in raw and "best" not in raw and "feedback" not in raw and all(d["answer"] is None and d["hint"] is None for d in ds)
    for leak in LEAKS:
        assert leak not in raw


def test_answer_hint_and_scoring(analyst_client, db, case):
    inv = _start(analyst_client, case)
    base = f"/api/investigations/{inv}/decisions"
    assert analyst_client.post(f"{base}/nope", json={"option": "a"}).status_code == 404
    assert analyst_client.post(f"{base}/auth-1", json={"option": "a"}).status_code == 404  # other family
    assert analyst_client.post(f"{base}/ps-1", json={"option": "z"}).status_code == 422
    assert analyst_client.post(f"{base}/ps-1", json={"option": "a", "x": 1}).status_code == 422
    r = analyst_client.post(f"{base}/ps-1", json={"option": "a"})
    assert r.status_code == 200
    d1 = r.json()["decisions"][0]
    assert d1["answer"]["points"] == 2 and d1["answer"]["feedback"]["assessment"] == "appropriate"
    assert set(d1["answer"]["feedback"]) == {"assessment", "why", "consequence", "evidence", "missing", "next_step"}
    assert r.json()["decisions"][1]["answer"] is None
    assert analyst_client.post(f"{base}/ps-1", json={"option": "b"}).status_code == 409
    h = analyst_client.post(f"{base}/ps-2/hint")
    assert h.status_code == 200 and h.json()["decisions"][1]["hint"] == dec.POWERSHELL[1].hint_az
    assert analyst_client.post(f"{base}/ps-2/hint").status_code == 200  # idempotent
    r = analyst_client.post(f"{base}/ps-2", json={"option": "a"})
    assert r.json()["decisions"][1]["answer"]["points"] == 1  # best minus hint cost
    r = analyst_client.post(f"{base}/ps-3", json={"option": "b"})
    assert r.json()["decisions"][2]["answer"]["feedback"]["assessment"] == "not_appropriate"
    assert analyst_client.post(f"{base}/ps-3/hint").status_code == 409
    from app.models import Investigation
    row = db.scalar(select(Investigation).where(Investigation.public_id == inv))
    db.refresh(row)
    s = dec.score(dec.POWERSHELL, row.decisions)
    assert s == {"points": 3, "max": 6, "percent": 50, "answered": 3, "total": 3, "best": 2, "poor": 1, "hints": 1}
    assert db.scalar(select(AuditLog).where(AuditLog.action == "investigation.decision_hint")) is not None
    analyst_client.post(f"/api/investigations/{inv}/submit", json={"verdict": "inconclusive", "escalate": False,
                        "justification": "Encoded PowerShell on the host; intent could not be determined from the available logs."})
    assert analyst_client.post(f"{base}/ps-1/hint").status_code == 409


def test_decisions_are_private(analyst_client, lead_client, db, case):
    inv = _start(analyst_client, case)
    make_user(db, username="j.other", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    with TestClient(app, headers=CLIENT_HEADERS) as other:
        assert login(other, username="j.other", password=NEW_PASSWORD).status_code == 200
        assert other.post(f"/api/investigations/{inv}/decisions/ps-1", json={"option": "a"}).status_code == 404
    assert lead_client.post(f"/api/investigations/{inv}/decisions/ps-1", json={"option": "a"}).status_code == 403
    assert lead_client.post(f"/api/investigations/{inv}/decisions/ps-1/hint").status_code == 403
