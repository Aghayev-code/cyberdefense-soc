"""Workspace isolation: self-registered analysts each get a private workspace with starter data."""
import pytest
from fastapi.testclient import TestClient

from app.core.time import utcnow
from app.main import app
from app.manage import ensure_mentor
from app.models import Alert, Event, User, Workspace
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD
from tests.helpers import ingest_generated


def _signup(username: str) -> TestClient:
    c = TestClient(app, headers=CLIENT_HEADERS)
    c.__enter__()
    r = c.post("/api/auth/signup", json={"username": username, "email": f"{username}@lab.test",
                                         "full_name": username.title(), "password": NEW_PASSWORD})
    assert r.status_code == 201, r.text
    return c


def _onboard(db, username: str) -> User:
    u = db.query(User).filter_by(username=username).one()
    u.onboarding_completed_at = utcnow()
    db.commit()
    return u


def _ids(client, path: str, key: str = "items") -> set[str]:
    body = client.get(path).json()
    rows = body[key] if isinstance(body, dict) else body
    return {r["public_id"] for r in rows}


@pytest.fixture
def two_trainees(client, db):
    ensure_mentor(db)
    db.commit()
    a, b = _signup("ws.alpha"), _signup("ws.bravo")
    ua, ub = _onboard(db, "ws.alpha"), _onboard(db, "ws.bravo")
    yield a, b, ua, ub
    a.__exit__(None, None, None)
    b.__exit__(None, None, None)


def test_signup_gets_a_personal_workspace_with_starter_alerts(two_trainees, db):
    a, b, ua, ub = two_trainees
    assert ua.workspace_id != ub.workspace_id != 1 and ua.workspace_id != 1
    assert {w.kind for w in db.query(Workspace).filter(Workspace.id.in_([ua.workspace_id, ub.workspace_id]))} == {"personal"}
    for c, u in ((a, ua), (b, ub)):
        alerts = c.get("/api/alerts?view=all").json()
        assert alerts["total"] > 0
        stored = db.query(Alert).filter_by(workspace_id=u.workspace_id).count()
        assert alerts["total"] == stored
        assert db.query(Event).filter_by(workspace_id=u.workspace_id).count() > 1000


def test_workspaces_cannot_see_or_touch_each_other(two_trainees, db, analyst_client):
    a, b, ua, ub = two_trainees
    a_alerts = _ids(a, "/api/alerts?view=all")
    b_alerts = _ids(b, "/api/alerts?view=all")
    assert a_alerts and b_alerts and not (a_alerts & b_alerts)
    a_events = _ids(a, "/api/events?page_size=200")
    assert a_events and not (a_events & _ids(b, "/api/events?page_size=200"))
    a_batches = _ids(a, "/api/ingestion/batches")
    assert a_batches and not (a_batches & _ids(b, "/api/ingestion/batches"))

    # Direct access to another workspace's records is "not found", never their data.
    some_alert, some_event, some_batch = next(iter(a_alerts)), next(iter(a_events)), next(iter(a_batches))
    assert b.get(f"/api/alerts/{some_alert}").status_code == 404
    assert b.get(f"/api/events/{some_event}").status_code == 404
    assert b.get(f"/api/ingestion/batches/{some_batch}").status_code == 404
    assert b.post(f"/api/alerts/{some_alert}/investigate").status_code == 404
    assert b.post(f"/api/alerts/{some_alert}/acknowledge", json={}).status_code == 404

    # A's investigation and case stay private too.
    inv = a.post(f"/api/alerts/{some_alert}/investigate")
    assert inv.status_code in (200, 201), inv.text
    inv_id = inv.json()["investigation_id"]
    assert b.get(f"/api/investigations/{inv_id}").status_code == 404
    assert inv_id not in _ids(b, "/api/investigations?scope=all")
    case = a.post("/api/cases", json={"title": "Alpha private case", "description": "Private notes.", "severity": "medium"})
    assert case.status_code == 201, case.text
    assert b.get(f"/api/cases/{case.json()['public_id']}").status_code == 404

    # Dashboards count only their own workspace.
    da, db_ = a.get("/api/dashboard").json(), b.get("/api/dashboard").json()
    assert da["metrics"]["total_events"] == db.query(Event).filter_by(workspace_id=ua.workspace_id).count()
    assert db_["metrics"]["total_events"] == db.query(Event).filter_by(workspace_id=ub.workspace_id).count()

    # Nobody in the team workspace sees trainee data, and pickers only offer same-workspace people.
    assert not (_ids(analyst_client, "/api/alerts?view=all") & (a_alerts | b_alerts))
    assert {u["public_id"] for u in b.get("/api/analysts").json()} <= {ub.public_id}
    assign = b.post(f"/api/alerts/{next(iter(b_alerts))}/assign", json={"assignee": ua.public_id})
    assert assign.status_code == 422


def test_trainee_runs_a_scenario_inside_their_own_workspace(two_trainees, db, analyst_client):
    from app.simulation.scenarios import SCENARIOS

    a, b, ua, ub = two_trainees
    before_b = _ids(b, "/api/alerts?view=all")
    r = a.post(f"/api/scenarios/{SCENARIOS[0].key}/start")
    assert r.status_code in (200, 201), r.text
    inv_id = r.json()["run"]["investigation_id"]
    inv = a.get(f"/api/investigations/{inv_id}")
    assert inv.status_code == 200
    alert_id = inv.json()["alert"]["public_id"]
    assert db.query(Alert).filter_by(public_id=alert_id).one().workspace_id == ua.workspace_id
    assert b.get(f"/api/investigations/{inv_id}").status_code == 404
    assert _ids(b, "/api/alerts?view=all") == before_b
    assert alert_id not in _ids(analyst_client, "/api/alerts?view=all")


def test_users_page_shows_each_accounts_workspace(two_trainees, client, db):
    from tests.conftest import login, make_user

    make_user(db, username="root.admin", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow(), role="admin")
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        assert login(c, username="root.admin", password=NEW_PASSWORD).status_code == 200
        rows = {u["username"]: u["workspace"] for u in c.get("/api/users").json()}
    assert rows["root.admin"] == "team" and rows["ws.alpha"] == rows["ws.bravo"] == "personal"
