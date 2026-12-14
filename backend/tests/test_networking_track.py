"""Learning Center Networking track: theory first, practice after, answers only after submission, no XP."""
import json

from app.training import networking

BASE = "/api/learning/tracks/networking"


def _theory_answers(m, right=True):
    return {q.id: (q.correct if right else (q.correct + 1) % len(q.options)) for q in m.questions}


def _practice_answers(m):
    return {t.id: (t.correct if t.kind == "choice" else t.accept[0]) for t in m.tasks}


def test_track_lists_nine_modules_without_answers(analyst_client):
    r = analyst_client.get("/api/learning/tracks").json()["items"]
    assert r == [{"key": "networking", "title": "Networking", "modules": 9, "completed": 0}]
    t = analyst_client.get(BASE).json()
    assert len(t["modules"]) == 9 and t["modules"][0]["key"] == "foundations"
    m = analyst_client.get(f"{BASE}/foundations").json()
    assert m["practice"] is None and m["theory_passed"] is False
    raw = json.dumps(m)
    assert "correct" not in json.dumps(m["theory"]) and "explanation" not in raw
    assert analyst_client.get(f"{BASE}/nope").status_code == 404


def test_practice_opens_only_after_theory_and_is_graded_on_server(analyst_client, db):
    from app.models import XpEntry
    m = networking.BY_KEY["dhcp"]
    assert analyst_client.post(f"{BASE}/dhcp/practice", json={"answers": _practice_answers(m)}).status_code == 409
    assert analyst_client.post(f"{BASE}/dhcp/theory", json={"answers": {"q1": 0}}).status_code == 422
    bad = analyst_client.post(f"{BASE}/dhcp/theory", json={"answers": _theory_answers(m, right=False)}).json()
    assert bad["passed"] is False and bad["results"][0]["explanation"]
    assert analyst_client.get(f"{BASE}/dhcp").json()["practice"] is None
    ok = analyst_client.post(f"{BASE}/dhcp/theory", json={"answers": _theory_answers(m)}).json()
    assert ok["passed"] is True

    detail = analyst_client.get(f"{BASE}/dhcp").json()
    pr = detail["practice"]
    assert pr and pr["capture"] and pr["packet_tracer"] and pr["real_tools"]
    assert all("accept" not in t and "expected" not in t and "explanation" not in t for t in pr["tasks"])

    answers = _practice_answers(m)
    answers["t1"] = " 192.168.10.5. "          # normalised
    res = analyst_client.post(f"{BASE}/dhcp/practice", json={"answers": answers}).json()
    assert res["correct"] == res["total"] and res["passed"] is True
    wrong = dict(answers, t3="192.168.10.5")
    res2 = analyst_client.post(f"{BASE}/dhcp/practice", json={"answers": wrong}).json()
    r3 = next(r for r in res2["results"] if r["id"] == "t3")
    assert r3["is_correct"] is False and r3["expected"] == "192.168.10.99"
    assert analyst_client.post(f"{BASE}/dhcp/practice", json={"answers": dict(answers, t2=9)}).status_code == 422

    assert analyst_client.get("/api/learning/tracks").json()["items"][0]["completed"] == 1
    assert db.query(XpEntry).count() == 0   # the track awards no XP


def test_every_module_is_answerable_and_consistent():
    for m in networking.MODULES:
        assert networking.grade_theory(m, _theory_answers(m))["passed"]
        assert networking.grade_practice(m, _practice_answers(m))["correct"] == len(m.tasks)
        assert 3 <= len(m.questions) and 3 <= len(m.tasks) and m.packet_tracer and m.real_tools
