"""Shared learning-track engine for the SOC expansion: generic routes, difficulty levels, real-tool tasks (never XP),
capstone incident reports graded by a rubric, stored certificates and public verification."""
import json

import pytest

from app.models import Certificate, TrackReport, User, XpEntry
from app.training.tracks import registry
from app.training.tracks import report as rubric
from tests import tracks_demo as demo

BASE = "/api/learning/tracks/demo/demo-capstone"


@pytest.fixture
def demo_track(monkeypatch):
    monkeypatch.setitem(registry.TRACKS, "demo", demo.TRACK)
    monkeypatch.setitem(registry.TRACKS, "demo2", demo.TRACK_WITH_PLANNED)
    return demo.TRACK


def _lessons(c):
    ls = demo.MODULE.lessons[0]
    r = c.post(f"{BASE}/lessons/{ls.key}/check", json={"answers": {q.id: q.correct for q in ls.questions}})
    assert r.status_code == 200 and r.json()["passed"]


def _lab(c):
    r = c.post(f"{BASE}/lab", json={"answers": {t.id: t.accept[0] for t in demo.MODULE.lab}})
    assert r.status_code == 200 and r.json()["passed"]


def _soc(c):
    t = demo.MODULE.soc.tasks[0]
    r = c.post(f"{BASE}/soc", json={"answers": {t.id: t.correct}, "conclusion": "Brute force, sonra uğurlu giriş: true positive."})
    assert r.status_code == 200 and r.json()["passed"]
    return r.json()


def test_new_tracks_are_listed_with_planned_modules(analyst_client):
    r = analyst_client.get("/api/learning/tracks/windows")
    assert r.status_code == 200
    t = r.json()
    assert len(t["modules"]) == 10 and all(m["status"] == "planned" for m in t["modules"][1:])
    assert t["modules"][1]["title"] == "Windows Authentication Events" and t["path"] == "/learning/tracks/windows"
    assert analyst_client.get("/api/learning/tracks/windows/win-authentication").status_code == 404   # planned: not open
    assert analyst_client.get("/api/learning/tracks/nope").status_code == 404
    c = analyst_client.get("/api/learning/tracks/windows/certificate").json()
    assert c["earned"] is False and c["modules_total"] == 10 and "certificate_id" not in c


def test_public_views_hide_answers_and_advanced_hints(analyst_client, demo_track):
    m = analyst_client.get(BASE).json()
    raw = json.dumps(m)
    # expected answers, mentor solution and the report rubric's expected facts are not in the public view
    for secret in ("explanation", "accept", "model_answer", "solution", "203.0.113.50", "T1543", "updsvc", "Model xülasə",
                   "10.0.0.10", "Yanaşma"):
        assert secret not in raw, secret
    q2 = m["theory"][0]["questions"][1]
    assert q2["context"].startswith("10:00:01") and "correct" not in q2
    assert m["lab"] is None and m["soc"] is None
    assert [e["id"] for e in m["ext"]] == ["x1", "x2"] and m["ext"][0]["checklist"]
    assert m["report"]["open"] is False and [s["key"] for s in m["report"]["form"]["sections"]] == list(rubric.KEYS)
    assert m["capstone"] is True and m["ext_tasks"] == 2

    _lessons(analyst_client)
    lab = analyst_client.get(BASE).json()["lab"]
    by = {t["id"]: t for t in lab["tasks"]}
    assert by["l1"]["level"] == "beginner" and by["l1"]["hint"]
    assert by["l2"]["level"] == "advanced" and by["l2"]["hint"] == ""   # advanced: objective only


def test_flow_report_rubric_xp_and_certificate(analyst_client, client, db, demo_track):
    c = analyst_client
    assert c.post(f"{BASE}/report/submit", json={"sections": demo.GOOD_REPORT}).status_code == 409   # SOC first
    _lessons(c)
    _lab(c)
    soc = _soc(c)
    assert [s["heading"] for s in soc["solution"]] == ["Yanaşma", "Nəticə"] and soc["model_answer"]
    m = c.get(BASE).json()
    assert m["soc"]["level"] == "intermediate"
    assert m["report_open"] is True and m["completed"] is False   # the capstone also needs its report

    # draft is saved, not graded
    assert c.put(f"{BASE}/report", json={"sections": {"summary": "Qaralama"}}).status_code == 200
    assert c.get(BASE).json()["report"]["draft"]["summary"] == "Qaralama"
    assert c.put(f"{BASE}/report", json={"sections": {"bogus": "x"}}).status_code == 422

    weak = {**{k: "" for k in rubric.KEYS}, "summary": "x" * 210, "conclusion": "False positive, heç nə olmayıb."}
    r = c.post(f"{BASE}/report/submit", json={"sections": weak}).json()
    assert r["passed"] is False and r["score"] < rubric.PASS_MARK and "model_report" not in r
    notes = {s["key"]: s["notes"] for s in r["sections"]}
    assert any("Hücumçu IP" in n for n in notes["iocs"]) and notes["conclusion"]

    r = c.post(f"{BASE}/report/submit", json={"sections": demo.GOOD_REPORT}).json()
    assert r["passed"] is True and r["score"] >= 90, r
    assert r["model_report"][0]["text"] == "Model xülasə." and r["not_iocs"][0]["value"] == "10.0.0.10"
    me = db.query(User).filter_by(username="j.analyst").one()
    row = db.query(TrackReport).filter_by(user_id=me.id).one()
    assert row.status == "submitted" and row.submissions == 2 and row.best_score == r["score"]

    st = c.get(BASE).json()
    assert st["completed"] is True and st["report_passed"] is True and st["xp_earned"] == 5 + 40 + 60 + 80
    assert st["report"]["model_report"]          # stays visible once passed

    # certificate: all modules done, but a required real-tool task is still open
    cert = c.get("/api/learning/tracks/demo/certificate").json()
    assert cert["earned"] is False
    assert {x["key"]: (x["done"], x["total"]) for x in cert["requirements"]} == {"modules": (1, 1), "ext": (0, 1), "report": (1, 1)}
    xp_before = sum(e.points for e in db.query(XpEntry).filter_by(user_id=me.id))
    assert c.put(f"{BASE}/ext/x1", json={"done": True}).json() == {"id": "x1", "done": True}
    assert c.put(f"{BASE}/ext/nope", json={"done": True}).status_code == 404
    db.expire_all()
    assert sum(e.points for e in db.query(XpEntry).filter_by(user_id=me.id)) == xp_before   # real-tool tasks: never XP
    assert c.get(BASE).json()["ext_done"] == ["x1"]

    cert = c.get("/api/learning/tracks/demo/certificate").json()
    assert cert["earned"] is True and cert["certificate_id"].startswith("CERT-DEMO-") and cert["full_name"] == "Test Analyst"
    assert c.get("/api/learning/tracks/demo/certificate").json()["certificate_id"] == cert["certificate_id"]
    assert db.query(Certificate).filter_by(user_id=me.id).count() == 1

    # public verification: valid id shows only what is printed on the certificate
    c.post("/api/auth/logout")
    v = client.get(f"/api/certificates/{cert['certificate_id'].lower()}")
    assert v.status_code == 200
    assert set(v.json()) == {"valid", "certificate_id", "full_name", "track", "completed_at", "issued_at"}
    assert v.json()["track"] == "Demo Track"
    assert client.get("/api/certificates/CERT-DEMO-0000000000").status_code == 404


def test_certificate_needs_every_module_written(analyst_client, demo_track):
    c = analyst_client
    base2 = "/api/learning/tracks/demo2/demo-capstone"
    ls = demo.MODULE.lessons[0]
    c.post(f"{base2}/lessons/{ls.key}/check", json={"answers": {q.id: q.correct for q in ls.questions}})
    assert c.get("/api/learning/tracks/demo2/certificate").json()["earned"] is False
    assert c.get("/api/learning/tracks/demo2/demo-next").status_code == 404


def test_verification_is_rate_limited(client):
    codes = [client.get("/api/certificates/CERT-X-1").status_code for _ in range(31)]
    assert codes[:30] == [404] * 30 and codes[30] == 429


def test_rubric_defang_decoys_wrong_techniques_and_order():
    good = rubric.grade(demo.SPEC, demo.GOOD_REPORT)
    assert good["passed"] and {s["key"]: s["points"] for s in good["sections"]}["iocs"] == 16
    bad = rubric.grade(demo.SPEC, {**demo.GOOD_REPORT,
                                   "iocs": "203.0.113.50\nupdsvc\n10.0.0.10",
                                   "mitre": "T1110\nT1543.003\nT1566",
                                   "timeline": "7045 servis\n4624 giriş\n4625 cəhdlər"})
    by = {s["key"]: s for s in bad["sections"]}
    assert by["iocs"]["points"] < 16 and any("10.0.0.10 IOC deyil" in n for n in by["iocs"]["notes"])
    assert by["mitre"]["points"] < 12 and any("T1566" in n for n in by["mitre"]["notes"])
    assert by["timeline"]["points"] == 12 and any("ardıcıllığı" in n for n in by["timeline"]["notes"])
    assert rubric.normalize("hxxp://evil[.]example") == "http://evil.example"
