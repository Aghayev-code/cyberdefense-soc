"""Learning Center Networking track v2: 23-module roadmap, five parts per module, server-side grading,
answers only after submission, gating lessons -> lab -> SOC, XP for evaluated work only (once each)."""
import json
import re
from collections import Counter

from app.training import networking
from app.training.networking import progress, track

BASE = "/api/learning/tracks/networking"


def _lesson_answers(ls, right=True):
    return {q.id: (q.correct if right else (q.correct + 1) % len(q.options)) for q in ls.questions}


def _task_answers(tasks):
    return {t.id: (t.correct if t.kind == "choice" else t.accept[0]) for t in tasks}


def _pass_lessons(client, m):
    for ls in m.lessons:
        if ls.questions:
            r = client.post(f"{BASE}/{m.key}/lessons/{ls.key}/check", json={"answers": _lesson_answers(ls)})
            assert r.status_code == 200 and r.json()["passed"], (m.key, ls.key)


def test_roadmap_has_23_modules_in_five_categories(analyst_client):
    r = analyst_client.get("/api/learning/tracks").json()["items"]
    net = {k: r[0][k] for k in ("key", "title", "modules", "available", "completed")}
    assert net == {"key": "networking", "title": "Networking", "modules": 23, "available": 23, "completed": 0}
    # the SOC expansion tracks are listed after Networking with their approved module counts
    assert [(x["key"], x["modules"]) for x in r[1:]] == [("windows", 10), ("linux", 8), ("siem", 10), ("phishing", 7), ("malware", 8)]
    t = analyst_client.get(BASE).json()
    assert [m["num"] for m in t["modules"]] == list(range(1, 24))
    assert [c["key"] for c in t["categories"]] == ["basics", "ip", "services", "enterprise", "soc"]
    by = {m["key"]: m for m in t["modules"]}
    assert all(m["status"] == "ready" for m in by.values())                  # every module is complete: no drafts, nothing planned
    assert by["foundations"]["lessons"] and len(by["foundations"]["lessons"]) == 12
    assert {m["category"] for m in t["modules"] if m["num"] >= 19} == {"soc"}
    for key in ("subnetting", "dhcp", "mgmt-logs", "wireshark", "capstone"):
        assert analyst_client.get(f"{BASE}/{key}").status_code == 200
    assert analyst_client.get(f"{BASE}/nope").status_code == 404


def test_module_detail_hides_answers_and_locks_lab_and_soc(analyst_client):
    m = analyst_client.get(f"{BASE}/foundations").json()
    assert m["lab"] is None and m["soc"] is None and m["lab_open"] is False and m["completed"] is False
    assert len(m["theory"]) == 12 and m["faq"]
    raw = json.dumps(m)
    assert "explanation" not in raw and "model_answer" not in raw and "accept" not in raw
    assert all("correct" not in q for ls in m["theory"] for q in ls["questions"])


def test_full_module_flow_gating_grading_and_xp(analyst_client, db):
    from app.models import XpEntry
    m = networking.BY_KEY["switching"]
    key = m.key
    assert analyst_client.post(f"{BASE}/{key}/lab", json={"answers": _task_answers(m.lab)}).status_code == 409

    first = m.lessons[0]
    assert analyst_client.post(f"{BASE}/{key}/lessons/{first.key}/check", json={"answers": {"x": 0}}).status_code == 422
    bad = analyst_client.post(f"{BASE}/{key}/lessons/{first.key}/check", json={"answers": _lesson_answers(first, False)}).json()
    assert bad["passed"] is False and bad["results"][0]["explanation"]
    _pass_lessons(analyst_client, m)

    detail = analyst_client.get(f"{BASE}/{key}").json()
    assert detail["lab_open"] and detail["lab"]["cli"] == "sw1" and detail["soc"] is None
    assert all("accept" not in t and "explanation" not in t for t in detail["lab"]["tasks"])
    assert analyst_client.post(f"{BASE}/{key}/soc", json={"answers": _task_answers(m.soc.tasks),
                                                         "conclusion": "x" * 30}).status_code == 409

    answers = _task_answers(m.lab)
    assert analyst_client.post(f"{BASE}/{key}/lab", json={"answers": dict(list(answers.items())[1:])}).status_code == 422
    res = analyst_client.post(f"{BASE}/{key}/lab", json={"answers": answers}).json()
    assert res["passed"] and res["correct"] == res["total"]

    detail = analyst_client.get(f"{BASE}/{key}").json()
    assert detail["soc"] and "model_answer" not in json.dumps(detail["soc"])
    assert analyst_client.post(f"{BASE}/{key}/soc", json={"answers": _task_answers(m.soc.tasks), "conclusion": "short"}).status_code == 422
    soc = analyst_client.post(f"{BASE}/{key}/soc", json={"answers": _task_answers(m.soc.tasks),
                                                         "conclusion": "Rogue device on Fa0/22; isolate the port and escalate."}).json()
    assert soc["passed"] and soc["model_answer"] and soc["key_points"]

    detail = analyst_client.get(f"{BASE}/{key}").json()
    assert detail["completed"] and detail["xp_earned"] == detail["xp_possible"] == progress.xp_possible(m)

    # XP: once each, re-submitting does not add more
    analyst_client.post(f"{BASE}/{key}/lab", json={"answers": answers})
    analyst_client.get("/api/performance/me")
    pts = [e.points for e in db.query(XpEntry).filter(XpEntry.source_type == "network")]
    assert sum(pts) == progress.xp_possible(m)
    assert analyst_client.get("/api/learning/tracks").json()["items"][0]["completed"] == 1


def test_packet_tracer_self_marks_are_not_rewarded(analyst_client, db):
    from app.models import XpEntry
    pt = networking.BY_KEY["foundations"].lessons[0].pt[0]
    assert analyst_client.put(f"{BASE}/foundations/pt/{pt.id}", json={"done": True}).json() == {"id": pt.id, "done": True}
    assert pt.id in analyst_client.get(f"{BASE}/foundations").json()["pt_done"]
    analyst_client.put(f"{BASE}/foundations/pt/{pt.id}", json={"done": False})
    assert analyst_client.get(f"{BASE}/foundations").json()["pt_done"] == []
    assert analyst_client.put(f"{BASE}/foundations/pt/nope", json={"done": True}).status_code == 404
    analyst_client.get("/api/performance/me")
    assert db.query(XpEntry).filter(XpEntry.source_type == "network").count() == 0


def test_capstone_flow_lessons_lab_soc(analyst_client):
    m = networking.BY_KEY["capstone"]
    assert m.status == "ready" and m.soc and m.capture and m.cli == ""
    assert analyst_client.post(f"{BASE}/capstone/lab", json={"answers": _task_answers(m.lab)}).status_code == 409
    _pass_lessons(analyst_client, m)
    detail = analyst_client.get(f"{BASE}/capstone").json()
    assert detail["lab_open"] and detail["lab"]["capture"] and "accept" not in json.dumps(detail["lab"])
    assert analyst_client.post(f"{BASE}/capstone/lab", json={"answers": _task_answers(m.lab)}).json()["passed"]
    soc = analyst_client.post(f"{BASE}/capstone/soc", json={"answers": _task_answers(m.soc.tasks),
                                                            "conclusion": "Phishing ISO, C2 beacon, plaintext DA password, RDP and 2.25 GB exfil; SEV1."}).json()
    assert soc["passed"] and soc["model_answer"]
    assert analyst_client.get(f"{BASE}/capstone").json()["completed"] is True


def test_every_module_is_answerable_and_consistent():
    ids = Counter()
    for m in networking.MODULES:
        if m.status == "planned":
            assert not m.lessons and not m.lab
            continue
        assert m.lessons and len(m.lab) >= 3
        for ls in m.lessons:
            if ls.questions:
                assert track.grade_lesson(ls, _lesson_answers(ls))["passed"], (m.key, ls.key)
            for q in ls.questions:
                assert 0 <= q.correct < len(q.options) and len(set(q.options)) == len(q.options), (m.key, q.id)
            ids.update(p.id for p in ls.pt)
        assert track.grade_tasks(m.lab, _task_answers(m.lab))["correct"] == len(m.lab)
        for t in m.lab + (m.soc.tasks if m.soc else ()):
            assert t.tool in {"terminal", "capture", "subnet", "evidence", "cli"}, (m.key, t.id)
            assert (t.kind == "choice" and 0 <= t.correct < len(t.options)) or (t.kind == "text" and t.accept), (m.key, t.id)
        if m.status == "ready":
            assert m.soc and m.soc.model_answer and len(m.soc.tasks) >= 3 and m.faq
            assert track.grade_tasks(m.soc.tasks, _task_answers(m.soc.tasks))["passed"]
        for p in progress.xp_items(m, {ls.key: object() for ls in m.lessons}, object(), object()):
            assert len(p["ref"]) <= 40 and re.fullmatch(r"n\d+:[a-z0-9:-]+", p["ref"])
    assert all(v == 1 for v in ids.values())
