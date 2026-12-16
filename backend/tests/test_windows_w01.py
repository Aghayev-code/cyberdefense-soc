"""Windows Event Logs, module W1 (Windows Logging Architecture): content shape, the synthetic Event Viewer dataset,
answer secrecy before submission, consistency of the lab answers with the dataset, and a full pass through the API."""
import ipaddress
import json
import re
from collections import Counter

from app.models import TrackAttempt, User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks.windows import hostdata
from app.training.tracks.windows.hostdata import WS_FIN_07

BASE = "/api/learning/tracks/windows/win-architecture"
M = registry.get("windows").by_key["win-architecture"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}


def _keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys(v)


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 1
    assert len(M.lessons) >= 8
    for ls in M.lessons:
        assert len(ls.sections) >= 3 and len(ls.questions) >= 3, ls.key
    assert sum(1 for ls in M.lessons for q in ls.questions if q.context) >= 5          # scenario-based questions
    assert 6 <= len(M.lab) <= 10 and {t.level for t in M.lab} == set(engine.LEVELS)
    assert all(t.tool == "events" for t in M.lab)
    assert M.soc and M.soc.level and len(M.soc.solution) >= 5
    assert len(M.ext) >= 2 and any(e.required for e in M.ext)


def test_dataset_is_consistent():
    es = WS_FIN_07
    assert [e.time for e in es.events] == sorted(e.time for e in es.events)
    by_channel = Counter(e.channel for e in es.events)
    assert set(by_channel) <= {g.name for g in es.logs}
    for ch in by_channel:
        rids = [e.rid for e in es.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch       # EventRecordID: sequential per channel
    for e in es.events:
        assert re.fullmatch(r"2026-11-18T\d\d:\d\d:\d\d\.\d{3}Z", e.time)
        assert e.level in (0, 1, 2, 3, 4, 5)
        if e.channel == "Security" and e.provider == hostdata.SECURITY:
            assert e.level == 0 and e.keywords in ("Audit Success", "Audit Failure")
    disabled = [g for g in es.logs if not g.enabled]
    assert [g.name for g in disabled] == [hostdata.TASK_OPERATIONAL] and by_channel[hostdata.TASK_OPERATIONAL] == 0


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(WS_FIN_07))
    ips = {v.replace("::ffff:", "").rstrip(";") for e in WS_FIN_07.events for k, v in e.data
           if k.endswith("Ip") or k in ("IpAddress", "Address", "QueryResults")}
    ips |= set(re.findall(r"\|(\d+\.\d+\.\d+\.\d+):\d+->(\d+\.\d+\.\d+\.\d+)", text)[0])   # time source
    assert corp.C2_IP in ips and "10.20.30.47" in ips
    for ip in ips - {"-"}:
        a = ipaddress.ip_address(ip)
        assert a.is_loopback or a in ipaddress.ip_network("10.20.0.0/16") or a in ipaddress.ip_network("198.51.100.0/24") \
            or a in ipaddress.ip_network("203.0.113.0/24"), ip
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:   # XML namespace names, never fetched
        raise AssertionError(f"real-looking domain in the dataset: {host}")
    assert corp.C2_DOMAIN.endswith(".example") and corp.C2_IP in text


def test_lab_answers_match_the_dataset():
    ev = WS_FIN_07.events
    assert len([e for e in ev if e.eid == 4625]) == 3                                                   # l1
    errors = [e for e in ev if e.channel == "System" and e.level == 2]
    assert [(e.provider, e.eid) for e in errors] == [("Service Control Manager", 7000)]                # l2
    ps = next(e for e in ev if e.rid == 52103 and e.channel == "Security")                              # l4, l5
    assert ps.eid == 4688 and dict(ps.data)["NewProcessName"].endswith("powershell.exe")
    assert ps.time.startswith("2026-11-18T08:51:02") and dict(ps.data)["CommandLine"] == ""
    s1 = [e for e in ev if e.channel == hostdata.SYSMON_OPERATIONAL and e.eid == 1
          and dict(e.data)["Image"].endswith("powershell.exe")]                                          # l6
    assert len(s1) == 1 and "-EncodedCommand" in dict(s1[0].data)["CommandLine"]
    assert dict(s1[0].data)["ParentImage"].endswith("WINWORD.EXE")
    task = [e for e in ev if e.eid == 4698]                                                              # l8
    assert len(task) == 1 and task[0].channel == "Security" and dict(task[0].data)["TaskName"] == corp.SCHEDULED_TASK
    sec = next(g for g in WS_FIN_07.logs if g.name == "Security")                                       # l7
    assert sec.size_kb == sec.max_kb and sec.retention == "overwrite" and sec.oldest.startswith("2026-11-16")


def _pass_lessons(c):
    for ls in M.lessons:
        r = c.post(f"{BASE}/lessons/{ls.key}/check", json={"answers": {q.id: q.correct for q in ls.questions}})
        assert r.status_code == 200 and r.json()["passed"], ls.key


def _lab_answers():
    return {t.id: (t.correct if t.kind == "choice" else t.accept[0]) for t in M.lab}


def test_public_views_hide_answers(analyst_client):
    c = analyst_client
    d = c.get(BASE).json()
    assert d["lab"] is None and d["soc"] is None and not SECRET_KEYS & set(_keys(d["theory"]))
    _pass_lessons(c)
    d = c.get(BASE).json()
    assert d["lab"]["events"]["computer"] == "WS-FIN-07.cdslab.example" and len(d["lab"]["events"]["events"]) == len(WS_FIN_07.events)
    assert not SECRET_KEYS & set(_keys(d["lab"])) and d["soc"] is None
    advanced = [t for t in d["lab"]["tasks"] if t["level"] == "advanced"]
    assert advanced and all(t["hint"] == "" for t in advanced)
    assert c.post(f"{BASE}/lab", json={"answers": _lab_answers()}).json()["passed"]
    d = c.get(BASE).json()
    assert d["soc"]["level"] == "beginner" and not SECRET_KEYS & set(_keys(d["soc"]))


def test_full_pass_awards_windows_xp_once(analyst_client, db):
    c = analyst_client
    _pass_lessons(c)
    r = c.post(f"{BASE}/lab", json={"answers": _lab_answers()})
    assert r.status_code == 200 and r.json()["passed"] and r.json()["correct"] == len(M.lab)
    soc_answers = {t.id: (t.correct if t.kind == "choice" else t.accept[0]) for t in M.soc.tasks}
    r = c.post(f"{BASE}/soc", json={"answers": soc_answers, "conclusion": "Log mənbələri kifayətdir, boşluqlar: command line, Audit Policy Change."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    for e in M.ext:
        assert c.put(f"{BASE}/ext/{e.id}", json={"done": True}).status_code == 200
    d = c.get(BASE).json()
    assert d["completed"] and sorted(d["ext_done"]) == sorted(e.id for e in M.ext)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC
    assert db.query(TrackAttempt).filter_by(user_id=user.id, track="windows", part="ext").count() == len(M.ext)


def test_text_answers_are_tolerant():
    l4 = next(t for t in M.lab if t.id == "l4")
    l3 = next(t for t in M.lab if t.id == "l3")
    assert engine.task_correct(l4, " 08:51:02 ") and engine.task_correct(l3, "microsoft-windows-sysmon/operational")
    assert not engine.task_correct(l4, "12:51:02")
