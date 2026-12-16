"""Windows Event Logs, module W2 (Windows Authentication Events): content shape, the SRV-FS-01 dataset, lab answers
derived from the dataset, answer secrecy before submission and a full pass through the API."""
import ipaddress
import json
import re
from collections import Counter

from app.models import User, XpEntry
from app.training.tracks import engine, registry
from app.training.tracks.windows import hostdata
from app.training.tracks.windows.srv_fs_01 import SRV_FS_01

BASE = "/api/learning/tracks/windows/win-authentication"
M = registry.get("windows").by_key["win-authentication"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}
SPRAY = "10.20.30.47"


def _keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys(v)


def _d(e):
    return dict(e.data)


def _task(tid):
    return next(t for t in M.lab if t.id == tid)


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 2 and M.events is SRV_FS_01
    assert len(M.lessons) >= 8 and len({ls.key for ls in M.lessons}) == len(M.lessons)
    for ls in M.lessons:
        assert len(ls.sections) >= 3 and len(ls.questions) >= 3, ls.key
        assert len({q.id for q in ls.questions}) == len(ls.questions)
        for q in ls.questions:
            assert 0 <= q.correct < len(q.options), (ls.key, q.id)
    assert sum(1 for ls in M.lessons for q in ls.questions if q.context) >= 5
    assert 6 <= len(M.lab) <= 10 and {t.level for t in M.lab} == set(engine.LEVELS)
    assert all(t.tool == "events" for t in M.lab)
    assert M.soc and M.soc.level == "intermediate" and len(M.soc.solution) >= 5
    assert len(M.ext) >= 2 and any(e.required for e in M.ext) and any(not e.required for e in M.ext)


def test_dataset_is_consistent():
    es = SRV_FS_01
    assert es.computer == "SRV-FS-01.cdslab.example"
    assert [e.time for e in es.events] == sorted(e.time for e in es.events)
    by_channel = Counter(e.channel for e in es.events)
    assert set(by_channel) <= {g.name for g in es.logs}
    for ch in by_channel:
        rids = [e.rid for e in es.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch
    for e in es.events:
        assert re.fullmatch(r"2026-11-18T\d\d:\d\d:\d\d\.\d{3}Z", e.time)
        if e.channel == "Security" and e.provider == hostdata.SECURITY:
            assert e.level == 0 and e.keywords == ("Audit Failure" if e.eid == 4625 else "Audit Success")
    # every logoff closes a logon of the same Logon ID, never before it
    logons = {_d(e)["TargetLogonId"]: e for e in es.events if e.eid == 4624}
    for e in es.events:
        if e.eid in (4634, 4647):
            lid = _d(e).get("TargetLogonId")
            assert lid in logons and logons[lid].time < e.time, e.rid
        if e.eid in (4672, 5140):
            assert _d(e)["SubjectLogonId"] in logons, e.rid


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(SRV_FS_01))
    ips = {_d(e)["IpAddress"] for e in SRV_FS_01.events if "IpAddress" in _d(e)} - {"-"}
    assert SPRAY in ips
    for ip in ips:
        a = ipaddress.ip_address(ip)
        assert a.is_loopback or a in ipaddress.ip_network("10.20.0.0/16"), ip
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")


def test_lab_answers_match_the_dataset():
    ev = SRV_FS_01.events
    fails = [e for e in ev if e.eid == 4625]
    assert _task("l1").accept[0] == str(len(fails))                                                       # l1
    src = Counter(_d(e)["IpAddress"] for e in fails).most_common(1)[0][0]
    assert _task("l2").accept[0] == src == SPRAY                                                           # l2
    rdp = [e for e in ev if e.eid == 4624 and _d(e)["TargetUserName"] == "t.mammadov"]
    assert len(rdp) == 1 and _d(rdp[0])["LogonType"] == "10" and rdp[0].time.startswith("2026-11-18T08:40")  # l3 (12:40 local)
    accounts = {_d(e)["TargetUserName"] for e in fails if _d(e)["IpAddress"] == SPRAY}
    assert _task("l4").accept[0] == str(len(accounts))                                                     # l4
    sub = {_d(e)["TargetUserName"]: (_d(e)["Status"], _d(e)["SubStatus"]) for e in fails}
    assert sub["j.doe"][1] == "0xC0000064" and sub["helpdesk"] == ("0xC000006E", "0xC0000072")             # l5, l6
    ok = [e for e in ev if e.eid == 4624 and _d(e)["IpAddress"] == SPRAY and e.time > fails[-1].time]
    assert len(ok) == 1 and _task("l7").accept[0] == _d(ok[0])["TargetUserName"] == "r.aliyev"            # l7
    lid = _d(ok[0])["TargetLogonId"]
    off = [e for e in ev if e.eid == 4634 and _d(e)["TargetLogonId"] == lid]
    assert len(off) == 1 and off[0].time[11:19] == _task("l8").accept[0]                                   # l8
    shares = [_d(e)["ShareName"] for e in ev if e.eid == 5140 and _d(e)["SubjectLogonId"] == lid]
    assert shares == ["\\\\*\\IPC$", "\\\\*\\Finance"]                                                     # SOC s5
    benign = [e for e in fails if _d(e)["TargetUserName"] == "t.mammadov" and _d(e)["IpAddress"] != SPRAY]
    assert len(benign) == 1 and _d(benign[0])["LogonType"] == "3"                                          # l9 (NLA)
    lsm = [e.eid for e in ev if e.channel == hostdata.LSM_OPERATIONAL]
    assert lsm == [21, 22, 24, 25, 23]


def _pass_lessons(c):
    for ls in M.lessons:
        r = c.post(f"{BASE}/lessons/{ls.key}/check", json={"answers": {q.id: q.correct for q in ls.questions}})
        assert r.status_code == 200 and r.json()["passed"], ls.key


def _answers(tasks):
    return {t.id: (t.correct if t.kind == "choice" else t.accept[0]) for t in tasks}


def test_public_views_hide_answers(analyst_client):
    c = analyst_client
    d = c.get(BASE).json()
    assert d["lab"] is None and d["soc"] is None and not SECRET_KEYS & set(_keys(d["theory"]))
    _pass_lessons(c)
    d = c.get(BASE).json()
    assert d["lab"]["events"]["computer"] == "SRV-FS-01.cdslab.example"
    assert not SECRET_KEYS & set(_keys(d["lab"])) and d["soc"] is None
    assert all(t["hint"] == "" for t in d["lab"]["tasks"] if t["level"] == "advanced")
    assert c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)}).json()["passed"]
    d = c.get(BASE).json()
    assert d["soc"]["level"] == "intermediate" and not SECRET_KEYS & set(_keys(d["soc"]))


def test_full_pass_awards_windows_xp(analyst_client, db):
    c = analyst_client
    _pass_lessons(c)
    r = c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)})
    assert r.json()["passed"] and r.json()["correct"] == len(M.lab)
    r = c.post(f"{BASE}/soc", json={"answers": _answers(M.soc.tasks),
                                     "conclusion": "Password spraying WS-FIN-07-dən, r.aliyev kompromis olunub, Finance paylaşımı açılıb: true positive."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_wrong_answers_do_not_pass_and_text_is_tolerant(analyst_client):
    c = analyst_client
    _pass_lessons(c)
    wrong = {t.id: ((t.correct + 1) % len(t.options) if t.kind == "choice" else "x") for t in M.lab}
    assert not c.post(f"{BASE}/lab", json={"answers": wrong}).json()["passed"]
    assert engine.task_correct(_task("l8"), " 09:09:15 ") and engine.task_correct(_task("l7"), "R.Aliyev")
    assert not engine.task_correct(_task("l8"), "13:09:15")     # local time is not the asked UTC time
    assert engine.task_correct(_task("l4"), "7")
