"""Windows Event Logs, module W3 (Account Management Events): content shape, the DC-01 dataset, lab answers derived from
the dataset, consistency with the W2 story, answer secrecy before submission and a full pass through the API."""
import ipaddress
import json
import re
from collections import Counter

from app.models import User, XpEntry
from app.training.tracks import engine, registry
from app.training.tracks.windows import hostdata
from app.training.tracks.windows.dc_01 import DC_01, SID
from app.training.tracks.windows.srv_fs_01 import SRV_FS_01

BASE = "/api/learning/tracks/windows/win-accounts"
M = registry.get("windows").by_key["win-accounts"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}
ATTACKER = "10.20.30.47"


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


def _ev(eid):
    return [e for e in DC_01.events if e.eid == eid]


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 3 and M.events is DC_01
    assert len(M.lessons) >= 8 and len({ls.key for ls in M.lessons}) == len(M.lessons)
    for ls in M.lessons:
        assert len(ls.sections) >= 3 and len(ls.questions) >= 3, ls.key
        for q in ls.questions:
            assert 0 <= q.correct < len(q.options), (ls.key, q.id)
    assert sum(1 for ls in M.lessons for q in ls.questions if q.context) >= 5
    assert 6 <= len(M.lab) <= 10 and {t.level for t in M.lab} == set(engine.LEVELS)
    assert all(t.tool == "events" for t in M.lab)
    for t in M.lab + M.soc.tasks:
        assert (0 <= t.correct < len(t.options)) if t.kind == "choice" else t.accept, t.id
    assert M.soc.level == "intermediate" and len(M.soc.solution) >= 5
    assert len(M.ext) >= 2 and any(e.required for e in M.ext) and any(not e.required for e in M.ext)


def test_dataset_is_consistent():
    es = DC_01
    assert es.computer == "DC-01.cdslab.example"
    assert [e.time for e in es.events] == sorted(e.time for e in es.events)
    for ch in {e.channel for e in es.events}:
        rids = [e.rid for e in es.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch
    for e in es.events:
        assert re.fullmatch(r"2026-11-18T\d\d:\d\d:\d\d\.\d{3}Z", e.time)
        if e.channel == "Security":
            assert e.level == 0 and e.keywords in ("Audit Success", "Audit Failure")
    # every account change was made in a session that has a logon (4624) on this DC, or by the DC itself (4740)
    sessions = {_d(e)["TargetLogonId"]: e for e in _ev(4624)}
    for e in es.events:
        if 4720 <= e.eid <= 4767 and e.eid != 4740:
            lid = _d(e)["SubjectLogonId"]
            assert lid in sessions and sessions[lid].time < e.time, e.rid
            assert _d(sessions[lid])["TargetUserName"] == _d(e)["SubjectUserName"], e.rid
    # the attacker never makes an account change
    for e in es.events:
        if "SubjectUserName" in _d(e) and e.eid != 4624:
            assert _d(e)["SubjectUserName"] not in ("r.aliyev", "a.karimova"), e.rid
    assert all(_d(s)["IpAddress"] != ATTACKER for s in sessions.values())


def test_dataset_matches_the_w2_story():
    """The NTLM validations on the DC mirror the logons that SRV-FS-01 received from WS-FIN-07."""
    fs = [(_d(e)["TargetUserName"], e.eid) for e in SRV_FS_01.events
          if e.eid in (4624, 4625) and _d(e)["IpAddress"] == ATTACKER and e.time >= "2026-11-18T09:00"]
    dc = [(_d(e)["TargetUserName"], 4624 if _d(e)["Status"] == "0x0" else 4625) for e in _ev(4776)
          if _d(e)["Workstation"] == "WS-FIN-07"]
    assert fs == dc and len(dc) == 12
    for f, d in zip([e for e in SRV_FS_01.events if e.eid in (4624, 4625) and _d(e)["IpAddress"] == ATTACKER
                     and e.time >= "2026-11-18T09:00"], [e for e in _ev(4776) if _d(e)["Workstation"] == "WS-FIN-07"]):
        assert d.time < f.time and f.time[:19] == d.time[:19]      # the DC validates just before the server logs


def test_lockouts_follow_the_policy():
    """Threshold 10 bad passwords within 30 minutes, the counter resets on a successful logon; RID 500 is exempt."""
    bad = Counter()
    for e in DC_01.events:
        if e.eid == 4771 or (e.eid == 4776 and _d(e)["Status"] == "0xC000006A" and e.time >= "2026-11-18T09:00"):
            bad[_d(e)["TargetUserName"]] += 1
            if bad[_d(e)["TargetUserName"]] == 10 and _d(e)["TargetUserName"] != "Administrator":
                nxt = DC_01.events[DC_01.events.index(e) + 1]
                assert nxt.eid == 4740 and _d(nxt)["TargetUserName"] == _d(e)["TargetUserName"]
    assert bad["Administrator"] == bad["s.huseynli"] == bad["t.mammadov"] == 10
    assert sorted(_d(e)["TargetUserName"] for e in _ev(4740)) == ["s.huseynli", "t.mammadov"]
    assert all(_d(e)["TargetDomainName"] == "" for e in _ev(4740))               # Kerberos: no caller computer
    assert SID["Administrator"].endswith("-500")


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(DC_01))
    ips = {_d(e)["IpAddress"].replace("::ffff:", "") for e in DC_01.events if "IpAddress" in _d(e)} - {"-"}
    for ip in ips:
        assert ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"), ip
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")


def test_lab_answers_match_the_dataset():
    created = _ev(4720)
    assert len(created) == 1 and _task("l1").accept[0] == _d(created[0])["TargetUserName"]                   # l1
    assert _task("l2").accept[0] == str(len(_ev(4740)))                                                         # l2
    assert [_d(e)["TargetUserName"] for e in _ev(4725)] == ["e.rzayev"]                                          # l3
    assert any(_d(e)["MemberSid"] == SID["e.rzayev"] and _d(e)["TargetUserName"] == "Finance-Users" for e in _ev(4729))
    adds = [e for e in _ev(4728) if _d(e)["MemberSid"] == SID["n.qasimova"]]
    assert [_d(e)["TargetUserName"] for e in adds] == [_task("l4").accept[0]]                                   # l4
    da = [(e.eid, _d(e)["MemberSid"], e.time[11:16]) for e in DC_01.events
          if e.eid in (4728, 4729) and _d(e)["TargetUserName"] == "Domain Admins"]
    assert da == [(4728, SID["adm.f.guliyev"], "08:05"), (4729, SID["adm.f.guliyev"], "08:47")]               # l5 (12:05, 12:47 local)
    pwd = _ev(4723)
    assert len(pwd) == 1 and _d(pwd[0])["SubjectUserName"] == _d(pwd[0])["TargetUserName"] == "s.huseynli"      # l6
    assert not _ev(4724) or all(_d(e)["TargetUserName"] != "s.huseynli" for e in _ev(4724))
    unlock = [e for e in _ev(4767) if _d(e)["TargetUserName"] == "t.mammadov"]
    assert len(unlock) == 1 and _d(unlock[0])["SubjectUserName"] == _task("l7").accept[0]                      # l7
    add = next(e for e in _ev(4728) if _d(e)["TargetUserName"] == "Domain Admins")
    logon = next(e for e in _ev(4624) if _d(e)["TargetLogonId"] == _d(add)["SubjectLogonId"])
    assert _d(logon)["IpAddress"] == _task("l8").accept[0]                                                      # l8
    src = {_d(e)["IpAddress"] for e in _ev(4771)}
    assert src == {"::ffff:" + _task("l9").accept[0]}                                                           # l9
    admin = [e for e in _ev(4771) if _d(e)["TargetUserName"] == "Administrator"]
    assert len(admin) == 8 and not any(_d(e)["TargetUserName"] == "Administrator" for e in _ev(4740))          # l10


def test_event_text_reads_like_windows():
    e = _ev(4720)[0]
    assert "New Account:" in e.message and "Account Disabled" in e.message and "Subject:" in e.message
    g = next(x for x in _ev(4728) if _d(x)["TargetUserName"] == "Domain Admins")
    assert "Security ID:\t\tCDSLAB\\adm.f.guliyev" in g.message and _d(g)["MemberName"].startswith("CN=adm.f.guliyev,OU=Admins")
    lock = _ev(4740)[0]
    assert "Caller Computer Name:\t" in lock.message and _d(lock)["SubjectUserName"] == "DC-01$"
    assert all(_d(x)["Status"] == "0x18" and _d(x)["ServiceName"] == "krbtgt/CDSLAB" for x in _ev(4771))
    assert hostdata.KERBEROS_FAILURE["0x18"] == "KDC_ERR_PREAUTH_FAILED"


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
    assert d["lab"]["events"]["computer"] == "DC-01.cdslab.example"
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
                                     "conclusion": "Alert 1 benign (CHG-4417), alert 2 true positive: WS-FIN-07-dən brute force, T1110.001."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), " N.Qasimova ") and engine.task_correct(_task("l9"), "::ffff:10.20.30.47")
    assert engine.task_correct(_task("l4"), "finance-users") and not engine.task_correct(_task("l8"), "10.20.30.47")
