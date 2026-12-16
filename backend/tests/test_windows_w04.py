"""Windows Event Logs, module W4 (Kerberos and NTLM): content shape, the DC-01 Kerberos slice, lab answers derived from
the dataset, consistency with the W2/W3 story, answer secrecy before submission and a full pass through the API."""
import ipaddress
import json
import re

from app.models import User, XpEntry
from app.training.tracks import engine, registry
from app.training.tracks.windows import hostdata
from app.training.tracks.windows.dc_01 import DC_01
from app.training.tracks.windows.dc_01_kerberos import DC_01_KERBEROS as K, SID

BASE = "/api/learning/tracks/windows/win-kerberos-ntlm"
M = registry.get("windows").by_key["win-kerberos-ntlm"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}
ATTACKER = "::ffff:10.20.30.47"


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
    return [e for e in K.events if e.eid == eid]


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 4 and M.events is K
    assert len(M.lessons) >= 8 and len({ls.key for ls in M.lessons}) == len(M.lessons)
    for ls in M.lessons:
        assert len(ls.sections) >= 3 and len(ls.questions) >= 3, ls.key
        for q in ls.questions:
            assert 0 <= q.correct < len(q.options), (ls.key, q.id)
    assert sum(1 for ls in M.lessons for q in ls.questions if q.context) >= 4
    assert len(M.lab) == 10 and {t.level for t in M.lab} == set(engine.LEVELS)
    assert all(t.tool == "events" for t in M.lab)
    for t in M.lab + M.soc.tasks:
        assert (0 <= t.correct < len(t.options)) if t.kind == "choice" else t.accept, t.id
    assert M.soc.level == "intermediate" and len(M.soc.solution) >= 5
    assert len(M.ext) >= 2 and any(e.required for e in M.ext) and any(not e.required for e in M.ext)
    for _, body in M.soc.evidence:                                   # evidence must not wrap in the UI
        assert all(len(line) <= 72 for line in body.splitlines())


def test_dataset_is_consistent_and_follows_w3():
    assert K.computer == "DC-01.cdslab.example"
    assert [e.time for e in K.events] == sorted(e.time for e in K.events)
    rids = [e.rid for e in K.events]
    assert rids == sorted(rids) and len(set(rids)) == len(rids)
    assert rids[0] > max(e.rid for e in DC_01.events if e.channel == "Security")   # continues after W3's slice
    assert all(e.time > "2026-11-18T09:30" for e in K.events)
    for e in K.events:
        assert re.fullmatch(r"2026-11-18T\d\d:\d\d:\d\d\.\d{3}Z", e.time)
        assert e.level == 0 and e.keywords in ("Audit Success", "Audit Failure")
        assert e.eid in (4768, 4769, 4771, 4776)
    for e in _ev(4768):                                    # failures carry no SID and no ticket
        d = _d(e)
        if d["Status"] == "0x0":
            assert e.keywords == "Audit Success" and d["TargetSid"] == SID[d["TargetUserName"]]
        else:
            assert e.keywords == "Audit Failure" and d["TicketEncryptionType"] == "0xffffffff" and d["PreAuthType"] == "-"
    # every service ticket follows a TGT of the same user from the same address
    for s in _ev(4769):
        user = _d(s)["TargetUserName"].split("@")[0]
        assert any(_d(t)["TargetUserName"] == user and _d(t)["IpAddress"] == _d(s)["IpAddress"] and t.time < s.time
                   and _d(t)["Status"] == "0x0" for t in _ev(4768)), s.rid
        assert _d(s)["ServiceSid"] == SID[_d(s)["ServiceName"]]


def test_baselines_hold_outside_the_attack():
    """Everything not from WS-FIN-07 is AES with pre-authentication; svc_backup normally uses NTLM from LNX-BKP-01."""
    for e in _ev(4768) + _ev(4769):
        if _d(e)["IpAddress"] != ATTACKER:
            assert _d(e)["TicketEncryptionType"] == "0x12", e.rid
            if e.eid == 4768:
                assert _d(e)["PreAuthType"] == "2"
    assert [_d(e)["Workstation"] for e in _ev(4776) if _d(e)["TargetUserName"] == "svc_backup"] == ["LNX-BKP-01"]
    ra = [_d(e)["IpAddress"] for e in _ev(4768) if _d(e)["TargetUserName"] == "r.aliyev"]
    assert ra == [ATTACKER, "::ffff:10.20.30.43"]


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(K))
    ips = {_d(e)["IpAddress"].replace("::ffff:", "") for e in K.events if "IpAddress" in _d(e)} - {"-"}
    for ip in ips:
        assert ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"), ip
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")


def test_lab_answers_match_the_dataset():
    rc4 = [e for e in _ev(4769) if _d(e)["TicketEncryptionType"] == "0x17"]
    assert _task("l1").accept[0] == str(len(rc4))                                                          # l1
    assert {_d(e)["TargetUserName"].split("@")[0] for e in rc4} == {_task("l2").accept[0]}                  # l2
    assert {_d(e)["IpAddress"] for e in rc4} == {"::ffff:" + _task("l3").accept[0]}                        # l3
    assert [_d(e)["ServiceName"] for e in rc4] == ["svc_sql", "svc_report", "svc_backup"]
    nopre = [_d(e)["TargetUserName"] for e in _ev(4768) if _d(e)["PreAuthType"] == "0"]
    assert nopre == [_task("l4").accept[0]]                                                                # l4
    unknown = [_d(e)["TargetUserName"] for e in _ev(4768) if _d(e)["Status"] == "0x6"]
    assert unknown == ["admin", "backup", "sqladmin"] and not set(unknown) & set(SID)                       # l5
    assert hostdata.KERBEROS_FAILURE["0x6"] == "KDC_ERR_C_PRINCIPAL_UNKNOWN"
    used = [_d(e)["TargetUserName"] for e in _ev(4768) if _d(e)["IpAddress"] == ATTACKER and e.time > "2026-11-18T09:40"]
    assert used == [_task("l7").accept[0]] and used[0] in {_d(e)["ServiceName"] for e in rc4}             # l7
    later = [e for e in _ev(4769) if _d(e)["TargetUserName"].startswith("svc_backup@")]
    assert [_d(e)["ServiceName"] for e in later] == [_task("l9").accept[0]]                                 # l9
    legit = [e for e in _ev(4769) if _d(e)["IpAddress"] == "::ffff:10.20.30.43"]                            # l10
    assert [_d(e)["ServiceName"] for e in legit] == ["WS-FIN-03$"] and _d(legit[0])["TicketEncryptionType"] == "0x12"


def test_event_text_reads_like_windows():
    tgs = next(e for e in _ev(4769) if _d(e)["ServiceName"] == "svc_sql")
    assert "Service Name:\t\tsvc_sql" in tgs.message and "Ticket Encryption Type:\t0x17" in tgs.message
    assert _d(tgs)["TargetUserName"] == "r.aliyev@CDSLAB.EXAMPLE"
    legacy = next(e for e in _ev(4768) if _d(e)["TargetUserName"] == "svc_legacy")
    assert "Pre-Authentication Type:\t0" in legacy.message
    fail = next(e for e in _ev(4768) if _d(e)["Status"] == "0x6")
    assert "NULL SID" in fail.message and fail.keywords == "Audit Failure"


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
                                     "conclusion": "Kerberoasting T1558.003, svc_backup ələ keçib, Critical."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l2"), " R.Aliyev@cdslab.example ") and engine.task_correct(_task("l3"), "::ffff:10.20.30.47")
    assert engine.task_correct(_task("l9"), "srv-fs-01") and not engine.task_correct(_task("l7"), "svc_sql")
