"""Windows Event Logs, module W7 (Sysmon): content shape, the WS-FIN-07 Sysmon slice, lab answers derived from the
dataset, consistency with W1, W5 and W6, answer secrecy before submission and a full pass through the API."""
import json
import re

from app.models import User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks.windows.hostdata import SYSMON_OPERATIONAL, WS_FIN_07
from app.training.tracks.windows.ws_fin_07_powershell import WS_FIN_07_POWERSHELL
from app.training.tracks.windows.ws_fin_07_process import WS_FIN_07_PROCESS
from app.training.tracks.windows.ws_fin_07_sysmon import WS_FIN_07_SYSMON as S

BASE = "/api/learning/tracks/windows/win-sysmon"
M = registry.get("windows").by_key["win-sysmon"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}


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


def _ev(eid, **match):
    return [e for e in S.events if e.eid == eid and all(_d(e).get(k) == v for k, v in match.items())]


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 7 and M.events is S
    assert len(M.lessons) >= 8 and len({ls.key for ls in M.lessons}) == len(M.lessons)
    for ls in M.lessons:
        assert len(ls.sections) >= 3 and len(ls.questions) >= 3, ls.key
        for q in ls.questions:
            assert 0 <= q.correct < len(q.options), (ls.key, q.id)
    assert sum(1 for ls in M.lessons for q in ls.questions if q.context) >= 4
    assert len(M.lab) == 10 and {t.level for t in M.lab} == set(engine.LEVELS)
    for t in M.lab + M.soc.tasks:
        assert (0 <= t.correct < len(t.options)) if t.kind == "choice" else t.accept, t.id
    assert M.soc.level == "advanced" and len(M.soc.solution) >= 5
    assert len(M.ext) >= 2 and any(e.required for e in M.ext) and any(not e.required for e in M.ext)
    for _, body in M.soc.evidence:
        assert all(len(line) <= 72 for line in body.splitlines()), body


def test_dataset_is_consistent():
    assert S.computer == WS_FIN_07.computer
    assert {e.channel for e in S.events} == {SYSMON_OPERATIONAL}
    assert [e.time for e in S.events] == sorted(e.time for e in S.events)
    rids = [e.rid for e in S.events]
    assert rids == sorted(rids) and len(set(rids)) == len(rids)
    w1 = [e for e in WS_FIN_07.events if e.channel == SYSMON_OPERATIONAL]
    assert all(e in S.events for e in w1)
    # every event of a process lies between its Sysmon 1 (if any in the slice) and its Sysmon 5
    starts = {_d(e)["ProcessGuid"]: e.time for e in S.events if e.eid == 1}
    ends = {_d(e)["ProcessGuid"]: e.time for e in S.events if e.eid == 5}
    for e in S.events:
        g = _d(e).get("ProcessGuid") or _d(e).get("SourceProcessGUID")
        assert starts.get(g, "") <= e.time <= ends.get(g, "9"), (e.rid, e.eid)
    assert set(ends) <= set(starts)
    # every child's parent was started earlier (or before the slice)
    for e in _ev(1):
        assert starts.get(_d(e)["ParentProcessGuid"], "") <= e.time


def test_dataset_matches_earlier_modules():
    implant = _ev(1, Image=corp.PAYLOAD["path"])
    assert len(implant) == 1 and _d(implant[0])["Hashes"] == "SHA256=" + corp.PAYLOAD["sha256"].upper()
    # W5: every implant cmd.exe in the Sysmon slice has the same command line and second in 4688
    w5 = {(e.time[:19], _d(e)["CommandLine"]) for e in WS_FIN_07_PROCESS.events if e.eid == 4688}
    for e in _ev(1, ParentImage=corp.PAYLOAD["path"], Image="C:\\Windows\\System32\\cmd.exe"):
        if e.time < "2026-11-18T10:06":
            assert (e.time[:19], _d(e)["CommandLine"]) in w5, e.rid
    # W6: the two PowerShell processes match the classic log's host applications and lifetimes
    ps = {e.pid: e for e in WS_FIN_07_POWERSHELL.events if e.eid == 400 and e.time > "2026-11-18T10"}
    for pid in (8196, 8212):
        (p,) = _ev(1, ProcessId=str(pid))
        assert _d(p)["CommandLine"] == _d(ps[pid])["HostApplication"] and _d(p)["ParentImage"] == corp.PAYLOAD["path"]
    winrm = next(e for e in WS_FIN_07_POWERSHELL.events if e.eid == 6)
    (conn,) = _ev(3, ProcessId="8212", DestinationPort="5985")
    assert conn.time[:19] == winrm.time[:19]
    # story: the new IOCs and events
    assert ("domain", corp.EXFIL_DOMAIN) in corp.IOCS and ("ip", corp.EXFIL_IP) in corp.IOCS
    assert any(e.mitre == "T1048.002" for e in corp.STORY)


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(S))
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz|se)\b", text, re.I)):
        raise AssertionError(f"real-looking domain in the dataset: {host}")
    assert all(u.split("/")[2].endswith(".example") for u in re.findall(r"https?://[^\s'\"]+", text))
    ips = {v.removeprefix("::ffff:").rstrip(";") for e in S.events for k, v in e.data if k.endswith("Ip") or k == "QueryResults"}
    for ip in ips:
        assert ip.startswith(("10.", "198.51.100.", "203.0.113.", "192.0.2.")), ip


def test_lab_answers_match_the_dataset():
    implant = _ev(1, Image=corp.PAYLOAD["path"])[0]
    assert _task("l1").accept[0].upper() in _d(implant)["Hashes"]                                               # l1
    beacons = sorted(e.time for e in _ev(3, Image=corp.PAYLOAD["path"]))
    secs = [int(t[11:13]) * 3600 + int(t[14:16]) * 60 + int(t[17:19]) for t in beacons]
    assert len(beacons) > 60 and {b - a for a, b in zip(secs, secs[1:])} == {int(_task("l2").accept[0])}       # l2
    assert _ev(3, ProcessId="8212", DestinationIp="10.20.10.40")[0].data and _task("l3").accept == ("5985",)  # l3
    (curl,) = _ev(1, OriginalFileName="curl.exe")
    assert _task("l4").accept[0] == _d(curl)["OriginalFileName"] and not _d(curl)["Image"].endswith("curl.exe")
    assert _d(curl)["Hashes"] == "SHA256=" + _d(_ev(26, IsExecutable="true")[0])["Hashes"].split("=")[1]
    (dns,) = _ev(22, ProcessGuid=_d(curl)["ProcessGuid"])
    assert _d(dns)["QueryName"] == _task("l5").accept[0] and corp.EXFIL_IP in _d(dns)["QueryResults"]           # l5
    created = [_d(e)["TargetFilename"] for e in _ev(11)]
    assert _task("l6").accept[0] in created and "fin_q4.zip" in next(
        _d(e)["CommandLine"] for e in _ev(1) if _task("l6").accept[0] in _d(e)["CommandLine"])                  # l6
    smb = [e for e in _ev(3, Image="System", DestinationPort="445") if e.time.startswith("2026-11-18T10:10")]
    copy = [e for e in _ev(1) if "fin_q4.zip" in _d(e)["CommandLine"]]
    assert len(smb) == 1 and len(copy) == 1 and copy[0].time < smb[0].time < copy[0].time[:20] + "9Z"          # l7
    v2 = _ev(7, ProcessId="8196")
    assert len(v2) == 1 and "1.0.0.0" in _d(v2[0])["ImageLoaded"]                                              # l8
    assert "1.0.0.0" not in _d(_ev(7, ProcessId="8212")[0])["ImageLoaded"]
    (lsass,) = _ev(10)
    assert _d(lsass)["GrantedAccess"] == "0x1000" and _d(lsass)["SourceImage"].endswith("MsMpEng.exe")          # l9
    assert not [e for e in S.events if e.eid in (3, 22) and _d(e)["ProcessId"] == "8196"]                       # l10
    assert _ev(5, ProcessId="8196")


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
    assert d["lab"]["events"]["computer"] == "WS-FIN-07.cdslab.example"
    assert not SECRET_KEYS & set(_keys(d["lab"])) and d["soc"] is None
    assert all(t["hint"] == "" for t in d["lab"]["tasks"] if t["level"] == "advanced")
    assert c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)}).json()["passed"]
    d = c.get(BASE).json()
    assert d["soc"]["level"] == "advanced" and not SECRET_KEYS & set(_keys(d["soc"]))


def test_full_pass_awards_windows_xp(analyst_client, db):
    c = analyst_client
    _pass_lessons(c)
    r = c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)})
    assert r.json()["passed"] and r.json()["correct"] == len(M.lab)
    r = c.post(f"{BASE}/soc", json={"answers": _answers(M.soc.tasks),
                                     "conclusion": "Renamed curl T1036.003, exfil T1048.002 to 203.0.113.77, Critical."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), corp.PAYLOAD["sha256"].upper())
    assert engine.task_correct(_task("l4"), " CURL.EXE ") and engine.task_correct(_task("l6"), "q4.bin")
    assert engine.task_correct(_task("l5"), "203.0.113.77") and not engine.task_correct(_task("l3"), "445")
