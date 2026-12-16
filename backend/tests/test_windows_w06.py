"""Windows Event Logs, module W6 (PowerShell Logging): content shape, the WS-FIN-07 PowerShell slice, lab answers derived
from the dataset, consistency with W1 and W5, answer secrecy before submission and a full pass through the API."""
import json
import re

from app.models import User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks.windows.hostdata import (ENCODED, PS_OPERATIONAL, WINDOWS_POWERSHELL, WINRM_OPERATIONAL, WS_FIN_07)
from app.training.tracks.windows.ws_fin_07_powershell import WS_FIN_07_POWERSHELL as P
from app.training.tracks.windows.ws_fin_07_process import WS_FIN_07_PROCESS

BASE = "/api/learning/tracks/windows/win-powershell"
M = registry.get("windows").by_key["win-powershell"]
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


def _ev(channel, eid):
    return [e for e in P.events if e.channel == channel and e.eid == eid]


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 6 and M.events is P
    assert len(M.lessons) >= 8 and len({ls.key for ls in M.lessons}) == len(M.lessons)
    for ls in M.lessons:
        assert len(ls.sections) >= 3 and len(ls.questions) >= 3, ls.key
        for q in ls.questions:
            assert 0 <= q.correct < len(q.options), (ls.key, q.id)
    assert sum(1 for ls in M.lessons for q in ls.questions if q.context) >= 4
    assert len(M.lab) == 10 and {t.level for t in M.lab} == set(engine.LEVELS)
    for t in M.lab + M.soc.tasks:
        assert (0 <= t.correct < len(t.options)) if t.kind == "choice" else t.accept, t.id
    assert M.soc.level == "intermediate" and len(M.soc.solution) >= 5
    assert len(M.ext) >= 2 and any(e.required for e in M.ext) and any(not e.required for e in M.ext)
    for _, body in M.soc.evidence:
        assert all(len(line) <= 72 for line in body.splitlines())


def test_dataset_is_consistent():
    assert P.computer == WS_FIN_07.computer
    assert [e.time for e in P.events] == sorted(e.time for e in P.events)
    assert {e.channel for e in P.events} == {PS_OPERATIONAL, WINDOWS_POWERSHELL, WINRM_OPERATIONAL}
    assert {g.name for g in P.logs} >= {e.channel for e in P.events}
    for ch in {e.channel for e in P.events}:
        rids = [e.rid for e in P.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch
    # W1's PowerShell events are reused unchanged; Module Logging (4103) only after the GPO at 08:59
    w1 = [e for e in WS_FIN_07.events if e.channel == PS_OPERATIONAL]
    assert all(e in P.events for e in w1)
    assert all(e.time > "2026-11-18T08:59" for e in _ev(PS_OPERATIONAL, 4103))
    # every engine start has a stop of the same host application; 4104/4103 never fall inside the 2.0 session
    starts, stops = _ev(WINDOWS_POWERSHELL, 400), _ev(WINDOWS_POWERSHELL, 403)
    assert [_d(e)["HostApplication"] for e in starts] == [_d(e)["HostApplication"] for e in stops]
    v2 = [(a, b) for a, b in zip(starts, stops) if _d(a)["EngineVersion"] == "2.0"]
    assert len(v2) == 1
    a, b = v2[0]
    assert not [e for e in P.events if e.channel == PS_OPERATIONAL and a.time <= e.time <= b.time]
    # every 4104/4103 falls inside a 5.1 session of the same process
    for e in P.events:
        if e.channel == PS_OPERATIONAL and e.eid in (4103, 4104):
            assert any(s.time <= e.time <= t.time and s.pid == e.pid for s, t in zip(starts, stops)), e.rid


def test_dataset_matches_earlier_modules():
    assert any(_d(e)["HostApplication"].endswith(ENCODED) for e in _ev(WINDOWS_POWERSHELL, 400))      # W1 08:51
    ccm = next(e for e in WS_FIN_07_PROCESS.events if e.eid == 4688 and "CCM" in _d(e)["CommandLine"])   # W5 09:08
    assert any(_d(e)["HostApplication"] == _d(ccm)["CommandLine"] for e in _ev(WINDOWS_POWERSHELL, 400))
    assert all(e.time >= "2026-11-18T10:06" for e in _ev(WINDOWS_POWERSHELL, 400) if "/s/r.ps1" in _d(e)["HostApplication"])
    assert max(e.time for e in WS_FIN_07_PROCESS.events) < "2026-11-18T10:06"                        # after W5's slice
    assert "Backup@2019" in next(e for e in WS_FIN_07_PROCESS.events if "svc_backup" in _d(e).get("CommandLine", "")).message


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(P))
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")
    assert all(u.split("/")[2].endswith(".example") for u in re.findall(r"https?://[^\s'\"]+", text))
    assert corp.C2_DOMAIN.endswith(".example")


def test_lab_answers_match_the_dataset():
    cradle = [e for e in _ev(WINDOWS_POWERSHELL, 400) if _d(e)["EngineVersion"] != "2.0" and "DownloadString" in _d(e)["HostApplication"]]
    assert len(cradle) == 1 and _task("l1").accept[0] in _d(cradle[0])["HostApplication"]                        # l1
    winrm = _ev(WINRM_OPERATIONAL, 6)
    assert len(winrm) == 1 and _task("l2").accept[1] in winrm[0].message                                        # l2, l9
    assert winrm[0].pid == cradle[0].pid
    cred = next(e for e in _ev(PS_OPERATIONAL, 4103) if "PSCredential" in e.message and "ArgumentList" in e.message)
    assert _task("l3").accept[1] in cred.message                                                                # l3
    w1 = next(e for e in _ev(PS_OPERATIONAL, 4104) if e.time.startswith("2026-11-18T08:51"))
    assert _task("l4").accept[0] in _d(w1)["ScriptBlockText"]                                                     # l4
    r = [e for e in _ev(PS_OPERATIONAL, 4104) if "Invoke-Command" in _d(e)["ScriptBlockText"]]
    assert len(r) == 1 and r[0].level == 5 and _d(r[0])["Path"] == ""                                            # l5, l6
    assert _task("l7").accept[0] in _d(r[0])["ScriptBlockText"]                                                  # l7
    v2 = next(e for e in _ev(WINDOWS_POWERSHELL, 400) if _d(e)["EngineVersion"] == "2.0")
    assert v2.time[11:19] == "10:06:58"                                                                          # l8
    ccm = [e for e in P.events if e.channel == PS_OPERATIONAL and e.eid in (4103, 4104) and e.user.endswith("SYSTEM")
           and e.time.startswith("2026-11-18T09:08")]
    assert ccm and all("Get-CimInstance" in e.message or "Export-Clixml" in e.message for e in ccm)            # l10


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
    assert d["soc"]["level"] == "intermediate" and not SECRET_KEYS & set(_keys(d["soc"]))


def test_full_pass_awards_windows_xp(analyst_client, db):
    c = analyst_client
    _pass_lessons(c)
    r = c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)})
    assert r.json()["passed"] and r.json()["correct"] == len(M.lab)
    r = c.post(f"{BASE}/soc", json={"answers": _answers(M.soc.tasks),
                                     "conclusion": "Cradle T1059.001, remoting T1021.006, fin_q4.zip staging, Critical."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), " R.PS1 ") and engine.task_correct(_task("l2"), "srv-fs-01.cdslab.example")
    assert engine.task_correct(_task("l7"), "fin_q4.zip") and not engine.task_correct(_task("l3"), "a.karimova")
