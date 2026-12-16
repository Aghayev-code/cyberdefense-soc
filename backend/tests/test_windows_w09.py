"""Windows Event Logs, module W9 (Log Tampering and Audit Policies): content shape, the SRV-FS-01 tampering slice, lab answers
derived from the dataset, consistency with W2 and W6, answer secrecy before submission and a full pass through the API."""
import json
import re

from app.models import User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks.windows.hostdata import DEFENDER_OPERATIONAL
from app.training.tracks.windows.srv_fs_01 import SRV_FS_01
from app.training.tracks.windows.srv_fs_01_tampering import SRV_FS_01_TAMPERING as P

BASE = "/api/learning/tracks/windows/win-tampering"
M = registry.get("windows").by_key["win-tampering"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}
OPERATIONAL = "Microsoft-Windows-PowerShell/Operational"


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


def _ev(eid, channel=None):
    return [e for e in P.events if e.eid == eid and (channel is None or e.channel == channel)]


def _log(name):
    return next(g for g in P.logs if g.name == name)


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 9 and M.events is P and M.category == "persistence"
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
    assert P.computer == SRV_FS_01.computer
    assert [e.time for e in P.events] == sorted(e.time for e in P.events)
    for ch in {e.channel for e in P.events}:
        rids = [e.rid for e in P.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch
    # the cleared logs restart at record 1 and their properties agree with the events
    for name in ("Security", "Windows PowerShell"):
        evs = [e for e in P.events if e.channel == name]
        assert evs[0].rid == 1 and _log(name).records == len(evs)
        assert _log(name).oldest[:19] == evs[0].time[:19], name
    (clr,) = _ev(1102)
    assert clr.rid == 1 and _d(clr)["SubjectLogonId"] == "0x7C21A40"
    (c104,) = _ev(104)
    assert c104.time < clr.time and _d(c104)["Channel"] == "Windows PowerShell"
    # the never-cleared operational log reaches back before the incident
    assert _log(OPERATIONAL).oldest < "2026-11-18" and _log("System").oldest < "2026-11-18"


def test_dataset_matches_earlier_modules():
    assert all(e in P.events for e in SRV_FS_01.events if e.channel == "System")
    ops = [e for e in P.events if e.channel == OPERATIONAL]
    assert ops[0].time.startswith("2026-11-18T10:07:07")                     # W6's compress block survives
    assert any("Compress-Archive" in _d(e).get("ScriptBlockText", "") for e in ops)
    assert any(e.mitre == "T1070.001" and e.host == "SRV-FS-01" for e in corp.STORY)


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(P))
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")


def test_lab_answers_match_the_dataset():
    (clr,) = _ev(1102)
    assert _d(clr)["SubjectUserName"] == _task("l1").accept[0]                                                 # l1
    (c104,) = _ev(104)
    assert _d(c104)["Channel"] == _task("l2").accept[0] and _d(c104)["SubjectUserName"] == "svc_backup"     # l2
    first, second = _ev(4719)
    assert _d(first)["SubcategoryId"] and _task("l3").accept[0] in first.message                              # l3
    assert "Other Object Access Events" in second.message
    assert {e.eid for e in P.events if e.channel == DEFENDER_OPERATIONAL} >= {5001, 5007}                      # l4
    assert any("DisableRealtimeMonitoring" in _d(e).get("ScriptBlockText", "") for e in _ev(4104))
    assert any(_task("l5").accept[0] in _d(e).get("ScriptBlockText", "") and "Remove-Item" in _d(e)["ScriptBlockText"]
               for e in _ev(4104))                                                                         # l5
    (start,) = _ev(4688)
    ends = _ev(4689, "Security")
    assert start.time < first.time and "Process Creation" in _d(start)["CommandLine"]                       # l6 / l10
    late = [e for e in ends if e.time > first.time and _d(e)["ProcessId"] != _d(start)["NewProcessId"]]
    assert len(late) == 1 and late[0].time > second.time
    assert _d(start)["SubjectUserName"] == "svc_backup" and _d(start)["ParentProcessName"].endswith("wsmprovhost.exe")
    assert _d(first)["SubjectUserName"].endswith("$")
    assert not [e for e in _ev(4688) if e.time > first.time]
    assert P.events[[e.channel for e in P.events].index("Security")] is clr                                   # l7
    ops = [e for e in P.events if e.channel == OPERATIONAL]
    assert _task("l8").accept[0] == OPERATIONAL and any("wevtutil" in _d(e).get("ScriptBlockText", "") for e in ops)  # l8
    assert any("auditpol" in _d(e).get("ScriptBlockText", "") for e in ops)
    classic = [e for e in P.events if e.channel == "Windows PowerShell"]
    assert [e.eid for e in classic] == [403] and classic[0].time > c104.time                                  # l9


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
    assert d["lab"]["events"]["computer"] == SRV_FS_01.computer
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
                                     "conclusion": "svc_backup cleared Security (1102) T1070.001, disabled audit 4719 T1562.002."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), "SVC_BACKUP") and engine.task_correct(_task("l2"), " windows powershell ")
    assert engine.task_correct(_task("l8"), "PowerShell/Operational") and not engine.task_correct(_task("l2"), "Security")
