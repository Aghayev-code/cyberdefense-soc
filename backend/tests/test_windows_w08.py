"""Windows Event Logs, module W8 (Persistence Detection): content shape, the WS-FIN-07 persistence slice, lab answers derived
from the dataset, consistency with W1 and W5–W7, answer secrecy before submission and a full pass through the API."""
import json
import re

from app.models import User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks.windows.hostdata import SYSMON_OPERATIONAL, TASK_OPERATIONAL, WS_FIN_07
from app.training.tracks.windows.ws_fin_07_persistence import WS_FIN_07_PERSISTENCE as P
from app.training.tracks.windows.ws_fin_07_process import WS_FIN_07_PROCESS
from app.training.tracks.windows.ws_fin_07_sysmon import WS_FIN_07_SYSMON

BASE = "/api/learning/tracks/windows/win-persistence"
M = registry.get("windows").by_key["win-persistence"]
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


def _ev(eid, channel=None):
    return [e for e in P.events if e.eid == eid and (channel is None or e.channel == channel)]


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 8 and M.events is P and M.category == "persistence"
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
    assert P.computer == WS_FIN_07.computer
    assert [e.time for e in P.events] == sorted(e.time for e in P.events)
    for ch in {e.channel for e in P.events}:
        rids = [e.rid for e in P.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch
    assert {e.channel for e in P.events} == {"Security", "System", SYSMON_OPERATIONAL}
    assert not next(g for g in P.logs if g.name == TASK_OPERATIONAL).enabled
    # every process created in the slice (conhost aside) also ends in it
    for e in _ev(4688):
        if _d(e)["NewProcessName"].endswith("conhost.exe"):
            continue
        pid = int(_d(e)["NewProcessId"], 16)
        (end,) = [x for x in _ev(4689) if _d(x)["ProcessId"] == _d(e)["NewProcessId"]]
        assert e.time < end.time, pid
    # the 4702 was written by the schtasks process while it ran
    (upd,) = _ev(4702)
    sch = next(e for e in _ev(4688) if _d(e)["NewProcessName"].endswith("schtasks.exe"))
    sch_end = next(e for e in _ev(4689) if _d(e)["ProcessId"] == _d(sch)["NewProcessId"])
    assert int(_d(sch)["NewProcessId"], 16) == int(_d(upd)["ClientProcessId"]) and sch.time < upd.time < sch_end.time


def test_dataset_matches_earlier_modules():
    w1 = [e for e in WS_FIN_07.events if e.eid == 4698]
    assert w1 and w1[0] in P.events
    assert all(e in P.events for e in WS_FIN_07.events if e.channel == "System")
    assert max(e.time for e in WS_FIN_07_SYSMON.events) < min(e.time for e in _ev(4688))      # after W7's slice
    assert max(e.rid for e in WS_FIN_07_PROCESS.events) < min(e.rid for e in _ev(4688))      # after W5's records
    sysmon_new = [e for e in P.events if e.channel == SYSMON_OPERATIONAL and e.time > "2026-11-18T10"]
    assert min(e.rid for e in sysmon_new) > max(e.rid for e in WS_FIN_07_SYSMON.events)
    implant = hex(5212)
    assert all(_d(e)["ProcessId"] == implant for e in _ev(4688) if _d(e)["NewProcessName"].endswith("cmd.exe"))
    assert any(e.mitre == "T1547.001" for e in corp.STORY)


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(P))
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")


def test_lab_answers_match_the_dataset():
    tasks = {_d(e)["TaskName"]: e for e in _ev(4698)}
    assert _task("l1").accept[0] in tasks and "LogonTrigger" in _d(tasks[_task("l1").accept[0]])["TaskContent"]  # l1
    runs = [e for e in _ev(13) if "\\CurrentVersion\\Run\\" in _d(e)["TargetObject"]]
    mal = [e for e in runs if _d(e)["Image"].endswith("reg.exe")]
    assert len(mal) == 1 and _d(mal[0])["TargetObject"].endswith("\\" + _task("l2").accept[0])                 # l2
    assert _task("l3").accept[0] in _d(mal[0])["Details"]                                                     # l3
    copy = next(e for e in _ev(4688) if "copy" in _d(e)["CommandLine"])
    assert corp.PAYLOAD["path"] in _d(copy)["CommandLine"] and _task("l3").accept[0] in _d(copy)["CommandLine"]  # l4
    assert any(_d(e)["TargetFilename"] == _task("l3").accept[0] for e in _ev(11))
    (upd,) = _ev(4702)
    assert f"PT{_task('l5').accept[0]}M" in _d(upd)["TaskContentNew"] and "LogonTrigger" not in _d(upd)["TaskContentNew"]  # l5
    (svc,) = _ev(7045)
    assert "Program Files (x86)\\Microsoft\\EdgeUpdate" in _d(svc)["ImagePath"]                                 # l6
    sch = next(e for e in _ev(4688) if int(_d(e)["NewProcessId"], 16) == int(_d(upd)["ClientProcessId"]))
    assert _d(sch)["NewProcessName"].lower().endswith(_task("l7").accept[0])                                      # l7
    sc = next(e for e in _ev(4688) if _d(e)["NewProcessName"].endswith("sc.exe"))
    assert next(e for e in _ev(4689) if _d(e)["ProcessId"] == _d(sc)["NewProcessId"]).message.count("0x5")      # l8
    assert "UpdSyncSvc" not in json.dumps([_d(e) for e in _ev(7045)])
    assert not [e for e in P.events if e.channel == TASK_OPERATIONAL]                                            # l9
    good = [e for e in runs if e not in mal]
    assert len(good) == 1 and _d(good[0])["Image"].endswith("OneDrive.exe") and "/background" in _d(good[0])["Details"]  # l10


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
                                     "conclusion": "UpdSyncTask T1053.005, Run OneDriveUpdate T1547.001, service failed 0x5."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), "updsynctask") and engine.task_correct(_task("l2"), " onedriveupdate ")
    assert engine.task_correct(_task("l5"), "30") and not engine.task_correct(_task("l2"), "OneDrive")
