"""Windows Event Logs, module W5 (Process Creation and Execution): content shape, the WS-FIN-07 process slice, lab answers
derived from the dataset, consistency with W1–W4, answer secrecy before submission and a full pass through the API."""
import json
import re

from app.models import User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks.windows.dc_01 import DC_01
from app.training.tracks.windows.dc_01_kerberos import DC_01_KERBEROS
from app.training.tracks.windows.hostdata import WS_FIN_07, hexid
from app.training.tracks.windows.ws_fin_07_process import IMPLANT_PID, WS_FIN_07_PROCESS as P

BASE = "/api/learning/tracks/windows/win-process"
M = registry.get("windows").by_key["win-process"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution"}
UPD = corp.PAYLOAD["path"]
CMD = "C:\\Windows\\System32\\cmd.exe"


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


def _created():
    return [e for e in P.events if e.eid == 4688]


def _implant_cmds():
    return [e for e in _created() if _d(e)["ParentProcessName"] == UPD]


def test_module_is_ready_with_full_shape():
    assert M.status == "ready" and M.num == 5 and M.events is P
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
    assert P.computer == WS_FIN_07.computer and P.utc_offset == WS_FIN_07.utc_offset
    assert [e.time for e in P.events] == sorted(e.time for e in P.events)
    rids = [e.rid for e in P.events]
    assert rids == sorted(rids) and len(set(rids)) == len(rids)
    assert rids[0] > max(e.rid for e in WS_FIN_07.events if e.channel == "Security")      # continues after W1
    for e in P.events:
        assert re.fullmatch(r"2026-11-18T(09|10):\d\d:\d\d\.\d{3}Z", e.time) and e.time < "2026-11-18T10:06"
        assert e.eid in (4688, 4689) and e.level == 0 and e.keywords == "Audit Success"
    # Windows PIDs are multiples of four; every 4688 has a command line; every 4689 ends a process created here
    known = {int(_d(e)["NewProcessId"], 16): e for e in _created()}
    assert all(pid % 4 == 0 for pid in known) and len(known) == len(_created())
    assert all(_d(e)["CommandLine"] for e in _created())
    for e in P.events:
        if e.eid == 4689:
            start = known[int(_d(e)["ProcessId"], 16)]
            assert start.time < e.time and _d(start)["NewProcessName"] == _d(e)["ProcessName"]
    # every parent is either created earlier in the slice or a process that existed before it (W1 / boot)
    before = {IMPLANT_PID, 3896, 9120, 2840, 1288, 1124}
    for e in _created():
        ppid = int(_d(e)["ProcessId"], 16)
        assert ppid in before or (ppid in known and known[ppid].time < e.time), e.rid
    # the implant runs as a.karimova with a limited Medium token; SYSTEM work shows the computer account
    for e in _created():
        d = _d(e)
        if d["SubjectUserName"] == "a.karimova":
            assert d["MandatoryLabel"] == "S-1-16-8192" and d["TokenElevationType"] == "%%1938"
        else:
            assert d["SubjectUserName"] == "WS-FIN-07$" and d["SubjectUserSid"] == "S-1-5-18" and d["SubjectLogonId"] == "0x3E7"


def test_dataset_matches_w1_to_w4():
    w1 = next(e for e in WS_FIN_07.events if e.eid == 4688 and _d(e)["NewProcessName"] == UPD)
    assert _d(w1)["NewProcessId"] == hexid(IMPLANT_PID)
    assert all(_d(e)["CommandLine"] == "" for e in WS_FIN_07.events if e.eid == 4688)            # W1: no command line yet
    first = lambda pred, es: next(e.time for e in es if pred(e))  # noqa: E731
    cmd = lambda s: first(lambda e: s in _d(e)["CommandLine"], _implant_cmds())  # noqa: E731
    brute = first(lambda e: e.eid == 4771 and e.time > "2026-11-18T09:00", DC_01.events)
    roast = first(lambda e: e.eid == 4769 and _d(e)["TicketEncryptionType"] == "0x17", DC_01_KERBEROS.events)
    backup = first(lambda e: e.eid == 4768 and _d(e)["TargetUserName"] == "svc_backup" and "10.20.30.47" in _d(e)["IpAddress"],
                   DC_01_KERBEROS.events)
    assert cmd("net accounts") < brute and cmd("setspn") < roast and cmd("svc_backup") < backup
    assert cmd("nltest") < "2026-11-18T09:02:10"                                                    # before the spray (W2)
    assert [s.time for s in corp.STORY] == sorted(s.time for s in corp.STORY)


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(P))
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")
    assert not re.search(r"https?://", text)


def test_lab_answers_match_the_dataset():
    cmds = [e for e in _created() if _d(e)["NewProcessName"] == CMD]
    assert {_d(e)["ParentProcessName"].split("\\")[-1] for e in cmds} == {_task("l1").accept[0]}           # l1
    assert str(len(_implant_cmds())) == _task("l2").accept[0]                                             # l2
    assert {_d(e)["SubjectUserName"] for e in _implant_cmds()} == {_task("l3").accept[0]}                 # l3
    l5 = [e for e in _implant_cmds() if "09:11" <= e.time[11:16] < "09:12"]
    assert len(l5) == 1 and "net accounts /domain" in _d(l5[0])["CommandLine"] and "net accounts" in _task("l5").options[_task("l5").correct]
    assert any(_d(e)["NewProcessName"].endswith("\\" + _task("l6").accept[0]) for e in _created())        # l6
    ps = [e for e in _created() if _d(e)["NewProcessName"].endswith("powershell.exe")]
    assert len(ps) == 1 and _d(ps[0])["ParentProcessName"].endswith("CcmExec.exe") and "Bypass" in _d(ps[0])["CommandLine"]
    use = [e for e in _implant_cmds() if " use " in _d(e)["CommandLine"]]
    assert len(use) == 1 and _task("l8").accept[1] in _d(use[0])["CommandLine"] and "svc_backup" in _d(use[0])["CommandLine"]
    assert not any("spray" in _d(e)["CommandLine"].lower() for e in _created())                          # l10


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
                                     "conclusion": "upd_sync.exe implant, kəşfiyyat T1201, svc_backup parolu loglarda."})
    body = r.json()
    assert r.status_code == 200 and body["passed"] and len(body["solution"]) == len(M.soc.solution)
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), " UPD_SYNC.EXE ") and engine.task_correct(_task("l6"), "setspn")
    assert engine.task_correct(_task("l8"), "backup$") and not engine.task_correct(_task("l2"), "11")
    assert engine.task_correct(M.soc.tasks[0], "0x145C")
