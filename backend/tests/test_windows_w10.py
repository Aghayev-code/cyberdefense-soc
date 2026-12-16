"""Windows Event Logs, module W10 (Windows SOC Capstone): content shape, the merged WS-FIN-07 dataset, lab answers derived
from it, consistency with the earlier slices, the incident report rubric (model report passes, decoys and wrong verdicts
cost points, nothing leaks before submission), the full pass and the Windows track certificate."""
import json
import re

from app.models import User, XpEntry
from app.training.labdata import cds_corp as corp
from app.training.tracks import engine, registry
from app.training.tracks import report as rubric
from app.training.tracks.windows.hostdata import PS_OPERATIONAL, SYSMON_OPERATIONAL, WS_FIN_07
from app.training.tracks.windows.ws_fin_07_capstone import SHELL_PID, WS_FIN_07_CAPSTONE as P
from app.training.tracks.windows.ws_fin_07_persistence import WS_FIN_07_PERSISTENCE
from app.training.tracks.windows.ws_fin_07_powershell import WS_FIN_07_POWERSHELL
from app.training.tracks.windows.ws_fin_07_process import WS_FIN_07_PROCESS
from app.training.tracks.windows.ws_fin_07_sysmon import WS_FIN_07_SYSMON

BASE = "/api/learning/tracks/windows/win-capstone"
M = registry.get("windows").by_key["win-capstone"]
SECRET_KEYS = {"accept", "correct", "explanation", "model_answer", "key_points", "solution", "model_report", "not_iocs"}
MODEL = dict(M.report.model)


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
    assert M.status == "ready" and M.num == 10 and M.events is P and M.category == "capstone" and M.report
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
    assert set(MODEL) == set(rubric.KEYS)


def test_dataset_is_consistent_and_contains_every_slice():
    assert P.computer == WS_FIN_07.computer
    assert [e.time for e in P.events] == sorted(e.time for e in P.events)
    for ch in {e.channel for e in P.events}:
        rids = [e.rid for e in P.events if e.channel == ch]
        assert rids == sorted(rids) and len(set(rids)) == len(rids), ch
    for s in (WS_FIN_07, WS_FIN_07_PROCESS, WS_FIN_07_POWERSHELL, WS_FIN_07_SYSMON, WS_FIN_07_PERSISTENCE):
        assert all(e in P.events for e in s.events)
    for g in P.logs:
        assert g.records >= sum(1 for e in P.events if e.channel == g.name), g.name
    # every Sysmon process creation of the implant's children has its Security 4688 with the same command line
    sec = {(int(_d(e)["NewProcessId"], 16), _d(e)["CommandLine"]) for e in _ev(4688, "Security")}
    for e in _ev(1, SYSMON_OPERATIONAL):
        if _d(e).get("ParentProcessId") == "5212":
            assert (int(_d(e)["ProcessId"]), _d(e)["CommandLine"]) in sec, _d(e)["CommandLine"]
    # the beacon runs until the host is isolated
    beacons = [e for e in _ev(3, SYSMON_OPERATIONAL) if _d(e)["DestinationIp"] == corp.C2_IP and _d(e)["Image"] == corp.PAYLOAD["path"]]
    assert max(e.time for e in beacons) < "2026-11-18T10:39" and max(e.time for e in beacons) > "2026-11-18T10:38"


def test_dataset_is_synthetic_only():
    text = json.dumps(engine.event_set(P))
    for host in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|ru|io|xyz|info|biz)\b", text, re.I)) - {"schemas.microsoft.com"}:
        raise AssertionError(f"real-looking domain in the dataset: {host}")


def test_lab_answers_match_the_dataset():
    ps = next(e for e in _ev(1, SYSMON_OPERATIONAL) if "-EncodedCommand" in _d(e)["CommandLine"])
    assert _d(ps)["ParentImage"].upper().endswith(_task("l1").accept[0])                                       # l1
    made = [e for e in _ev(11, SYSMON_OPERATIONAL) if _d(e)["TargetFilename"].endswith(_task("l2").accept[0])]
    assert made and _d(made[0])["ProcessId"] == _d(ps)["ProcessId"]                                               # l2
    assert any(_d(e)["QueryName"] == _task("l3").accept[0] for e in _ev(22, SYSMON_OPERATIONAL))                  # l3
    upd = next(e for e in _ev(1, SYSMON_OPERATIONAL) if _d(e)["Image"] == corp.PAYLOAD["path"])
    assert _d(upd)["ProcessId"] == _task("l4").accept[0] and hex(5212).upper().endswith("145C")                  # l4
    assert any(_d(e)["DestinationIp"] == _task("l5").accept[0] and _d(e)["Image"].endswith("msedgeupd.exe")
               for e in _ev(3, SYSMON_OPERATIONAL))                                                               # l5
    wevt = [e for e in _ev(4689, "Security") if _d(e)["ProcessName"].endswith("wevtutil.exe")]
    assert len(wevt) == 1 and _d(wevt[0])["Status"] == "0x5" and not _ev(1102)                                    # l6
    blocks = [e for e in _ev(4104, PS_OPERATIONAL) if e.pid == SHELL_PID]
    assert _task("l7").accept[0] in _d(blocks[0])["ScriptBlockText"] and "New-PSSession" in _d(blocks[0])["ScriptBlockText"]  # l7
    assert str(SHELL_PID) == _task("l8").accept[0]                                                                # l8
    texts = " ".join(_d(e)["ScriptBlockText"] for e in blocks)
    for cmd in ("Set-MpPreference", "Remove-Item", "wevtutil cl Security", "auditpol"):
        assert cmd in texts, cmd
    assert any(_d(e)["TaskName"] == corp.SCHEDULED_TASK for e in _ev(4702))                                       # l9
    assert any(_d(e)["TargetObject"].endswith("\\OneDriveUpdate") for e in _ev(13, SYSMON_OPERATIONAL))
    assert not [e for e in _ev(7045) if "UpdSync" in json.dumps(_d(e))]
    ccm = next(e for e in _ev(4688, "Security") if "HardwareInventory.ps1" in _d(e)["CommandLine"])               # l10
    assert _d(ccm)["SubjectUserName"].endswith("$") or _d(ccm)["ProcessId"] != "0x145c"


def test_report_rubric_on_the_model_report():
    r = rubric.grade(M.report, MODEL)
    assert r["passed"] and r["score"] >= 95, r
    # decoys, wrong techniques, contradicting verdict and local times all cost points
    bad = {**MODEL, "iocs": MODEL["iocs"] + "\nip 10.20.10.40\nfile MicrosoftEdgeUpdate.exe",
           "mitre": MODEL["mitre"] + ", T1486", "conclusion": "True positive, amma bəlkə false positive."}
    rb = rubric.grade(M.report, bad)
    assert rb["score"] < r["score"]
    local = {**MODEL, "timeline": re.sub(r"\b(0[89]|10):", lambda m: f"{int(m.group(1)) + 4}:", MODEL["timeline"])}
    assert rubric.grade(M.report, local)["score"] < r["score"]


def _pass_lessons(c):
    for ls in M.lessons:
        r = c.post(f"{BASE}/lessons/{ls.key}/check", json={"answers": {q.id: q.correct for q in ls.questions}})
        assert r.status_code == 200 and r.json()["passed"], ls.key


def _answers(tasks):
    return {t.id: (t.correct if t.kind == "choice" else t.accept[0]) for t in tasks}



def test_public_views_hide_answers_and_the_rubric(analyst_client):
    c = analyst_client
    d = c.get(BASE).json()
    assert d["lab"] is None and d["soc"] is None and not SECRET_KEYS & set(_keys(d["theory"]))
    raw = json.dumps(d)
    for secret in (MODEL["summary"][:40], MODEL["actions"][:30], "SCCM inventar skriptidir"):
        assert secret not in raw, secret
    _pass_lessons(c)
    d = c.get(BASE).json()
    assert d["lab"]["events"]["computer"] == WS_FIN_07.computer and len(d["lab"]["events"]["events"]) == len(P.events)
    assert not SECRET_KEYS & set(_keys(d["lab"])) and d["soc"] is None
    assert all(t["hint"] == "" for t in d["lab"]["tasks"] if t["level"] == "advanced")
    assert c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)}).json()["passed"]
    d = c.get(BASE).json()
    assert d["soc"]["level"] == "advanced" and not SECRET_KEYS & set(_keys(d["soc"]))
    assert d["report"]["open"] is False and not SECRET_KEYS & set(_keys(d["report"]))


def test_full_pass_report_xp_and_windows_certificate(analyst_client, db):
    c = analyst_client
    _pass_lessons(c)
    assert c.post(f"{BASE}/lab", json={"answers": _answers(M.lab)}).json()["passed"]
    r = c.post(f"{BASE}/soc", json={"answers": _answers(M.soc.tasks),
                                     "conclusion": "Phishing → implant → svc_backup → exfiltration 203.0.113.77. True positive, Critical."})
    assert r.status_code == 200 and r.json()["passed"]
    st = c.get(BASE).json()
    assert st["report_open"] is True and st["completed"] is False
    r = c.post(f"{BASE}/report/submit", json={"sections": MODEL}).json()
    assert r["passed"] and r["model_report"] and {x["value"] for x in r["not_iocs"]} >= {"10.20.10.40"}
    st = c.get(BASE).json()
    assert st["completed"] is True and st["report_passed"] is True
    user = db.query(User).filter_by(username="j.analyst").one()
    c.get("/api/performance/me")
    xp = db.query(XpEntry).filter_by(user_id=user.id, source_type="windows").all()
    assert sum(x.points for x in xp) == 5 * len(M.lessons) + engine.XP_LAB + engine.XP_SOC + engine.XP_REPORT
    cert = c.get("/api/learning/tracks/windows/certificate").json()
    assert cert["earned"] is False and cert["modules_total"] == 10


def test_text_answers_are_tolerant():
    assert engine.task_correct(_task("l1"), "winword.exe") and engine.task_correct(_task("l4"), "0x145c")
    assert engine.task_correct(_task("l7"), "CDSLAB\\svc_backup") and not engine.task_correct(_task("l3"), "upload-cdn-sync.example")
