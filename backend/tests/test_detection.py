import random
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.core.config import get_settings
from app.core.enums import DataOrigin, LogCategory
from app.detection.builtin import NATIVE_RULES
from app.detection.conditions import RuleError, compile_condition, compile_selection, split_condition
from app.detection.engine import find_windows, run_detection, sync_native_rules
from app.detection.sigma import parse_rule
from app.ingestion import generator
from app.ingestion.pipeline import IngestRequest, ingest
from app.models import Alert, AuditLog, DetectionRule, Event, SimulatedActivity, alert_events
from app.services.detection import detect_after_ingest
from app.simulation.inject import inject, tag_events
from app.simulation.patterns import PATTERNS

T0 = datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------- condition language

def test_selection_modifiers_and_case_insensitivity():
    sel = compile_selection("s", {"CommandLine|contains": ["-enc", "bypass"], "Image|endswith": "\\powershell.exe"})
    assert sel({"command_line": "powershell -ExecutionPolicy BYPASS", "process_name": "C:\\X\\PowerShell.exe"})
    assert not sel({"command_line": "powershell -File a.ps1", "process_name": "C:\\X\\powershell.exe"})
    assert compile_selection("s", {"source_ip|cidr": "10.0.0.0/8"})({"source_ip": "10.20.1.5"})
    assert not compile_selection("s", {"source_ip|cidr": "10.0.0.0/8"})({"source_ip": "not-an-ip"})
    assert compile_selection("s", {"bytes_out|gte": 100})({"bytes_out": 100})
    assert compile_selection("s", {"url|contains|all": ["../", "passwd"]})({"url": "/x/../etc/passwd"})
    assert not compile_selection("s", {"url|contains|all": ["../", "passwd"]})({"url": "/x/../etc/hosts"})
    assert compile_selection("s", {"username": None})({"username": ""})
    assert compile_selection("s", {"GroupName|contains": "admin"})({"extra": {"GroupName": "Domain Admins"}})
    assert compile_selection("s", {"EventID": 4625})({"event_code": "4625"})  # Sigma field name -> normalized
    assert compile_selection("s", [{"action": "a"}, {"action": "b"}])({"action": "B"})
    assert compile_selection("s", {"hostname": "WS-*"})({"hostname": "ws-014"})


@pytest.mark.parametrize("body,msg", [
    ({"x|base64": "a"}, "unsupported modifier"),
    ({"x|re": "("}, "invalid regular expression"),
    ({"x|gt": "abc"}, "needs a number"),
    ({"x": {"nested": 1}}, "nested"),
    (["keyword"], "mapping"),
])
def test_selection_errors(body, msg):
    with pytest.raises(RuleError, match=msg):
        compile_selection("s", body)


def test_condition_grammar():
    names = ["sel_a", "sel_b", "filter"]
    cond, used = compile_condition("(sel_a or sel_b) and not filter", names)
    assert used == set(names)
    assert cond({"sel_a": True, "sel_b": False, "filter": False})
    assert not cond({"sel_a": True, "sel_b": False, "filter": True})
    one, _ = compile_condition("1 of sel_*", names)
    assert one({"sel_a": False, "sel_b": True, "filter": False})
    every, _ = compile_condition("all of them", names)
    assert not every({"sel_a": True, "sel_b": True, "filter": False})
    for bad in ("sel_a and", "unknown", "sel_a sel_b", "(sel_a", "1 of nomatch*"):
        with pytest.raises(RuleError):
            compile_condition(bad, names)


def test_aggregation_syntax():
    expr, agg = split_condition("selection | count(TargetUserName) by IpAddress >= 5")
    assert expr == "selection" and (agg.func, agg.field, agg.group_by, agg.value) == ("count", "username", ["source_ip"], 5)
    _, agg = split_condition("sel | sum(bytes_out) by source_ip > 100")
    assert agg.func == "sum" and agg.op == ">"
    for bad in ("sel | count() < 5", "sel | avg(x) > 1", "sel | sum() > 1"):
        with pytest.raises(RuleError):
            split_condition(bad)


def test_all_native_rules_parse_and_map_to_mitre():
    assert len(NATIVE_RULES) >= 8
    for r in NATIVE_RULES:
        spec = parse_rule(r.yaml)
        assert spec.mitre and spec.falsepositives and spec.description


SIGMA = """
title: Test Rule
id: 11111111-2222-3333-4444-555555555555
status: experimental
description: test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4740
  timeframe: 30m
  condition: selection | count() >= 2
level: high
tags: [attack.t1110]
"""


@pytest.mark.parametrize("mutate,msg", [
    (lambda s: s.replace("level: high", "level: severe"), "level"),
    (lambda s: s.replace("  timeframe: 30m\n", ""), "timeframe"),
    (lambda s: s.replace("selection | count", "other | count"), "unknown selection"),
    (lambda s: s.replace("id: 1111", "id: zz11"), "UUID"),
    (lambda s: s.replace("product: windows\n  service: security", "foo: bar"), "logsource"),
    (lambda s: "a: [unclosed", "invalid YAML"),
    (lambda s: s + "---\ntitle: second\n", "exactly one"),
])
def test_sigma_validation_errors(mutate, msg):
    with pytest.raises(RuleError, match=msg):
        parse_rule(mutate(SIGMA))


def test_sigma_process_creation_logsource_implies_4688():
    spec = parse_rule(SIGMA.replace("product: windows\n  service: security", "category: process_creation\n  product: windows"))
    assert spec.category == "windows" and spec.implicit == {"event_code": "4688"}


# ---------------------------------------------------------------- windows

def _ev(i, minutes, **kw):
    return {"id": i, "timestamp": T0 + timedelta(minutes=minutes), **kw}


def test_sliding_window_threshold_and_chaining():
    _, agg = split_condition("s | count() by username >= 3")
    evs = [_ev(1, 0, username="a"), _ev(2, 1, username="a"), _ev(3, 30, username="a"), _ev(4, 31, username="a"),
           _ev(5, 32, username="a"), _ev(6, 39, username="a"), _ev(7, 0, username="b")]
    wins = find_windows(evs, agg, 600)
    assert len(wins) == 1 and [e["id"] for e in wins[0][1]] == [3, 4, 5, 6]  # chained continuation
    _, agg = split_condition("s | count(username) by source_ip >= 2")
    evs = [_ev(1, 0, source_ip="x", username="a"), _ev(2, 1, source_ip="x", username="a"), _ev(3, 2, source_ip="x", username="B")]
    assert find_windows(evs, agg, 600)[0][2] == 2
    _, agg = split_condition("s | sum(bytes_out) by source_ip >= 100")
    evs = [_ev(1, 0, source_ip="x", bytes_out=60), _ev(2, 70, source_ip="x", bytes_out=60)]
    assert find_windows(evs, agg, 3600) == []
    evs[1]["timestamp"] = T0 + timedelta(minutes=50)
    assert find_windows(evs, agg, 3600)[0][2] == 120


# ---------------------------------------------------------------- end to end

def _ingest_generated(db, *, patterns=(), seed=11, hours=12):
    end = datetime.now(timezone.utc)
    files = generator.generate(hours, "normal", list(LogCategory), seed=seed, end=end)
    injections = []
    if patterns:
        files, injections = inject(db, files, [PATTERNS[p] for p in patterns], end - timedelta(hours=hours),
                                   end - timedelta(minutes=16), random.Random(seed))
    batches = []
    for f in files:
        b = ingest(db, get_settings(), IngestRequest(content=f.content, filename=f.filename, category=f.category,
                                                     origin=DataOrigin.GENERATED, file_format=f.file_format,
                                                     default_hostname="WEB-01" if f.category is LogCategory.WEB else None), None)
        tag_events(db, b, injections)
        db.commit()
        batches.append(b)
    return detect_after_ingest(db, batches, None)


def test_baseline_traffic_raises_no_alerts(db):
    run = _ingest_generated(db, seed=3, hours=24)
    assert run.status == "completed" and run.rules_evaluated >= 8 and run.alerts_created == 0


@pytest.mark.parametrize("key", list(PATTERNS))
def test_each_pattern_triggers_its_rules(db, key):
    _ingest_generated(db, patterns=[key])
    pattern = PATTERNS[key]
    fired = set(db.scalars(select(Alert.rule_id)))
    assert set(pattern.rules) <= fired
    sim = db.scalar(select(SimulatedActivity))
    assert sim.expected_verdict == pattern.expected_verdict
    # every alert raised is evidence-linked to the injected activity
    for alert in db.scalars(select(Alert)):
        linked = db.scalar(select(func.count()).select_from(alert_events).join(Event, Event.id == alert_events.c.event_id)
                           .where(alert_events.c.alert_id == alert.id, Event.simulation_id == sim.id))
        assert linked > 0, alert.title


def test_rerun_does_not_duplicate_alerts(db):
    _ingest_generated(db, patterns=["password_spray", "web_attack"])
    first = db.scalar(select(func.count()).select_from(Alert))
    run = run_detection(db, trigger="manual")
    assert run.alerts_created == 0 and db.scalar(select(func.count()).select_from(Alert)) == first


# ---------------------------------------------------------------- API

def test_rules_api_read_and_permissions(analyst_client, lead_client, db):
    rules = analyst_client.get("/api/rules").json()
    assert len(rules) >= 10 and all(r["source"] == "native" for r in rules)
    detail = analyst_client.get("/api/rules/CDS-DR-002").json()
    assert detail["threshold"] == 5 and "count(username) by source_ip >= 5" in detail["yaml"]
    assert detail["techniques"][0]["id"] == "T1110.003"
    assert analyst_client.patch("/api/rules/CDS-DR-002", json={"enabled": False, "reason": "testing"}).status_code == 403
    r = lead_client.patch("/api/rules/CDS-DR-002", json={"threshold": 8, "reason": "Too noisy on kiosk VLAN"})
    assert r.status_code == 200 and r.json()["threshold"] == 8 and r.json()["version"] == 2
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "rule.update"))
    assert entry.details["changes"]["threshold"] == {"from": 5, "to": 8}
    assert lead_client.patch("/api/rules/CDS-DR-002", json={"threshold": 8, "reason": "again"}).status_code == 422
    assert lead_client.delete("/api/rules/CDS-DR-001").status_code == 409
    assert analyst_client.get("/api/rules/NOPE").status_code == 404


def test_sigma_validate_import_export_delete(analyst_client, lead_client):
    bad = analyst_client.post("/api/rules/validate", json={"yaml": SIGMA.replace("level: high", "level: x")})
    assert bad.status_code == 422 and "level" in bad.json()["detail"]["message"]
    ok = analyst_client.post("/api/rules/validate", json={"yaml": SIGMA}).json()
    assert ok["category"] == "windows" and ok["events_matched"] == 0 and ok["mitre"][0]["id"] == "T1110"
    assert analyst_client.post("/api/rules/import", json={"yaml": SIGMA}).status_code == 403
    r = lead_client.post("/api/rules/import", json={"yaml": SIGMA})
    assert r.status_code == 201 and r.json()["rule_id"] == "SIG-11111111" and r.json()["enabled"] is False
    assert lead_client.post("/api/rules/import", json={"yaml": SIGMA}).status_code == 409
    exported = analyst_client.get("/api/rules/SIG-11111111/export")
    assert exported.status_code == 200 and "count() >= 2" in exported.text
    assert lead_client.delete("/api/rules/SIG-11111111").status_code == 200


def test_generate_with_simulated_activity_runs_detection_and_hides_ground_truth(analyst_client, db):
    r = analyst_client.post("/api/ingestion/generate", json={"hours": 6, "intensity": "low", "categories": ["windows"],
                                                             "simulated_activity": 6, "seed": 5})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["simulated_activity"] == 6 and body["alerts_created"] > 0
    assert sum(b["alerts_created"] for b in body["batches"]) == body["alerts_created"]
    assert db.scalar(select(func.count()).select_from(SimulatedActivity)) == 6
    tagged = db.scalar(select(Event).where(Event.simulation_id.is_not(None)))
    detail = analyst_client.get(f"/api/events/{tagged.public_id}").text
    assert "simulation" not in detail and "expected" not in detail and "true_positive" not in detail
    runs = analyst_client.get("/api/detection/runs").json()
    assert runs["total"] == 1 and runs["items"][0]["trigger"] == "ingestion"


def test_manual_run_requires_rules_manage(analyst_client, lead_client):
    assert analyst_client.post("/api/detection/run", json={}).status_code == 403
    r = lead_client.post("/api/detection/run", json={"rule_ids": ["CDS-DR-001"]})
    assert r.status_code == 201 and r.json()["rules_evaluated"] == 1
    assert lead_client.post("/api/detection/run", json={"rule_ids": ["NOPE"]}).status_code == 404


def test_mitre_endpoint_links_rules(analyst_client):
    data = analyst_client.get("/api/mitre/techniques").json()
    t1110 = next(t for t in data["techniques"] if t["id"] == "T1110")
    assert {r["rule_id"] for r in t1110["rules"]} >= {"CDS-DR-001", "CDS-DR-006", "CDS-DR-010"}
    assert t1110["tactics"][0]["name"] == "Credential Access"


def test_sync_native_rules_keeps_tuning(db):
    sync_native_rules(db)
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "CDS-DR-001"))
    rule.threshold = 9
    db.commit()
    assert sync_native_rules(db) == 0
    db.refresh(rule)
    assert rule.threshold == 9
