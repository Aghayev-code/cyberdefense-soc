"""Phase 7: training scenarios, Detection Rule Testing Lab, MITRE page, Learning Center and My Performance."""
import json
from datetime import date

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.detection import lab
from app.investigation.intel import SAMPLE_HASHES
from app.models import Alert, DetectionRule, Investigation, ScenarioRun, User, XpEntry
from app.services import performance as perf
from app.services import scenarios as scenario_svc
from app.services.investigations import ground_truth
from app.simulation.scenarios import BY_KEY, SCENARIOS
from app.training import learning


def _user(db, username="j.analyst") -> User:
    return db.scalar(select(User).where(User.username == username))


# ---------------------------------------------------------------- scenarios

def test_catalog_has_twelve_scenarios_without_answer_keys(analyst_client):
    r = analyst_client.get("/api/scenarios")
    assert r.status_code == 200
    items = r.json()["items"]
    assert [s["key"] for s in items] == [f"SCN-{i:02d}" for i in range(1, 13)]
    assert {s["difficulty"] for s in items} <= {"beginner", "intermediate", "advanced"}
    detail = analyst_client.get("/api/scenarios/SCN-09").json()
    assert detail["review"] is None and detail["runs"] == []
    blob = json.dumps(items) + json.dumps(detail)
    for secret in ("expected_verdict", "true_positive", "benign_positive", "false_positive", "escalation_required",
                   BY_KEY["SCN-09"].answer.mentor_feedback_az[:40], BY_KEY["SCN-09"].answer.timeline[0]):
        assert secret not in blob
    assert analyst_client.get("/api/scenarios/SCN-99").status_code == 404


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.key)
def test_every_scenario_raises_its_initial_alert(db, scenario):
    make = _ensure_user(db)
    run, created = scenario_svc.start(db, get_settings(), make, scenario)
    db.commit()
    assert created and run.status == "in_progress" and run.events_generated > 0
    alert = db.get(Alert, run.alert_id)
    assert alert.rule_id == scenario.rule_id
    assert ground_truth(db, alert.id).pattern == scenario.pattern
    inv = db.get(Investigation, run.investigation_id)
    assert inv.analyst_id == make.id and inv.status == "open"
    # starting again resumes the same run
    again, created2 = scenario_svc.start(db, get_settings(), make, scenario)
    assert not created2 and again.id == run.id


def _ensure_user(db):
    from tests.conftest import NEW_PASSWORD, make_user
    from app.core.time import utcnow

    return _user(db, "s.trainee") or make_user(db, username="s.trainee", password=NEW_PASSWORD, must_change=False,
                                               onboarding_completed_at=utcnow())


def test_file_hash_scenario_end_to_end_reveals_answer_only_after_submit(analyst_client, db):
    r = analyst_client.post("/api/scenarios/SCN-04/start")
    assert r.status_code == 200, r.text
    run = r.json()["run"]
    assert r.json()["created"] and run["status"] == "in_progress" and run["score"] is None
    inv_id = run["investigation_id"]
    assert analyst_client.post("/api/scenarios/SCN-04/start").json()["created"] is False

    detail = analyst_client.get("/api/scenarios/SCN-04").json()
    assert detail["review"] is None and detail["runs"][0]["status"] == "in_progress"
    ws = analyst_client.get(f"/api/investigations/{inv_id}").json()
    assert "expected_verdict" not in json.dumps(ws)

    # the hash from the endpoint agent is known-malicious in threat intelligence
    lookup = analyst_client.get("/api/threat-intel/lookup", params={"value": SAMPLE_HASHES["update_helper.exe"]}).json()
    assert lookup["matches"][0]["verdict"] == "malicious"

    alert = analyst_client.get(f"/api/alerts/{run['alert_id']}").json()
    assert alert["rule_id"] == "CDS-DR-011"
    evt = alert["events"][0]["public_id"]
    w = analyst_client.post(f"/api/investigations/{inv_id}/evidence/event",
                            json={"event_id": evt, "description": "Unsigned executable started from the Downloads folder"}).json()
    evd = w["evidence"][0]["public_id"]
    sub = analyst_client.post(f"/api/investigations/{inv_id}/submit", json={
        "verdict": "true_positive",
        "justification": f"update_helper.exe ran from Downloads ({evd}); its hash is a known-malicious fake updater in threat intel.",
        "escalate": True, "escalation_reason": "Malicious program executed on the workstation; host must be isolated."})
    assert sub.status_code == 200, sub.text
    score = sub.json()["evaluation"]["total"]
    quality = sub.json()["evaluation"]["quality_score"]

    detail = analyst_client.get("/api/scenarios/SCN-04").json()
    assert detail["runs"][0]["status"] == "completed" and detail["runs"][0]["score"] == score
    review = detail["review"]
    assert review["expected_verdict"] == "true_positive" and review["escalation_required"] is True
    assert review["expected_timeline"] and review["mentor_feedback_az"] and "update_helper.exe" in review["explanation"]["en"]
    assert any(t["id"] == "T1204.002" for t in review["techniques"])
    catalog = {s["key"]: s for s in analyst_client.get("/api/scenarios").json()["items"]}
    assert catalog["SCN-04"]["completed"] == 1 and catalog["SCN-04"]["best_score"] == score

    p = analyst_client.get("/api/performance/me").json()
    assert p["xp"] == round(quality * 1.25)
    assert p["scenarios"]["completed"] == 1 and p["investigations"]["graded"] == 1
    assert p["investigations"]["accuracy"] == 1.0 and p["investigations"]["escalation_quality"] == 1.0
    assert p["streak"]["current"] == 1 and p["ledger"][0]["source_ref"] == inv_id


def test_scenario_start_refuses_disabled_rule(analyst_client, db):
    analyst_client.get("/api/detection/lab/datasets")  # syncs native rules
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "CDS-DR-007"))
    rule.enabled = False
    db.commit()
    r = analyst_client.post("/api/scenarios/SCN-07/start")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "rule_disabled"
    assert db.scalar(select(ScenarioRun)) is None


# ---------------------------------------------------------------- Learning Center

def test_learning_topics_hide_answers_and_grade_on_server(analyst_client, db):
    topics = analyst_client.get("/api/learning/topics").json()["items"]
    assert len(topics) == 12 and all(t["passed"] is False for t in topics)
    t = analyst_client.get("/api/learning/topics/windows-logs").json()
    assert len(t["sections"]) >= 3 and t["terms"] and t["examples"]
    blob = json.dumps(t["questions"])
    assert "correct" not in blob and "explanation" not in blob

    topic = learning.BY_KEY["windows-logs"]
    assert analyst_client.post("/api/learning/topics/windows-logs/check", json={"answers": {"q1": 1}}).status_code == 422
    bad = {q.id: (q.correct + 1) % len(q.options) for q in topic.questions}
    r = analyst_client.post("/api/learning/topics/windows-logs/check", json={"answers": bad}).json()
    assert r["passed"] is False and r["xp_awarded"] == 0 and r["results"][0]["explanation"]
    assert analyst_client.post("/api/learning/topics/windows-logs/check", json={"answers": {"q1": 9, "q2": 0, "q3": 0}}).status_code == 422
    good = {q.id: q.correct for q in topic.questions}
    r = analyst_client.post("/api/learning/topics/windows-logs/check", json={"answers": good}).json()
    assert r["passed"] is True and r["correct"] == 5 and r["xp_awarded"] == 20
    # passing again earns nothing more
    assert analyst_client.post("/api/learning/topics/windows-logs/check", json={"answers": good}).json()["xp_awarded"] == 0
    p = analyst_client.get("/api/performance/me").json()
    assert p["xp"] == 20 and p["learning"]["topics_passed"] == 1 and p["learning"]["attempts"] == 3
    assert db.scalar(select(XpEntry).where(XpEntry.source_type == "learning")).points == 20
    detail = analyst_client.get("/api/learning/topics/windows-logs").json()
    assert detail["passed"] and detail["attempts"] == 3 and detail["nav"]["next"] == "linux-logs"


def test_every_topic_has_five_valid_questions():
    assert len(learning.TOPICS) == 12
    for t in learning.TOPICS:
        assert [q.id for q in t.questions] == ["q1", "q2", "q3", "q4", "q5"]
        for q in t.questions:
            assert 0 <= q.correct < len(q.options) and q.explanation


def test_pass_mark_is_three_of_five():
    t = learning.BY_KEY["siem"]
    answers = {q.id: q.correct for q in t.questions}
    answers["q4"] = (t.questions[3].correct + 1) % len(t.questions[3].options)
    answers["q5"] = (t.questions[4].correct + 1) % len(t.questions[4].options)
    assert learning.grade(t, answers)["passed"] is True
    answers["q3"] = (t.questions[2].correct + 1) % len(t.questions[2].options)
    assert learning.grade(t, answers)["passed"] is False


def test_every_section_has_a_plain_explanation_and_everyday_example(analyst_client):
    for t in learning.TOPICS:
        d = analyst_client.get(f"/api/learning/topics/{t.key}").json()
        assert len(d["sections"]) == len(t.sections)
        for s in d["sections"]:
            assert len(s["simple"]) > 80 and len(s["example"]) > 60
        assert [w["id"] for w in d["written"]] == ["w1", "w2"]
        blob = json.dumps(d["written"])
        assert "model_answer" not in blob and "key_points" not in blob


def test_written_question_reveals_model_answer_only_after_an_answer(analyst_client):
    url = "/api/learning/topics/siem/written/w1"
    assert analyst_client.post(url, json={}).status_code == 422
    assert analyst_client.post(url, json={"answer": "bilmirəm"}).status_code == 422
    assert analyst_client.post(url, json={"answer": "x" * 20}).status_code == 422
    r = analyst_client.post(url, json={"answer": "Fərqli adları bir ümumi ada çevirmək"})
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == "w1" and "source_ip" in body["model_answer"] and len(body["key_points"]) >= 2
    assert analyst_client.post("/api/learning/topics/siem/written/w9", json={"answer": "bir iki üç dörd beş"}).status_code == 404
    assert analyst_client.post("/api/learning/topics/nope/written/w1", json={"answer": "bir iki üç dörd beş"}).status_code == 404


# ---------------------------------------------------------------- Testing Lab

def test_lab_scores_rule_against_labeled_dataset(analyst_client, db):
    meta = analyst_client.get("/api/detection/lab/datasets").json()
    assert [d["key"] for d in meta["datasets"]] == [d.key for d in lab.DATASETS]
    assert any(r["rule_id"] == "CDS-DR-011" for r in meta["rules"])

    r = analyst_client.post("/api/detection/lab/run", json={"rule_id": "CDS-DR-001", "dataset": "LAB-DS-01"})
    assert r.status_code == 200, r.text
    out = r.json()
    c = out["confusion"]
    assert c["tp"] > 0 and c["fp"] > 0 and c["fn"] == 0  # catches brute force, also fires on the stale service account
    assert out["precision"] == round(c["tp"] / (c["tp"] + c["fp"]), 4) and out["recall"] == 1.0
    assert {a["classification"] for a in out["alerts"]} >= {"false_positive"}
    assert out["samples"]["fp"] and all(e["label"] == "benign" for e in out["samples"]["fp"])

    tuned = analyst_client.post("/api/detection/lab/run", json={"rule_id": "CDS-DR-001", "dataset": "LAB-DS-01", "threshold": 20}).json()
    assert tuned["tuned"] and tuned["confusion"]["tp"] == 0 and tuned["recall"] == 0.0 and tuned["confusion"]["fn"] == c["tp"]
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "CDS-DR-001"))
    assert rule.threshold == 5  # the stored rule is never changed by a test

    assert analyst_client.post("/api/detection/lab/run", json={"rule_id": "CDS-DR-001", "dataset": "NOPE-1"}).status_code == 404
    assert analyst_client.post("/api/detection/lab/run", json={"rule_id": "CDS-DR-001", "dataset": "LAB-DS-01", "threshold": 0}).status_code == 422


def test_lab_new_rule_separates_malicious_and_approved_downloads():
    from app.detection.builtin import NATIVE_RULES
    from app.detection.engine import apply_spec
    from app.detection.sigma import parse_rule

    native = next(n for n in NATIVE_RULES if n.rule_id == "CDS-DR-011")
    rule = DetectionRule(rule_id=native.rule_id)
    apply_spec(rule, parse_rule(native.yaml))
    out = lab.run_test(rule, "CDS-DR-011", "LAB-DS-03")
    assert out["confusion"]["tp"] == 2 and out["confusion"]["fp"] == 1 and out["confusion"]["fn"] == 0
    patterns = {p for a in out["alerts"] for p in a["patterns"]}
    assert patterns == {"suspicious_file_hash", "multi_stage_intrusion", "approved_software_install"}


# ---------------------------------------------------------------- MITRE and performance helpers

def test_mitre_page_links_rules_and_scenarios(analyst_client):
    techs = {t["id"]: t for t in analyst_client.get("/api/mitre/techniques").json()["techniques"]}
    t = techs["T1204.002"]
    assert any(r["rule_id"] == "CDS-DR-011" for r in t["rules"]) and [s["key"] for s in t["scenarios"]] == ["SCN-04", "SCN-12"]
    assert t["investigation"] and "T1053.005" in techs


def test_levels_and_streaks():
    assert perf.level_for(0)["name"] == "Trainee" and perf.level_for(149)["level"] == 1
    lv = perf.level_for(275)
    assert lv["level"] == 2 and lv["next_at"] == 400 and lv["progress"] == 0.5
    assert perf.level_for(99999)["next_at"] is None
    d = date(2026, 12, 10)
    days = {date(2026, 12, 1), date(2026, 12, 2), date(2026, 12, 3), date(2026, 12, 9), date(2026, 12, 10)}
    assert perf._streaks(days, d) == (2, 3)
    assert perf._streaks(days, date(2026, 12, 11)) == (2, 3)  # yesterday still counts
    assert perf._streaks(days, date(2026, 12, 12)) == (0, 3)
    assert perf._streaks(set(), d) == (0, 0)


def test_performance_starts_empty(analyst_client):
    p = analyst_client.get("/api/performance/me").json()
    assert p["xp"] == 0 and p["level"]["name"] == "Trainee" and p["investigations"]["accuracy"] is None
    assert p["learning"]["topics_total"] == 12 and p["scenarios"]["total"] == 12
