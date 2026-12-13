"""Investigation workspace, phase 5: the two new scenarios, their rule and their decision points."""
import pytest
from sqlalchemy import select

from app.detection.builtin import NATIVE_RULES
from app.detection import lab
from app.detection.engine import apply_spec
from app.detection.sigma import parse_rule
from app.investigation import decisions as dec
from app.investigation import playbooks
from app.investigation.explanations import EXPLANATIONS
from app.models import Alert, DetectionRule, Event, alert_events
from app.simulation.patterns import PATTERNS
from app.simulation.scenarios import BY_KEY, SCENARIOS


def test_every_scenario_is_complete_and_distinct():
    assert len(SCENARIOS) == 12 and len({s.pattern for s in SCENARIOS}) == 12
    levels = {s.difficulty for s in SCENARIOS}
    assert levels == {"beginner", "intermediate", "advanced"}
    for s in SCENARIOS:
        assert s.pattern in PATTERNS and s.pattern in EXPLANATIONS and s.rule_id in PATTERNS[s.pattern].rules
        assert playbooks.for_rule(s.rule_id) is not None or s.rule_id == "CDS-DR-007", s.key
        assert dec.for_rule(s.rule_id, s.key) is not dec.GENERIC
    assert dec.for_rule("CDS-DR-011", "SCN-12") is dec.MULTI and dec.for_rule("CDS-DR-011", "SCN-04") is dec.FILE
    assert dec.for_rule("CDS-DR-012") is dec.ACCOUNT


def test_account_rule_ignores_admins_and_catches_others():
    native = next(n for n in NATIVE_RULES if n.rule_id == "CDS-DR-012")
    rule = DetectionRule(rule_id=native.rule_id)
    apply_spec(rule, parse_rule(native.yaml))
    for ds in ("LAB-DS-01", "LAB-DS-03"):
        out = lab.run_test(rule, "CDS-DR-012", ds)
        assert out["confusion"]["fp"] == 0 and out["confusion"]["fn"] == 0, ds  # baseline it.admin creations never alert
        # the privileged-misuse activity also creates an account as a non-administrator, so it is caught too
        assert {p for a in out["alerts"] for p in a["patterns"]} == {"suspicious_account_creation", "privileged_misuse"}


@pytest.mark.parametrize("key, rules", [("SCN-11", {"CDS-DR-012"}), ("SCN-12", {"CDS-DR-011", "CDS-DR-005", "CDS-DR-008"})])
def test_new_scenarios_raise_their_alerts(analyst_client, db, key, rules):
    r = analyst_client.post(f"/api/scenarios/{key}/start")
    assert r.status_code in (200, 201), r.text
    body = r.json()
    inv = body.get("investigation_id") or body["run"]["investigation_id"]
    w = analyst_client.get(f"/api/investigations/{inv}").json()
    assert w["scenario"]["key"] == key and w["alert"]["rule_id"] == BY_KEY[key].rule_id
    expected = [d.id for d in (dec.MULTI if key == "SCN-12" else dec.ACCOUNT)]
    assert [d["id"] for d in w["decisions"]] == expected
    if key == "SCN-11":
        assert w["playbook"]["key"] == "PB-08-account-creation"
    sim_id = db.scalar(select(Event.simulation_id).join(alert_events, alert_events.c.event_id == Event.id)
                       .join(Alert, Alert.id == alert_events.c.alert_id).where(Alert.public_id == w["alert"]["public_id"]))
    raised = set(db.scalars(select(Alert.rule_id).join(alert_events, alert_events.c.alert_id == Alert.id)
                            .join(Event, Event.id == alert_events.c.event_id).where(Event.simulation_id == sim_id)))
    assert rules <= raised
    # decision points work for the scenario's own set
    d0 = expected[0]
    assert analyst_client.post(f"/api/investigations/{inv}/decisions/{d0}", json={"option": "a"}).json()["decisions"][0]["answer"]["points"] == 2
