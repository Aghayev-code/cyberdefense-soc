"""Phase 6: incidents, cases, reports (PDF) and shift handover."""
import hashlib
import zlib

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.time import utcnow
from app.main import app
from app.models import Alert, Incident
from app.reporting.pdf import PdfDocument, clean, wrap
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user
from tests.helpers import ingest_generated
from tests.test_investigations import _alert_for, _start


@pytest.fixture
def escalated(analyst_client, db):
    """A brute-force-to-compromise alert investigated and escalated as a True Positive."""
    ingest_generated(db, patterns=["encoded_powershell"], seed=31)
    alert = _alert_for(db, "encoded_powershell", "CDS-DR-003")
    inv = _start(analyst_client, alert)
    events = analyst_client.get(f"/api/alerts/{alert.public_id}").json()["events"]
    w = analyst_client.post(f"/api/investigations/{inv}/evidence/event",
                            json={"event_id": events[0]["public_id"], "description": "PowerShell launched by WINWORD"}).json()
    evd = w["evidence"][0]["public_id"]
    r = analyst_client.post(f"/api/investigations/{inv}/submit", json={
        "verdict": "true_positive", "justification": f"Encoded PowerShell from an Office parent on the host ({evd}); malicious execution.",
        "escalate": True, "escalation_reason": "Host likely compromised; needs containment by IR."})
    assert r.status_code == 200, r.text
    return {"alert": alert.public_id, "investigation": inv, "workspace": r.json(), "evidence": evd}


def _other_junior(db, username="k.second"):
    make_user(db, username=username, password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    c = TestClient(app, headers=CLIENT_HEADERS)
    c.__enter__()
    assert login(c, username=username, password=NEW_PASSWORD).status_code == 200
    return c


def test_escalation_raises_incident_and_lifecycle_resolves_alert(analyst_client, lead_client, db, escalated):
    inc_ref = escalated["workspace"]["incident"]
    assert inc_ref and inc_ref["status"] == "active"
    inc = analyst_client.get(f"/api/incidents/{inc_ref['public_id']}").json()
    assert inc["investigation"]["public_id"] == escalated["investigation"]
    assert [a["public_id"] for a in inc["alerts"]] == [escalated["alert"]]
    assert inc["updates"][0]["kind"] == "created" and inc["affected_hosts"]
    assert analyst_client.get("/api/incidents").json()["counts"]["active"] == 1
    # juniors document but do not drive the incident lifecycle
    pid = inc_ref["public_id"]
    assert analyst_client.post(f"/api/incidents/{pid}/status", json={"status": "contained", "note": "isolated the host"}).status_code == 403
    assert analyst_client.post(f"/api/incidents/{pid}/updates", json={"kind": "containment", "text": "isolate"}).status_code == 403
    assert analyst_client.post(f"/api/incidents/{pid}/updates", json={"kind": "note", "text": "User confirmed opening the attachment."}).status_code == 200
    assert lead_client.post(f"/api/incidents/{pid}/status", json={"status": "closed", "note": "skip ahead please"}).status_code == 409
    r = lead_client.post(f"/api/incidents/{pid}/updates", json={"kind": "containment", "text": "Host isolated via EDR network containment."})
    assert r.status_code == 200
    assert lead_client.post(f"/api/incidents/{pid}/status", json={"status": "contained", "note": "Host isolated, account disabled."}).json()["status"] == "contained"
    assert lead_client.post(f"/api/incidents/{pid}/status", json={"status": "resolved", "note": "too short note"}).status_code == 422
    r = lead_client.post(f"/api/incidents/{pid}/status", json={"status": "resolved",
                                                              "note": "Host reimaged, credentials reset, C2 domain blocked at the proxy."})
    assert r.status_code == 200 and r.json()["resolved_at"]
    alert = db.scalar(select(Alert).where(Alert.public_id == escalated["alert"]).execution_options(populate_existing=True))
    assert alert.status == "resolved" and alert.resolved_at is not None
    assert lead_client.post(f"/api/incidents/{pid}/status", json={"status": "closed", "note": "Post-incident review done."}).status_code == 200
    assert analyst_client.post(f"/api/incidents/{pid}/updates", json={"kind": "note", "text": "late note here"}).status_code == 409
    r = lead_client.patch(f"/api/incidents/{pid}", json={"impact": "x" * 20})
    assert r.status_code == 409
    # the dashboard MTTR now has a resolved incident to measure
    assert db.scalar(select(Incident).where(Incident.public_id == pid)).resolved_at is not None


def test_non_escalated_submission_raises_no_incident(analyst_client, db):
    ingest_generated(db, patterns=["admin_maintenance"], seed=12)
    alert = _alert_for(db, "admin_maintenance", "CDS-DR-003")
    inv = _start(analyst_client, alert)
    r = analyst_client.post(f"/api/investigations/{inv}/submit", json={
        "verdict": "benign_positive", "escalate": False,
        "justification": "Approved maintenance by it.admin under change CHG-2026-1182 during the window."})
    assert r.status_code == 200 and r.json()["incident"] is None
    assert db.scalar(select(Incident)) is None


def test_case_management(analyst_client, lead_client, db, escalated):
    inc = escalated["workspace"]["incident"]["public_id"]
    assert analyst_client.post("/api/cases", json={"title": "Bad", "description": "short"}).status_code == 422
    assert analyst_client.post("/api/cases", json={"title": "Phishing case", "description": "Investigating macro document execution.",
                                                   "alert_ids": ["ALT-NOPE"]}).status_code == 404
    r = analyst_client.post("/api/cases", json={"title": "Macro document execution on workstation",
                                                "description": "Encoded PowerShell launched from Word; escalated as incident.",
                                                "incident_ids": [inc]})
    assert r.status_code == 201, r.text
    case = r.json()
    cid = case["public_id"]
    assert case["severity"] and case["incidents"][0]["public_id"] == inc and case["status"] == "open"
    assert case["investigations"][0]["public_id"] == escalated["investigation"]
    assert [e["public_id"] for e in case["available_evidence"]] == [escalated["evidence"]]
    r = analyst_client.post(f"/api/cases/{cid}/links", json={"evidence_ids": [escalated["evidence"]], "alert_ids": [escalated["alert"]]})
    assert r.status_code == 200 and r.json()["evidence"][0]["sha256"] and len(r.json()["alerts"]) == 1
    assert analyst_client.patch(f"/api/cases/{cid}", json={"status": "in_progress"}).json()["status"] == "in_progress"
    # another junior may comment but not change the case
    other = _other_junior(db)
    try:
        assert other.patch(f"/api/cases/{cid}", json={"status": "pending_review"}).status_code == 403
        assert other.post(f"/api/cases/{cid}/notes", json={"text": "Seen the same sender on WS-020."}).status_code == 200
    finally:
        other.__exit__(None, None, None)
    assert analyst_client.post(f"/api/cases/{cid}/close", json={"verdict": "true_positive", "assessment": "too short"}).status_code == 422
    r = analyst_client.post(f"/api/cases/{cid}/close", json={"verdict": "true_positive",
                            "assessment": "Malicious macro executed encoded PowerShell which beaconed to a known C2; host contained and rebuilt."})
    assert r.status_code == 200 and r.json()["status"] == "closed" and r.json()["can_edit"] is False
    kinds = [e["kind"] for e in r.json()["entries"]]
    assert kinds[0] == "created" and "evidence" in kinds and "note" in kinds and kinds[-1] == "assessment"
    assert analyst_client.post(f"/api/cases/{cid}/notes", json={"text": "after close"}).status_code == 409
    assert analyst_client.post(f"/api/cases/{cid}/reopen", json={"reason": "new evidence"}).status_code == 403
    assert lead_client.post(f"/api/cases/{cid}/reopen", json={"reason": "New sighting of the C2."}).json()["status"] == "in_progress"


def test_report_lifecycle_quality_and_pdf(analyst_client, lead_client, db, escalated):
    inc = escalated["workspace"]["incident"]["public_id"]
    cid = analyst_client.post("/api/cases", json={"title": "Macro document execution", "description": "Escalated macro execution case.",
                                                  "incident_ids": [inc]}).json()["public_id"]
    analyst_client.post(f"/api/cases/{cid}/links", json={"evidence_ids": [escalated["evidence"]]})
    assert analyst_client.post("/api/reports", json={}).status_code == 422
    r = analyst_client.post("/api/reports", json={"case_id": cid})
    assert r.status_code == 201, r.text
    rep = r.json()
    rid = rep["public_id"]
    assert [s["key"] for s in rep["section_meta"]][:3] == ["executive_summary", "incident_overview", "detection_details"]
    assert len(rep["section_meta"]) == 10 and rep["quality"]["score"] == 0 or rep["quality"]["score"] <= 5
    assert rep["facts"]["alerts"][0]["public_id"] == escalated["alert"]
    assert rep["facts"]["evidence"][0]["public_id"] == escalated["evidence"]
    assert rep["facts"]["timeline"] and rep["facts"]["techniques"]
    assert analyst_client.post(f"/api/reports/{rid}/finalize").status_code == 422
    assert lead_client.patch(f"/api/reports/{rid}", json={"sections": {"analysis": "x"}}).status_code == 403
    assert analyst_client.patch(f"/api/reports/{rid}", json={"sections": {"bogus": "x"}}).status_code == 422
    host = rep["facts"]["assets"][0]["hostname"]
    sections = {
        "executive_summary": "A malicious macro document ran encoded PowerShell on a workstation. This was a true positive and was escalated; the host is contained.",
        "incident_overview": f"One workstation ({host}) and one user were affected. Detected by CDS-DR-003 and handled by the SOC.",
        "analysis": f"WINWORD spawned PowerShell with an encoded command ({escalated['evidence']}). The process tree and command line show "
                    f"execution of a downloaded payload, not administration. Further outbound beacons corroborate this ({escalated['evidence']}).",
        "impact_assessment": f"{host} was compromised; no evidence of data exfiltration. Integrity of the host is lost until rebuilt.",
        "final_verdict": "True Positive, escalated to incident response.",
        "recommended_actions": "Isolate and reimage the host\nReset the user's credentials\nBlock the C2 destination at the proxy\nAlert on Office spawning PowerShell",
    }
    r = analyst_client.patch(f"/api/reports/{rid}", json={"sections": sections})
    assert r.status_code == 200
    q = r.json()["quality"]
    assert q["score"] >= 85, q
    pdf = analyst_client.get(f"/api/reports/{rid}/pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF-1.4")
    assert "draft" in pdf.headers["content-disposition"]
    r = analyst_client.post(f"/api/reports/{rid}/finalize")
    assert r.status_code == 200, r.text
    final = r.json()
    assert final["status"] == "final" and final["quality_score"] == q["score"] and final["pdf_sha256"]
    pdf = lead_client.get(f"/api/reports/{rid}/pdf")
    assert hashlib.sha256(pdf.content).hexdigest() == final["pdf_sha256"]  # reproducible from the frozen snapshot
    assert analyst_client.patch(f"/api/reports/{rid}", json={"sections": {"analysis": "changed"}}).status_code == 409
    case = analyst_client.get(f"/api/cases/{cid}").json()
    assert case["reports"][0]["status"] == "final"
    assert analyst_client.get("/api/reports?scope=mine").json()["items"][0]["public_id"] == rid


def test_shift_start_end_and_handover(analyst_client, lead_client, db):
    assert analyst_client.get("/api/shifts/current").json()["shift"] is None
    r = analyst_client.post("/api/shifts/start", json={"hours": 8})
    assert r.status_code == 201 and r.json()["shift"]["status"] == "active"
    assert analyst_client.post("/api/shifts/start", json={}).status_code == 409
    ingest_generated(db, patterns=["password_spray"], seed=5)
    alert = db.scalar(select(Alert).order_by(Alert.priority_score.desc()))
    assert analyst_client.post(f"/api/alerts/{alert.public_id}/acknowledge", json={}).status_code == 200
    live = analyst_client.get("/api/shifts/current").json()["live"]
    assert live["alerts_acknowledged"] == 1 and live["my_open_alerts"][0]["public_id"] == alert.public_id
    assert live["queue"]["open"] >= 1
    assert analyst_client.post("/api/shifts/current/end", json={"handover_notes": "short"}).status_code == 422
    lead_id = lead_client.get("/api/auth/me").json()["public_id"]
    r = analyst_client.post("/api/shifts/current/end", json={
        "handover_notes": f"{alert.public_id} acknowledged, spraying from one source; needs investigation first thing.", "handover_to": lead_id})
    assert r.status_code == 200
    shift = r.json()
    assert shift["status"] == "ended" and shift["summary"]["alerts_acknowledged"] == 1 and shift["handover_to"]["public_id"] == lead_id
    assert analyst_client.post(f"/api/shifts/{shift['public_id']}/acknowledge").status_code == 422  # own handover
    cur = lead_client.get("/api/shifts/current").json()
    assert cur["handover"]["public_id"] == shift["public_id"]
    assert lead_client.post(f"/api/shifts/{shift['public_id']}/acknowledge").json()["acknowledged_by"]["public_id"] == lead_id
    assert lead_client.post(f"/api/shifts/{shift['public_id']}/acknowledge").status_code == 409
    assert len(analyst_client.get("/api/shifts").json()["items"]) == 1


def test_pdf_writer_handles_wrapping_paging_and_unsupported_characters():
    assert clean("Şirkət ğ ı ə → ok") == "Sirket g i e -> ok"
    lines = wrap("word " * 200 + "a" * 300, "F1", 10, 200)
    assert all(len(line) > 0 for line in lines) and len(lines) > 10
    doc = PdfDocument("Test", "HEADER", "FOOTER")
    for n in range(1, 11):
        doc.heading(n, f"Section {n}")
        doc.paragraph("Lorem ipsum (with parentheses) and a backslash \\ " * 40)
        doc.table(["A", "B"], [["x" * 80, "y"] for _ in range(10)], [1, 1])
    out = doc.render()
    assert out.startswith(b"%PDF-1.4") and out.rstrip().endswith(b"%%EOF")
    assert len(doc.pages) > 3
    # the last page carries "Page N of N"
    import re
    streams = re.findall(rb"stream\n(.*?)\nendstream", out, re.S)
    last = zlib.decompress(streams[-1]).decode("cp1252")
    assert f"Page {len(doc.pages)} of {len(doc.pages)}" in last
