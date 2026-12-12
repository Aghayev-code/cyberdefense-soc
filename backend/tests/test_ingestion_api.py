from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.permissions import Role
from app.core.time import utcnow
from app.ingestion.samples import SAMPLES
from app.main import app
from app.models import Alert, AuditLog, Event, IngestionBatch, User
from tests.conftest import NEW_PASSWORD, login, make_user, upload

WEB_LOG = (
    '203.0.113.9 - - [11/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    '203.0.113.9 - - [11/Dec/2026:10:00:01 +0000] "GET /wp-login.php HTTP/1.1" 404 120 "-" "Mozilla/5.0"\n'
    'this line is garbage\n'
    '198.51.100.4 - - [11/Dec/2026:10:00:02 +0000] "POST /login HTTP/1.1" 401 90 "-" "curl/8.0"\n'
)


def test_upload_success_preserves_raw_and_reports_rejections(analyst_client, db):
    r = upload(analyst_client, WEB_LOG, "access.log", "web", default_hostname="WEB-01")
    assert r.status_code == 201, r.text
    b = r.json()
    assert (b["origin"], b["file_format"], b["status"]) == ("imported", "text", "completed_with_errors")
    assert (b["total_records"], b["accepted_records"], b["rejected_records"]) == (4, 3, 1)
    assert len(b["sha256"]) == 64 and b["uploaded_by_name"] == "Test Analyst"
    detail = analyst_client.get(f"/api/ingestion/batches/{b['public_id']}").json()
    assert detail["errors"] == [{"record_number": 3, "raw_excerpt": "this line is garbage",
                                 "reason": "line does not match the Common/Combined Log Format"}]
    events = db.scalars(select(Event).order_by(Event.record_number)).all()
    assert [e.raw_message for e in events] == [line for line in WEB_LOG.splitlines() if "garbage" not in line]
    assert all(e.hostname == "WEB-01" and e.origin == "imported" for e in events)
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "log.ingest"))
    assert entry.details["accepted"] == 3 and entry.target_id == b["public_id"]


def test_upload_all_records_invalid_fails_and_is_recorded(analyst_client, db):
    r = upload(analyst_client, "nonsense\nmore nonsense\n", "fw.log", "firewall")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "ingestion_failed"
    batch = db.scalar(select(IngestionBatch))
    assert batch.status == "failed" and batch.rejected_records == 2 and batch.error_message
    assert r.json()["detail"]["batch_id"] == batch.public_id


def test_upload_file_validation(analyst_client):
    assert upload(analyst_client, b"MZ\x90\x00\x03\x00", "evil.log", "web").status_code == 422
    r = upload(analyst_client, "a,b\n", "x.exe", "web")
    assert r.status_code == 422 and "extension" in r.json()["detail"]["message"]
    assert upload(analyst_client, "", "empty.log", "web").status_code == 422
    assert upload(analyst_client, WEB_LOG, "a.log", "not_a_category").status_code == 422
    assert upload(analyst_client, WEB_LOG, "a.log", "web", default_timezone="Mars/Base").status_code == 422
    assert upload(analyst_client, WEB_LOG, "a.log", "web", default_hostname="bad host;rm").status_code == 422
    batches = analyst_client.get("/api/ingestion/batches").json()
    assert batches["total"] == 3 and all(b["status"] == "failed" for b in batches["items"])


def test_upload_size_limit(analyst_client):
    app.dependency_overrides[get_settings] = lambda: Settings(max_upload_bytes=1024, app_env="test")
    try:
        r = upload(analyst_client, "x" * 2048, "big.log", "web")
        assert r.status_code == 413 and r.json()["detail"]["code"] == "file_too_large"
    finally:
        app.dependency_overrides.pop(get_settings)


def test_duplicate_upload_detection(analyst_client, db):
    assert upload(analyst_client, WEB_LOG, "a.log", "web").status_code == 201
    r = upload(analyst_client, WEB_LOG, "copy.log", "web")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "duplicate_file"
    assert upload(analyst_client, WEB_LOG, "copy.log", "web", allow_duplicate="true").status_code == 201
    assert len(db.scalars(select(Event)).all()) == 6


def test_default_timezone_applies_to_naive_timestamps(analyst_client, db):
    csv = "time,src_ip,dst_ip,action\n2026-12-11 12:00:00,10.0.0.1,192.0.2.1,deny\n"
    assert upload(analyst_client, csv, "fw.csv", "firewall", default_timezone="Asia/Baku").status_code == 201
    assert db.scalar(select(Event)).timestamp.isoformat() == "2026-12-11T08:00:00+00:00"


def test_ingestion_requires_auth_onboarding_and_permission(client, db):
    assert upload(client, WEB_LOG, "a.log", "web").status_code == 401
    make_user(db, password=NEW_PASSWORD, must_change=False)
    login(client, password=NEW_PASSWORD)
    r = upload(client, WEB_LOG, "a.log", "web")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "onboarding_required"


def test_samples_list_load_and_download(analyst_client, db):
    samples = analyst_client.get("/api/ingestion/samples").json()
    assert len(samples) == 6 and {s["category"] for s in samples} == {"windows", "linux_auth", "application", "firewall", "network", "web"}
    for s in SAMPLES:
        r = analyst_client.post(f"/api/ingestion/samples/{s.key}/load")
        assert r.status_code == 201, r.text
        b = r.json()
        assert b["origin"] == "synthetic" and b["accepted_records"] > 100 and b["rejected_records"] >= 1
    assert analyst_client.post("/api/ingestion/samples/firewall/load").status_code == 409
    assert all(s["loaded_batches"] for s in analyst_client.get("/api/ingestion/samples").json())
    dl = analyst_client.get("/api/ingestion/samples/firewall/download")
    assert dl.status_code == 200 and dl.content == SAMPLES[2].path.read_bytes()
    assert analyst_client.get("/api/ingestion/samples/../../etc/passwd/download").status_code == 404
    assert analyst_client.post("/api/ingestion/samples/nope/load").status_code == 404
    assert db.scalar(select(AuditLog).where(AuditLog.action == "log.sample_load")) is not None


def test_generator(analyst_client, db):
    body = {"hours": 2, "intensity": "low", "categories": ["windows", "web", "windows"], "seed": 7}
    r = analyst_client.post("/api/ingestion/generate", json=body)
    assert r.status_code == 201, r.text
    data = r.json()
    assert [b["category"] for b in data["batches"]] == ["windows", "web"]
    assert all(b["origin"] == "generated" and b["rejected_records"] == 0 for b in data["batches"])
    assert data["total_accepted"] == len(db.scalars(select(Event)).all()) > 0
    now = utcnow()
    assert all(e.timestamp <= now for e in db.scalars(select(Event)))
    for bad in ({"hours": 0, "categories": ["web"]}, {"hours": 1, "categories": []}, {"hours": 1, "categories": ["x"]},
                {"hours": 1, "intensity": "extreme", "categories": ["web"]}):
        assert analyst_client.post("/api/ingestion/generate", json=bad).status_code == 422, bad


def test_generator_volume_limit(analyst_client):
    r = analyst_client.post("/api/ingestion/generate", json={"hours": 72, "intensity": "high", "categories": ["windows", "network", "firewall", "web"]})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "too_many_events"


def test_purge_requires_manager_and_respects_evidence(analyst_client, db, client):
    b = upload(analyst_client, WEB_LOG, "a.log", "web").json()
    r = analyst_client.delete(f"/api/ingestion/batches/{b['public_id']}")
    assert r.status_code == 403
    user = db.scalar(select(User).where(User.username == "j.analyst"))
    user.role = Role.SOC_MANAGER.value
    db.commit()
    # Events linked to an alert are evidence and cannot be purged.
    ev = db.scalars(select(Event)).first()
    alert = Alert(title="t", severity="high", events=[ev])
    db.add(alert)
    db.commit()
    assert analyst_client.delete(f"/api/ingestion/batches/{b['public_id']}").status_code == 409
    db.delete(alert)
    db.commit()
    assert analyst_client.delete(f"/api/ingestion/batches/{b['public_id']}").status_code == 200
    assert db.scalars(select(Event)).all() == []
    assert db.scalar(select(AuditLog).where(AuditLog.action == "log.purge")).details["events_deleted"] == 3
