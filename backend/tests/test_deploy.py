"""Deployment: single-origin static serving and the production-safe bootstrap."""
from fastapi.testclient import TestClient

from app.manage import bootstrap
from app.models import DetectionRule, User


def test_built_frontend_is_served_with_spa_fallback_and_page_csp(tmp_path, settings, monkeypatch):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><title>SOC</title>")
    (tmp_path / "assets" / "app-1a2b.js").write_text("console.info('x')")
    (tmp_path.parent / "secret.txt").write_text("do not serve")
    monkeypatch.setattr(settings, "static_dir", str(tmp_path))
    from app.main import create_app

    with TestClient(create_app()) as c:
        r = c.get("/alerts/ALR-1")
        assert r.status_code == 200 and "<title>SOC</title>" in r.text
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        a = c.get("/assets/app-1a2b.js")
        assert a.status_code == 200 and "immutable" in a.headers["cache-control"]
        assert c.head("/").status_code == 200
        for probe in ("/../secret.txt", "/..%2fsecret.txt", "/assets/..%2f..%2fsecret.txt"):
            assert "do not serve" not in c.get(probe).text
        assert c.get("/api/does-not-exist").status_code == 404
        assert c.get("/api/health").json()["status"] == "ok"


def test_bootstrap_installs_rules_and_creates_accounts_only_from_secrets(db, settings, monkeypatch):
    monkeypatch.setattr(settings, "bootstrap_analyst_password", "Blue-Team-Pass#2026")
    monkeypatch.setattr(settings, "bootstrap_lead_password", None)
    notes = bootstrap(db)
    assert db.query(DetectionRule).count() == 11
    analyst = db.query(User).filter_by(username="analyst").one()
    assert analyst.must_change_password and analyst.role == "junior_analyst" and analyst.mentor_id
    assert db.query(User).filter_by(username="lead").count() == 0
    assert any("BOOTSTRAP_LEAD_PASSWORD is not set" in n for n in notes)
    assert not any("Blue-Team" in n for n in notes)  # secrets are never echoed

    # idempotent and never touches an existing account
    analyst.must_change_password = False
    db.commit()
    monkeypatch.setattr(settings, "bootstrap_lead_password", "lead-weak")
    notes = bootstrap(db)
    assert db.query(DetectionRule).count() == 11
    assert db.query(User).filter_by(username="analyst").one().must_change_password is False
    assert db.query(User).filter_by(username="lead").count() == 0 and any("password policy" in n for n in notes)
