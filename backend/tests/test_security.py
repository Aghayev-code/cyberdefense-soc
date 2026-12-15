"""Security review regression tests (OWASP-aligned checks across the whole API).

Each test maps to a requirement in SECURITY_REVIEW.md. Findings fixed during the Phase 8 review
have a test that fails on the old behaviour.
"""
import json

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.core.ratelimit import LOGIN_FAILURES_PER_IP, PASSWORD_CHANGE_FAILURES
from app.main import app
from app.models import AuditLog, User
from tests.conftest import CLIENT_HEADERS, NEW_PASSWORD, login, make_user, upload
from tests.test_phase6 import _other_junior

PUBLIC = {("GET", "/api/health"), ("POST", "/api/auth/login"), ("POST", "/api/auth/logout"),
          # Open sign-up (SIGNUP_ENABLED); see tests/test_signup.py.
          ("GET", "/api/auth/signup"), ("POST", "/api/auth/signup"),
          # Public certificate verification (only what the certificate shows); see tests/test_tracks_engine.py.
          ("GET", "/api/certificates/{cert_id}")}


def _api_routes():
    for included in (r for r in app.routes if hasattr(r, "original_router")):
        for route in included.original_router.routes:
            if isinstance(route, APIRoute):
                for method in route.methods:
                    yield method, "/api" + route.path


def _concrete(path: str) -> str:
    return path.replace("{", "x").replace("}", "")


# ---- 1, 3, 15: every protected endpoint enforces authentication on the server ----------------

def test_every_endpoint_except_login_logout_and_health_requires_a_session(client):
    routes = sorted(set(_api_routes()))
    assert len(routes) > 90
    for method, path in routes:
        if (method, path) in PUBLIC:
            continue
        r = client.request(method, _concrete(path), json={})
        assert r.status_code == 401, (method, path, r.status_code)


def test_forged_or_tampered_session_cookie_is_rejected(client):
    client.cookies.set("cds_session", "A" * 43, path="/api")
    assert client.get("/api/auth/me").status_code == 401


def test_juniors_cannot_use_senior_or_manager_functions(analyst_client, db):
    assert analyst_client.put("/api/sla-policy", json={}).status_code in (403, 422)
    assert analyst_client.post("/api/rules/import", json={"yaml": "title: x"}).status_code in (403, 422)
    assert analyst_client.delete("/api/ingestion/batches/LOG-0000").status_code == 403
    assert analyst_client.post("/api/threat-intel/indicators", json={}).status_code in (403, 422)
    denied = db.query(AuditLog).filter(AuditLog.action == "authz.permission_denied").count()
    assert denied >= 1  # 13: denials are audited


def test_users_cannot_raise_their_own_role_or_flags(analyst_client, db):
    for field in ({"role": "admin"}, {"is_active": True, "must_change_password": False}, {"password_hash": "x"}):
        assert analyst_client.patch("/api/profile", json=field).status_code == 422
    assert db.query(User).filter_by(username="j.analyst").one().role == "junior_analyst"


# ---- 2, 8: password storage and no secrets in responses ---------------------------------------

def test_passwords_are_argon2id_hashes_and_never_returned(analyst_client, db):
    user = db.query(User).filter_by(username="j.analyst").one()
    assert user.password_hash.startswith("$argon2id$")
    for url in ("/api/auth/me", "/api/profile", "/api/organization", "/api/auth/sessions", "/api/profile/activity"):
        body = analyst_client.get(url).text
        assert "argon2" not in body and "password_hash" not in body and "token_hash" not in body, url


def test_validation_errors_do_not_echo_submitted_values(client):
    secret = "Sup3r-Secret-Value!" * 10
    r = client.post("/api/auth/login", json={"username": "x", "password": secret})
    assert r.status_code == 422
    assert "Sup3r-Secret" not in r.text
    assert r.json()["detail"][0]["loc"] == ["body", "password"]


def test_health_does_not_disclose_configuration(client):
    assert client.get("/api/health").json() == {"status": "ok", "database": "ok"}


# ---- 4: SQL injection ---------------------------------------------------------------------------

@pytest.mark.parametrize("payload", ["' OR 1=1--", "\"; DROP TABLE users;--", "x' UNION SELECT password_hash FROM users--"])
def test_search_inputs_are_parameterised(analyst_client, db, payload):
    for url, params in (("/api/events", {"q": payload}), ("/api/alerts", {"q": payload}), ("/api/cases", {"q": payload})):
        r = analyst_client.get(url, params=params)
        assert r.status_code == 200, url
        assert "argon2" not in r.text
    assert db.query(User).count() >= 1  # tables still exist


# ---- 5: XSS-relevant output handling --------------------------------------------------------

def test_api_responses_are_json_with_nosniff_and_a_locked_down_csp(analyst_client):
    r = analyst_client.get("/api/auth/me")
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_markup_in_log_content_is_stored_as_data(analyst_client):
    rec = {"EventID": 4625, "TimeCreated": "2026-11-02T10:00:00Z", "Computer": "WS-01",
           "TargetUserName": "<script>alert(1)</script>", "IpAddress": "10.0.0.5"}
    assert upload(analyst_client, json.dumps([rec]), "x.json", "windows").status_code == 201
    r = analyst_client.get("/api/events", params={"q": "script"})
    assert r.headers["content-type"].startswith("application/json")
    # JSON-encoded, never interpreted; the React UI renders it as text.
    assert "<script>alert(1)</script>" in r.json()["items"][0]["username"]


# ---- 6, 14: session management and headers ----------------------------------------------------

def test_session_cookie_flags(client, db):
    make_user(db, password=NEW_PASSWORD, must_change=False)
    r = login(client, password=NEW_PASSWORD)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api" in cookie


def test_state_changing_requests_need_the_client_header(analyst_client):
    r = analyst_client.post("/api/cases", json={"title": "x" * 10, "description": "y" * 20}, headers={"X-SOC-Client": ""})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_check_failed"


def test_hsts_is_sent_only_when_cookies_are_https_only(client, settings, monkeypatch):
    assert "strict-transport-security" not in client.get("/api/health").headers
    monkeypatch.setattr(settings, "session_cookie_secure", True)
    from app.main import create_app
    with TestClient(create_app()) as secure:
        assert "max-age=31536000" in secure.get("/api/health").headers["strict-transport-security"]


# ---- 9, 17: upload validation -------------------------------------------------------------

def test_upload_rejects_binary_wrong_extension_and_oversized_files(analyst_client, settings):
    assert upload(analyst_client, b"MZ\x90\x00\x03\x00\x00\x00", "tool.exe", "windows").status_code == 422
    assert upload(analyst_client, b"\x00\x01binary", "x.json", "windows").status_code == 422
    big = b"a" * (settings.max_upload_bytes + 128 * 1024)
    assert upload(analyst_client, big, "big.log", "linux_auth").status_code == 413


def test_deeply_nested_json_is_rejected_cleanly(analyst_client):
    deep = "[" * 100_000 + "]" * 100_000
    r = upload(analyst_client, deep, "deep.json", "windows")
    assert r.status_code == 422 and "nesting" in r.text
    nested = {"EventID": 4625, "x": {}}
    cur = nested["x"]
    for _ in range(60):
        cur["y"] = {}
        cur = cur["y"]
    r = upload(analyst_client, json.dumps(nested) + "\n" + json.dumps({"EventID": 4625}) + "\n", "n.jsonl", "windows")
    assert r.status_code in (201, 422)
    assert "nesting" in analyst_client.get(f"/api/ingestion/batches/{r.json().get('public_id') or r.json()['detail']['batch_id']}").text


def test_json_api_bodies_are_size_limited(analyst_client):
    r = analyst_client.post("/api/cases", content=b'{"title":"' + b"a" * (2 * 1024 * 1024) + b'"}',
                            headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_uploaded_content_is_never_executed(analyst_client, tmp_path):
    marker = tmp_path / "pwned"
    payloads = [f"$(touch {marker})", f"`touch {marker}`", f"; touch {marker}", "__import__('os').system('id')",
                "=cmd|' /C calc'!A0"]
    csv = "timestamp,username,src_ip,action\n" + "".join(f"2026-11-02T10:00:0{i}Z,{p},10.0.0.{i},login\n" for i, p in enumerate(payloads))
    assert upload(analyst_client, csv, "app.csv", "application").status_code in (201, 422)
    assert not marker.exists()


# ---- 10: object-level access control ------------------------------------------------------

def test_draft_reports_are_private_to_their_author(analyst_client, lead_client, db):
    cid = analyst_client.post("/api/cases", json={"title": "Draft privacy case", "description": "Checking draft report privacy."}).json()["public_id"]
    rid = analyst_client.post("/api/reports", json={"case_id": cid}).json()["public_id"]
    other = _other_junior(db)
    try:
        assert other.get(f"/api/reports/{rid}").status_code == 404
        assert other.get(f"/api/reports/{rid}/pdf").status_code == 404
        assert other.patch(f"/api/reports/{rid}", json={"title": "Hijacked title"}).status_code == 404
        assert other.post(f"/api/reports/{rid}/finalize").status_code == 404
        assert rid not in other.get("/api/reports").text
    finally:
        other.__exit__(None, None, None)
    assert analyst_client.get(f"/api/reports/{rid}").status_code == 200
    assert lead_client.get(f"/api/reports/{rid}").status_code == 200  # reviewers coach drafts


def test_sessions_and_profiles_are_per_user(analyst_client, db):
    other = _other_junior(db)
    try:
        theirs = {s["id"] for s in other.get("/api/auth/sessions").json()}
        mine = {s["id"] for s in analyst_client.get("/api/auth/sessions").json()}
        assert theirs.isdisjoint(mine)
        assert other.get("/api/profile").json()["username"] == "k.second"
    finally:
        other.__exit__(None, None, None)


# ---- 11: rate limiting --------------------------------------------------------------------

def test_password_spraying_from_one_ip_is_throttled_and_audited(client, db):
    codes = [client.post("/api/auth/login", json={"username": f"user{i}", "password": "Wrong-Pass-123!"}).status_code
             for i in range(LOGIN_FAILURES_PER_IP.limit + 2)]
    assert codes[: LOGIN_FAILURES_PER_IP.limit] == [401] * LOGIN_FAILURES_PER_IP.limit
    assert codes[-1] == 429
    r = client.post("/api/auth/login", json={"username": "user0", "password": "Wrong-Pass-123!"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    assert db.query(AuditLog).filter(AuditLog.action == "auth.rate_limited").count() >= 1


def test_throttled_ip_cannot_log_in_even_with_the_right_password(client, db):
    make_user(db, password=NEW_PASSWORD, must_change=False)
    for _ in range(LOGIN_FAILURES_PER_IP.limit):
        login(client, password="Wrong-Pass-123!")
    assert login(client, password=NEW_PASSWORD).status_code == 429


def test_account_lockout_still_applies(client, db, settings):
    make_user(db, password=NEW_PASSWORD, must_change=False)
    for _ in range(settings.max_failed_login_attempts):
        login(client, password="Wrong-Pass-123!")
    LOGIN_FAILURES_PER_IP.reset()  # isolate the per-account control
    assert login(client, password=NEW_PASSWORD).status_code == 401


def test_password_change_guesses_are_throttled(active_client):
    for _ in range(PASSWORD_CHANGE_FAILURES.limit):
        r = active_client.post("/api/auth/change-password", json={"current_password": "Wrong-Pass-123!", "new_password": "An0ther-Strong-Pass!"})
        assert r.status_code == 400
    r = active_client.post("/api/auth/change-password", json={"current_password": NEW_PASSWORD, "new_password": "An0ther-Strong-Pass!"})
    assert r.status_code == 429


# ---- 12: safe errors ------------------------------------------------------------------------

def test_unhandled_errors_return_a_generic_message(client):
    @app.get("/api/__boom_for_test")
    def boom():
        raise RuntimeError("internal detail: /etc/secret.conf")

    try:
        with TestClient(app, raise_server_exceptions=False, headers=CLIENT_HEADERS) as c:
            r = c.get("/api/__boom_for_test")
        assert r.status_code == 500
        assert "secret.conf" not in r.text and "Traceback" not in r.text
        assert r.json()["detail"]["code"] == "internal_error"
    finally:
        app.router.routes[:] = [r for r in app.router.routes if getattr(r, "path", "") != "/api/__boom_for_test"]


# ---- 17 / availability: rule regexes cannot hang the API (ReDoS) ----------------------------

@pytest.mark.parametrize("rx", [r"^(a+)+$", r"(\w+\s?)+$", r"(a|aa)*$"])
def test_catastrophic_rule_regexes_are_rejected(analyst_client, rx):
    rule = ("title: Redos probe rule\nlogsource:\n  product: windows\ndetection:\n  selection:\n"
            f"    username|re: '{rx}'\n  condition: selection\nlevel: low\n")
    r = analyst_client.post("/api/rules/validate", json={"yaml": rule})
    assert r.status_code == 422 and "exponential" in r.text


def test_safe_rule_regexes_still_work(analyst_client):
    rule = ("title: Encoded command probe\nlogsource:\n  product: windows\ndetection:\n  selection:\n"
            "    command_line|re: '-enc(odedcommand)?\\s+[A-Za-z0-9+/=]{20,}'\n  condition: selection\nlevel: low\n")
    r = analyst_client.post("/api/rules/validate", json={"yaml": rule})
    assert r.status_code == 200, r.text


# ---- 11: the per-IP limiter cannot be bypassed with a forged X-Forwarded-For ----------------

def test_forged_forwarded_for_does_not_reset_the_ip_limit(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxy_hops", 1)
    codes = []
    for i in range(LOGIN_FAILURES_PER_IP.limit + 2):
        # The client forges the left part; the trusted proxy appends the real address on the right.
        codes.append(client.post("/api/auth/login", json={"username": "nobody", "password": "Wrong-Pass-123!"},
                                 headers={"X-Forwarded-For": f"203.0.113.{i}, 198.51.100.7"}).status_code)
    assert codes[-1] == 429


def test_without_trusted_proxies_the_header_is_ignored(client, settings):
    assert settings.trusted_proxy_hops == 0
    codes = [client.post("/api/auth/login", json={"username": "nobody", "password": "Wrong-Pass-123!"},
                         headers={"X-Forwarded-For": f"203.0.113.{i}"}).status_code for i in range(LOGIN_FAILURES_PER_IP.limit + 1)]
    assert codes[-1] == 429


def test_client_ip_uses_the_rightmost_trusted_hop(settings, monkeypatch):
    from starlette.requests import Request

    from app.services.audit import client_ip

    def req(xff):
        return Request({"type": "http", "client": ("10.0.0.9", 1), "headers": [(b"x-forwarded-for", xff.encode())] if xff else []})

    monkeypatch.setattr(settings, "trusted_proxy_hops", 1)
    assert client_ip(req("1.1.1.1, 203.0.113.5")) == "203.0.113.5"
    assert client_ip(req("not-an-ip")) == "10.0.0.9"
    assert client_ip(req("")) == "10.0.0.9"
    monkeypatch.setattr(settings, "trusted_proxy_hops", 2)
    assert client_ip(req("1.1.1.1, 203.0.113.5, 10.1.1.1")) == "203.0.113.5"
    assert client_ip(req("203.0.113.5")) == "10.0.0.9"


def test_client_ip_header_set_by_the_edge_proxy_is_preferred(settings, monkeypatch):
    from starlette.requests import Request

    from app.services.audit import client_ip

    def req(headers):
        return Request({"type": "http", "client": ("10.192.97.13", 1),
                        "headers": [(k.encode(), v.encode()) for k, v in headers.items()]})

    monkeypatch.setattr(settings, "client_ip_header", "cf-connecting-ip")
    monkeypatch.setattr(settings, "trusted_proxy_hops", 1)
    assert client_ip(req({"cf-connecting-ip": "37.114.145.107", "x-forwarded-for": "1.2.3.4, 10.0.0.1"})) == "37.114.145.107"
    # missing or malformed header falls back to the hop count, then the peer
    assert client_ip(req({"x-forwarded-for": "1.2.3.4, 198.51.100.9"})) == "198.51.100.9"
    assert client_ip(req({"cf-connecting-ip": "evil"})) == "10.192.97.13"
