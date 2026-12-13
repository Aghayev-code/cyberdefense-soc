# Security Review: CYBERDEFENSE SECURITY SOC Simulation Platform

**Phase 8 complete security review, 2026-12-13.** Reviewed against the eighteen requirements of
*Security Requirements and Secure Development* in the specification, following OWASP guidance
(ASVS 4 / Top 10 2021 categories).

> This review lowers risk; it does not prove the absence of vulnerabilities. It is a white-box
> review by the developer, with automated tests and browser checks. It is **not** an independent
> penetration test. The platform is built as a single-instance training lab. Running it as an
> internet-facing service needs the deployment controls in [section 5](#5-production-deployment-checklist).

## 1. Method

| Activity | What was done |
|---|---|
| Endpoint inventory | Listed all 104 API routes programmatically, with the auth dependency each one resolves (`tests/test_security.py` keeps this as a test). |
| Code review | Authentication, sessions, permission checks, every route's object-level access check, upload parsing, rule engine, PDF writer, error handling, logging, configuration. |
| Dynamic probes | FastAPI TestClient attacks against a throwaway database: SQL-injection strings, tampered cookies, missing CSRF header, oversized and nested payloads, binary uploads, password spraying, cross-user access, catastrophic regexes. |
| Browser checks | Playwright on the **production build** with the CSP enforced: every page as a junior and as a senior, at 1440 px and 390 px, with CSP violations, console errors and server errors captured. The login rate-limit message was checked in the real UI. |
| Secrets scan | `git ls-files` and `git grep` for keys, tokens, passwords, `.env`, database and cookie files, across the full history. |
| Dependencies | `pip-audit` (runtime and dev requirements) and `npm audit` (all packages). |
| Deployment image | The Docker image was built and run in production mode. Checks: migrations and bootstrap, non-root user and read-only code, no build secret left in the image, path traversal against static files, page CSP header, a spoofed `X-Forwarded-For` (F11), and the full browser sweep against the container. |
| Regression proof | The new security tests were also run against the **pre-fix code**: 10 of them fail there and all pass after the fixes. |

## 2. Findings and fixes

All findings below were fixed in this phase and have a regression test in `backend/tests/test_security.py`.

| # | Severity | Finding | Fix |
|---|---|---|---|
| F1 | **High** | **ReDoS through rule regexes.** `POST /api/rules/validate` is open to every analyst and accepts the `\|re` modifier. A pattern such as `^(a+)+$` takes exponential time: it was measured at 0.5 s for 24 characters, doubling with each character. Any junior could freeze the single-process API. | Rule regexes are vetted at parse time. The limit is 256 characters, and a repeated group that itself repeats or alternates (`(a+)+`, `(\w+\s?)+`, `(a\|aa)*`) is rejected with an explanation. Each value is matched on its first 4096 characters only. Legitimate rule patterns still work. |
| F2 | Medium | **No source-based login throttling.** Per-account lockout existed, but one IP could try one password against unlimited usernames (password spraying); 30 attempts all returned 401. Unknown usernames never lock. | A failed-login limiter is keyed on the client IP: 10 failures per 5 minutes, then **429** with `Retry-After`, audited as `auth.rate_limited`. It also blocks correct passwords from a throttled source. Per-account lockout (5 attempts, 15 minutes) is unchanged. |
| F3 | Medium | **Unbounded request bodies.** JSON bodies had no size limit (a 2 MB body was accepted). Multipart uploads were spooled in full before the 10 MB check ran. | FastAPI's streaming body limit applies: 1 MiB for JSON API calls, and the upload route allows the configured upload size plus 64 KiB. Oversized bodies get **413** while still streaming. |
| F4 | Medium | **Deeply nested JSON upload crashed the request.** `[[[[...]]]]` raised `RecursionError`, which returned a 500 and left the batch unfinished. Moderately deep records could also strain later normalisation. | `RecursionError` becomes a clean 422 file error. Records nested deeper than 32 levels are rejected per record, checked iteratively. |
| F5 | Medium | **Draft reports readable by other juniors.** Report list, detail and PDF returned another analyst's unfinished draft. | A draft is visible only to its author and to reviewers (senior roles and up). Others get **404**, so the draft's existence is not confirmed either. Final reports stay shared with the SOC team. |
| F6 | Low | **Validation errors echoed the submitted value**, including passwords in a 422 for an over-long password. | A custom `RequestValidationError` handler returns the field location, type and message only, never the input. |
| F7 | Low | **Password-change endpoint allowed unlimited current-password guesses** by anyone holding a session. | 5 wrong current passwords per user per 15 minutes, then 429; audited. |
| F8 | Low | **Missing hardening headers.** There was no CSP, HSTS, Permissions-Policy or COOP. | The API sends `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Permissions-Policy` and `Cross-Origin-Opener-Policy`. HSTS is sent whenever cookies are HTTPS-only. The production frontend build carries a strict same-origin CSP: no inline scripts or `eval`. The browser sweep checked it against every page. |
| F11 | Medium | **Forged `X-Forwarded-For` bypassed the per-IP login limit in the container.** Found when the deployment image was tested: uvicorn's `--proxy-headers` with "trust any proxy" takes the *left-most* address, which the client controls. Render's proxy appends to the header rather than replacing it, so 12 spoofed attempts all got 401. | `--proxy-headers` is off. The app reads the client IP from the **right** end of the header, `TRUSTED_PROXY_HOPS` entries in (Render: 1). Invalid or short headers fall back to the TCP peer. The same spoofed run now gets 429 after 10 attempts, and the audit log records the proxy-reported address. |
| F9 | Info | **`/api/health` disclosed the deployment environment** without authentication. | Now it returns only the status. |
| F10 | Info | **The 413 response was shown as "Request failed."** in the UI. | Now it shows a clear "The request is too large." message. |

Earlier phases' own security work (for example, Phase 8's anti-spoiler sweep, scenario rate limit and
`python-multipart` CVE upgrade) is covered by `tests/test_phase8.py` and is listed in the README.

## 3. Requirement-by-requirement status

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Secure authentication and authorization | Met | Server-side sessions. A generic login error with timing equalisation for unknown users. A forced temporary-password change and onboarding gate. Role → permission matrix enforced by `require_permission`. |
| 2 | Modern password hashing | Met | Argon2id (`argon2-cffi` defaults). The policy is 12–128 characters with upper, lower, digit and symbol, and no username. Test: hash prefix `$argon2id$`. |
| 3 | Backend authorization on every protected endpoint | Met | All 104 routes enumerated. Everything except `health`, `login` and `logout` returns 401 without a session (test iterates every route). Permission denials are audited. |
| 4 | SQL injection prevention | Met | SQLAlchemy ORM and bound parameters only. The single `text()` call is a constant `SELECT 1`. Injection strings in every search box return normal empty results (tests). |
| 5 | Input validation and output encoding against XSS | Met | Strict Pydantic models (unknown fields rejected, lengths bounded). The API returns JSON with `nosniff`. React escapes all output: no `dangerouslySetInnerHTML`, `innerHTML` or `eval` anywhere. External links are fixed MITRE URLs with `rel="noopener noreferrer"`. Strict CSP on API and build. Markup in log fields is stored and shown as text (test). |
| 6 | Secure session management | Met | A 256-bit random token in an `HttpOnly`, `SameSite=Strict`, `Path=/api` cookie (`Secure` required in production). Only a SHA-256 of the token is stored. 60-minute idle and 8-hour absolute expiry. Server-side logout. A password change revokes other sessions. Users can list and revoke their own sessions. CSRF: state-changing calls need the `X-SOC-Client` header, as well as SameSite=Strict. |
| 7 | Secrets in environment variables | Met | Settings come from the environment or `.env` (git-ignored). There are no credentials in code. Demo passwords come from the environment or are random and printed once. Production refuses to start without `SESSION_COOKIE_SECURE=true`. |
| 8 | No secrets in frontend code or logs | Met | The frontend has no keys or tokens, and the session cookie is unreadable by JS. Logs hold the method, path, status and duration, and failed-login usernames, never passwords or tokens. Responses never include password or token hashes (test). Validation errors no longer echo input (F6). |
| 9 | Upload validation | Met | Extension allow-list (`.json .jsonl .ndjson .csv .log .txt`). UTF-8 text only, with binary detection. 10 MB size limit enforced while streaming (F3). 50,000 records per file. 64 KB per record. Nesting depth 32 (F4). Structure checks per format. Malformed records are rejected individually and listed. Duplicate-file detection by SHA-256. Hostname and timezone validation. |
| 10 | No access to another user's records | Met | Investigations, scenario runs, learning attempts, XP, sessions, profiles and draft reports are per-user (F5). Another junior gets 404 or 403 (tests). Alerts, incidents, cases and final reports are deliberately shared SOC team records. Edits to them are limited to the owner, assignee or senior roles. |
| 11 | Rate limiting on sensitive endpoints | Met (single process) | Login per IP (F2), password change per user (F7), per-account lockout, and scenario starts (6 per hour). The limiter is in-process: see limitation L1. |
| 12 | Safe error handling | Met | Unhandled exceptions return `{"code": "internal_error"}` with no stack trace or paths (test). OpenAPI docs are disabled in production. Error codes do not reveal whether a username exists. |
| 13 | Audit logs | Met | Covered: sign-in success and failure, lockout, rate limiting, logout, password change, session revocation, permission denials, profile and onboarding, ingestion, purge and generation, rule changes and imports, detection runs, alert, investigation, incident and case actions, evidence custody, report creation, finalisation and export, shifts, scenarios, lab tests and knowledge checks. Each entry records the actor, IP, user agent, target and outcome. |
| 14 | Secure headers and HTTPS in production | Met in code; HTTPS is a deployment duty | Headers per F8, plus `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. HSTS is on whenever cookies are `Secure`. TLS termination is the reverse proxy's job (section 5). |
| 15 | Least privilege | Met | Four roles with additive permissions. Juniors cannot assign others, manage the SLA, manage intel or rules, purge logs, read the audit log or drive the incident lifecycle (tests). The mentor is a system account that cannot sign in. Profile updates cannot change role or flags (test). |
| 16 | Third-party dependency review | Met (as of 2026-12-13) | `pip-audit`: no known vulnerabilities after upgrading `python-multipart` to 0.0.34. `npm audit`: 0 vulnerabilities. Dependencies are kept small: no ORM plugins, UI kits or chart libraries. |
| 17 | Never execute uploaded or imported content | Met | Uploads are parsed in memory as text and never written to disk or passed to a shell or interpreter. There is no `eval`, `exec`, `subprocess` or `pickle` in the app. Rule YAML uses `yaml.safe_load`. Rule regexes are vetted (F1). Shell-like strings in uploads have no effect (test). |
| 18 | Isolated, synthetic simulations | Met | The app imports no network client libraries (`requests`, `httpx`, `socket` and so on). Scenario "attacks" are generated records using documentation IP ranges (RFC 5737) and harmless markers. The Testing Lab runs in memory on labelled synthetic datasets. |

### Per-phase security testing

Every phase shipped with tests covering its own authentication, authorization and validation paths
(see `tests/test_auth.py` … `tests/test_phase8.py`). This Phase 8 review adds a cross-cutting suite
(`tests/test_security.py`, 33 tests, plus `tests/test_deploy.py`) that checks the requirements above for the whole application at
once.

## 4. Remaining limitations (accepted for a training lab)

| # | Limitation | Impact | Recommended remedy |
|---|---|---|---|
| L1 | Rate limits are **in-process memory**. | Limits reset on restart and are not shared between workers or hosts. | Use Redis (or the reverse proxy's limiter) before running more than one worker. |
| L2 | Per-account lockout can be **triggered by someone else** (account-lockout DoS). | An attacker who knows a username can lock it for 15 minutes. The IP limiter slows this down but does not stop a distributed source. | Progressive delays or CAPTCHA instead of hard lockout; SSO with the identity provider's protections. |
| L3 | **No MFA or SSO**; local accounts only. | A stolen password is enough to sign in. | OIDC/SAML SSO with MFA (README *Next steps*). |
| L4 | **No breached-password check**. | Policy-compliant but leaked passwords are accepted. | Check new passwords against a k-anonymity breach list (HIBP range API) or a local list. |
| L5 | **The ReDoS vetting is heuristic.** | It blocks the known catastrophic shapes, but a crafted pattern of another shape could still be slow. Exposure is limited by the 256-character pattern cap and 4096-character subject cap. | Use a linear-time engine (`google-re2`) for rule regexes. |
| L6 | The client IP behind a proxy depends on **`CLIENT_IP_HEADER` / `TRUSTED_PROXY_HOPS` matching the hosting platform**. | On the live Render service, `TRUSTED_PROXY_HOPS=1` recorded rotating internal proxy addresses (10.192–10.194.x). That meant a few shared rate-limit buckets: one person's failures could briefly throttle others. It was never spoofable. The Blueprint now uses Cloudflare's `CF-Connecting-IP`, which trusts that onrender.com traffic always passes through Cloudflare. | After each platform change, compare Profile → Account activity → Source IP with your own address. |
| L7 | **Database protection depends on the backend.** A SQLite file has OS-level protection only. | With SQLite there is no encryption at rest and there are no database-level users. PostgreSQL (e.g. Neon) is supported: TLS with `sslmode=require`, and the URL is a deployment secret. The app user still owns the schema, because migrations run at start-up. | Use a separate migration role and a least-privilege runtime role. |
| L8 | **Shared team records** (alerts, incidents, cases, final reports) are visible to every analyst. | Matches SOC practice. A learner can read a peer's *final* report on the same scenario alert. | Per-cohort tenancy, or hide scenario-generated alerts from other trainees. |
| L9 | The **dev server has no CSP** (hot reload needs inline scripts). | Only the production build is protected by the page CSP. | Serve only `npm run build` output in any shared environment. |
| L10 | **No independent penetration test.** | Unknown issues may remain. | An external test before any internet exposure. |

## 5. Production deployment checklist

1. `APP_ENV=production` and `SESSION_COOKIE_SECURE=true`. The app refuses to start otherwise; demo seeding is also refused in production.
2. Terminate TLS at a reverse proxy (nginx/Caddy), redirect HTTP to HTTPS and forward only `/api` to uvicorn.
3. Have the proxy add `Content-Security-Policy` as a header, with `frame-ancestors 'none'`.
4. Serve the `frontend/dist` build from the same origin as `/api`, so cookies stay `SameSite=Strict` and there is no CORS.
5. Set `CORS_ORIGINS` to the exact production origin only.
6. Set `TRUSTED_PROXY_HOPS` to the number of proxies that append to `X-Forwarded-For`, and verify it (L6). Use one worker until L1 is addressed. The Docker image does both.
7. Store `.env` with mode 600, restrict the database file to the service account, and back it up.
8. Create real accounts with `python -m app.manage create-user`. Never run `seed-demo`.
9. Re-run `pip-audit` and `npm audit` on every release.

## 6. How to re-run the checks

```bash
cd backend && source .venv/bin/activate
python -m pytest -q tests/test_security.py tests/test_phase8.py
python -m pytest -q
pip install pip-audit && pip-audit -r requirements.txt
cd ../frontend && npm audit && npm run build
```

Results on 2026-12-13:
- backend: **221 passed**;
- frontend: 44 passed (1 conditional skip);
- type check, lint (0 errors) and production build pass;
- `pip-audit`: no known vulnerabilities;
- `npm audit`: 0 vulnerabilities;
- production-build browser sweep under CSP: no violations or errors on any page.
