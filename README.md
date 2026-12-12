# CYBERDEFENSE SECURITY — Junior SOC Analyst Work Simulation Platform

A simulated Security Operations Center in which you work as a **Junior SOC Analyst (Tier 1)**
under the mentorship of **Michael Carter, Senior SOC Analyst**. All data is synthetic or
authorized lab data; the platform performs defensive analysis only.

> **Build status: Phase 2 of 8 complete** — foundation, authentication, onboarding, profile,
> SOC Overview dashboard and Log Explorer (ingestion, normalization, search, Windows Event ID reference).
> All other console modules are visible in the navigation and clearly labelled with the phase in
> which they become functional. None of them shows simulated data.

## Architecture

```
backend/                 Python 3.12+ · FastAPI · SQLAlchemy 2 · Pydantic v2 · Alembic · SQLite
  app/core/              config (env vars), security (Argon2id, password policy), roles & permissions
  app/db/                engine/session, declarative base, UTC datetime type
  app/models/            User, UserSession, OnboardingStepCompletion, AuditLog,
                         IngestionBatch, IngestionError, Event, Alert, Investigation, Incident
  app/ingestion/         readers (JSON/CSV/text), timestamp parsing, per-source normalizers,
                         pipeline, lab traffic generator, synthetic sample datasets
  app/reference/         Windows Event ID reference content (EN + AZ)
  app/schemas/           request/response models (strict: unknown fields rejected)
  app/services/          auth/session lifecycle, onboarding flow, audit trail, organization data,
                         event search & facets, dashboard metrics
  app/api/               dependencies (auth gates, require_permission) and routers
  app/manage.py          CLI: seed-demo, create-user
  alembic/               database migrations
  scripts/build_samples.py  regenerates the deterministic sample datasets
  tests/                 pytest suite
frontend/                React 19 · TypeScript · Vite · Tailwind CSS v4 · React Router
  src/auth/              session context and routing gates
  src/components/        UI kit, layout shell, profile widgets, charts, Log Explorer tabs
  src/config/            14-module navigation registry (with phase scheduling)
  src/content/           onboarding copy (English UI, Azerbaijani mentor explanations)
  src/pages/             login, password change, onboarding, overview, profile, module pages
  src/test/              Vitest + Testing Library tests
```

The SOC data lifecycle the later phases implement:
`Raw Log → Normalized Event → Detection Rule → Alert → Investigation → Incident → Case → Report`

## Security design

- **Passwords**: Argon2id (`argon2-cffi`). Policy: at least 12 characters, with upper and lower case, a digit and a symbol, and it must not contain the username. Enforced server-side.
- **Sessions**: server-side. The browser holds a random 256-bit token in an `HttpOnly`, `SameSite=Strict`, `Path=/api` cookie (`Secure` is required in production). Only the SHA-256 of the token is stored. A session expires after 8 h (one shift) or after 60 min of inactivity. Sessions are revoked on logout. Changing the password revokes all other sessions.
- **CSRF**: state-changing requests must send the `X-SOC-Client: web` header. Combined with SameSite=Strict and a restrictive CORS policy, a cross-site page cannot forge requests.
- **Brute force**: the account locks for 15 min after 5 failures (configurable). Every failure returns the same generic message, and a password hash is computed even for unknown users to prevent timing attacks.
- **Temporary passwords**: accounts are provisioned with `must_change_password`. Until the password is changed, the API refuses every endpoint except `me`, change-password and logout.
- **Authorization**: roles are `junior_analyst`, `senior_analyst`, `soc_manager` and `admin`, each mapped to fine-grained permissions. Work endpoints in later phases use `require_permission(...)`, which also requires completed onboarding. Denials are audited.
- **Audit trail**: logins, failures, lockouts, password changes, session revocations, profile changes and onboarding progress are written to `audit_logs`.
- **Input validation**: strict Pydantic schemas. Users cannot change their role, email or title through the profile API.
- **Secrets and config**: all configuration comes from environment variables (`backend/.env.example`). There are no hardcoded credentials, and demo seeding is refused when `APP_ENV=production`.

## Running locally

Prerequisites: Python 3.12+ and Node.js 20+.

### Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env            # adjust if needed
alembic upgrade head            # create / migrate the SQLite database
python -m app.manage seed-demo  # create mentor persona + demo analyst (prints temp password)
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

API docs (development only): http://127.0.0.1:8000/api/docs

### Frontend

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173 (proxies /api to the backend on :8000)
```

### Demo account

| Username       | Password                                                                 |
|----------------|--------------------------------------------------------------------------|
| `demo.analyst` | Temporary. Set `DEMO_INITIAL_PASSWORD` in `.env` or use the random one printed by `seed-demo` |

On first sign-in you must choose a new password, then complete onboarding.
To reset the demo account's password: `python -m app.manage seed-demo --reset-demo-password`.
To provision another analyst: `python -m app.manage create-user --username j.doe --email j.doe@cyberdefense.lab --full-name "Jane Doe"`.

The mentor, Michael Carter (`m.carter`), is a system account that cannot sign in.

## Log management (Phase 2)

**Data origins.** Every event carries an origin label shown throughout the UI:
*Imported* (uploaded by an analyst), *Synthetic sample* (curated datasets shipped in
`backend/app/ingestion/samples/`) and *Lab generated* (the platform's traffic generator).
Only synthetic or authorized lab data may be uploaded; files are parsed as data and never executed.

**Supported sources and formats.**

| Source | Typical format | Notes |
|---|---|---|
| Windows Event Logs | JSON array / JSON Lines / CSV / key=value text | EventID required; 4624, 4625, 4634, 4648, 4672, 4688, 4720, 4726, 4732, 4740 and others mapped |
| Linux authentication | syslog text (classic `Mmm dd hh:mm:ss` or ISO timestamps) | sshd logins and invalid users, PAM, sudo, account and group changes, lockouts |
| Application | JSON Lines or `timestamp LEVEL [service] message` text | |
| Firewall | CSV or key=value text | allow/deny, ports, bytes |
| Network | CSV (Zeek-like flows/DNS) | connection state, DNS queries |
| Web server | Common/Combined Log Format text, JSON, CSV | default hostname applied when missing |

**Pipeline.** Upload → validation (size ≤ 10 MB, ≤ 50,000 records, UTF-8 text, no binary, allowed
extension, SHA-256 duplicate check) → reader → per-source normalizer → common event schema. The
original raw record is stored with every event. Records that cannot be parsed are **rejected and
reported** (record number, reason, raw excerpt); recoverable problems (e.g. an invalid port) become
**warnings** on an accepted event. Timestamps without an offset use the timezone chosen at upload.

**Lab traffic generator.** Ingestion → *Generate lab traffic* creates background activity for the
fictional organization in each source's native format and runs it through the same pipeline. It uses
only RFC 5737 documentation IP ranges for external addresses. Rebuild the sample files with:

```bash
cd backend && python -m scripts.build_samples
```

**Dashboard metrics.** Every value on the SOC Overview is calculated from the database at request time
(no stored or hardcoded statistics); each tile's ⓘ explains its formula. Alert, investigation and
incident metrics stay at zero / "—" until later phases create those records (detection engine: Phase 3).
Event severity is a property of the single log record (most are Informational or Low; a few, such as
1102 *audit log cleared*, are High). Alert severity, which reflects correlated evidence, arrives with Phase 3.

## Tests

```bash
cd backend && source .venv/bin/activate && python -m pytest -q
cd frontend && npm test && npm run typecheck && npm run build
```

## Phase plan

| Phase | Scope | Status |
|------:|-------|--------|
| 1 | Foundation, authentication, onboarding, profile, roles, navigation | **Done** |
| 2 | SOC dashboard, log ingestion, normalization, Log Explorer, Windows Event ID reference | **Done** |
| 3 | Python detection engine, 8+ rules, Sigma-inspired definitions | Planned |
| 4 | Alert queue, priority model, SLA, assignment, lifecycle | Planned |
| 5 | Investigation workspace, evidence chain of custody, playbooks, threat intel, mentor evaluation | Planned |
| 6 | Incidents, case management, reports (PDF), shift management | Planned |
| 7 | Scenarios, Detection Rule Testing Lab, MITRE ATT&CK, Learning Center, performance | Planned |
| 8 | Integration, security review, performance, QA, UI refinement | Planned |
