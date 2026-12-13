# CYBERDEFENSE SECURITY — Junior SOC Analyst Work Simulation Platform

A simulated Security Operations Center in which you work as a **Junior SOC Analyst (Tier 1)**
under the mentorship of **Michael Carter, Senior SOC Analyst**. All data is synthetic or
authorized lab data; the platform performs defensive analysis only.

> **Build status: complete (Phases 1–8).** All fourteen console modules work end to end on a
> SQLite database: log ingestion, detection, alert triage, investigation with mentor evaluation,
> incidents, cases, PDF reports, shift handover, ten guided scenarios, a detection testing lab,
> a MITRE ATT&CK reference, a Learning Center in Azerbaijani and performance tracking.

## Architecture

```
backend/                 Python 3.12+ · FastAPI · SQLAlchemy 2 · Pydantic v2 · Alembic · SQLite
  app/core/              config (env vars), security (Argon2id, password policy), roles & permissions
  app/db/                engine/session, declarative base, UTC datetime type
  app/models/            users & sessions, onboarding, audit, logs/events, detection rules & runs,
                         simulated activity (hidden ground truth), alerts, investigations, evidence &
                         custody, incidents, cases, reports, shifts, scenario runs, learning attempts, XP ledger
  app/ingestion/         readers (JSON/CSV/text), timestamp parsing, per-source normalizers,
                         pipeline, lab traffic generator, synthetic sample datasets
  app/detection/         Sigma-inspired rule parser and engine, 11 native rules, MITRE ATT&CK catalogue,
                         Detection Rule Testing Lab (in-memory labeled datasets)
  app/simulation/        activity patterns with ground truth, injection, the ten training scenarios
  app/investigation/     playbooks, lab threat intelligence, mentor explanations
  app/reporting/         dependency-free PDF writer
  app/training/          Learning Center topics and knowledge checks
  app/reference/         Windows Event ID reference content (EN + AZ)
  app/schemas/           request/response models (strict: unknown fields rejected)
  app/services/          auth, onboarding, audit, events, dashboard, alerts/SLA, investigations &
                         evaluation, incidents & cases, reports, shifts, scenarios, performance
  app/api/               dependencies (auth gates, require_permission) and routers
  app/manage.py          CLI: seed-demo, create-user
  alembic/               database migrations (one per phase, reversible)
  tests/                 pytest suite
frontend/                React 19 · TypeScript · Vite · Tailwind CSS v4 · React Router
  src/auth/              session context and routing gates
  src/components/        UI kit, layout shell, charts, logs, alerts, rules, investigation and case widgets
  src/config/            navigation registry, labels and tones
  src/content/           onboarding copy (English UI, Azerbaijani mentor explanations)
  src/pages/             one page per console module plus detail pages
  src/test/              Vitest + Testing Library tests
```

The SOC data lifecycle the platform implements:
`Raw Log → Normalized Event → Detection Rule → Alert → Investigation → Incident → Case → Report`

## Security design

The full Phase 8 security review covers all 18 requirements, the findings and fixes, the remaining limitations and a production checklist: see [SECURITY_REVIEW.md](SECURITY_REVIEW.md).

- **Passwords**: Argon2id (`argon2-cffi`). Policy: at least 12 characters, with upper and lower case, a digit and a symbol, and it must not contain the username. Enforced server-side.
- **Sessions**: server-side. The browser holds a random 256-bit token in an `HttpOnly`, `SameSite=Strict`, `Path=/api` cookie (`Secure` is required in production). Only the SHA-256 of the token is stored. A session expires after 8 h (one shift) or after 60 min of inactivity. Sessions are revoked on logout. Changing the password revokes all other sessions.
- **CSRF**: state-changing requests must send the `X-SOC-Client: web` header. Combined with SameSite=Strict and a restrictive CORS policy, a cross-site page cannot forge requests.
- **Brute force and rate limits**: the account locks for 15 min after 5 failures (configurable). Separately, one client IP gets at most 10 failed sign-ins per 5 min (then 429 with `Retry-After`), which stops password spraying across many usernames. Wrong current passwords on the change-password form are limited to 5 per 15 min. Every failure returns the same generic message, and a password hash is computed even for unknown users to prevent timing attacks.
- **Temporary passwords**: accounts are provisioned with `must_change_password`. Until the password is changed, the API refuses every endpoint except `me`, change-password and logout.
- **Authorization**: roles are `junior_analyst`, `senior_analyst`, `soc_manager` and `admin`, each mapped to fine-grained permissions. Work endpoints in later phases use `require_permission(...)`, which also requires completed onboarding. Denials are audited.
- **Audit trail**: logins, failures, lockouts, password changes, session revocations, profile changes and onboarding progress are written to `audit_logs`.
- **Input validation**: strict Pydantic schemas. Users cannot change their role, email or title through the profile API. Request bodies are size-limited while they stream in: 1 MiB for JSON, and the upload limit for log files. Uploaded JSON is depth-limited. Validation errors never echo the submitted value. Rule regexes are checked for catastrophic backtracking (ReDoS).
- **Headers**: `Content-Security-Policy` (API: `default-src 'none'`; production frontend build: same-origin only, no inline scripts), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cache-Control: no-store` on the API, and HSTS whenever cookies are HTTPS-only.
- **Answer keys stay on the server**: the expected verdict, escalation decision, key facts, scenario timeline and mentor feedback are stored in backend tables or modules that ordinary API responses never serialize. They are returned only after the investigation is submitted, and the grading itself runs on the server. A test checks every relevant GET endpoint for leaks while a scenario is open (`tests/test_phase8.py`).
- **Data isolation**: juniors only see their own investigations; scenario runs, knowledge-check attempts and XP are per user. Starting scenarios is limited to 6 per hour per analyst, because each start writes synthetic events.
- **Defensive content only**: scenario "attacks" are text records with documentation-range IPs (RFC 5737) and harmless marker strings. Nothing is executed, scanned or fetched; the Testing Lab parses and compares records in memory.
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
| `demo.analyst` | Junior SOC Analyst. Temporary password: set `DEMO_INITIAL_PASSWORD` in `.env` or use the random one printed by `seed-demo` |
| `demo.lead` | Senior SOC Analyst / shift lead (rule tuning, Sigma import, assignment). Temporary password: `DEMO_LEAD_INITIAL_PASSWORD` or the random one printed |

On first sign-in you must choose a new password, then complete onboarding.
To reset the demo account's password: `python -m app.manage seed-demo --reset-demo-password`.
To provision another analyst: `python -m app.manage create-user --username j.doe --email j.doe@cyberdefense.lab --full-name "Jane Doe"`.

The mentor, Michael Carter (`m.carter`), is a system account that cannot sign in.

## Deploying

The repository builds into **one container**: the React build is served by FastAPI from the same
origin as the API. That keeps the session cookie `SameSite=Strict`, needs no CORS, and lets the
server send the page CSP as a header.

### Render (one click, from this GitHub repository)

1. Sign in at [render.com](https://render.com) with GitHub.
2. **New → Blueprint**, pick this repository. Render reads `render.yaml` and creates the
   `cyberdefense-soc` web service (Docker, free plan), with random values for
   `BOOTSTRAP_ANALYST_PASSWORD` and `BOOTSTRAP_LEAD_PASSWORD`.
3. Wait for the first deploy (the image build takes a few minutes), then open the `onrender.com` URL.
4. Sign in as `analyst` (junior) or `lead` (senior). Their temporary passwords are under the
   service's **Environment** tab. Both must be changed at first sign-in.
5. After signing in, check **Profile → Account activity → Source IP** shows your own address
   (see *Client IP* below).

**Free-plan caveats**:
- The service sleeps after about 15 idle minutes, and the first request then takes up to a minute.
- The free plan has **no persistent disk**. Keep the data in a free hosted PostgreSQL database
  instead (below); otherwise the SQLite fallback is wiped on every restart, sleep or redeploy.

### Persistent data for free: Neon PostgreSQL

1. Create a free project at [neon.tech](https://neon.tech). Pick the region closest to the Render
   service: the Blueprint's default is Oregon, so choose AWS US West 2 (Oregon).
2. In Neon, open **Connect** and copy the connection string
   (`postgresql://…@….neon.tech/neondb?sslmode=require…`).
3. In Render, go to **cyberdefense-soc → Environment → Add Environment Variable**: key
   `DATABASE_URL`, value the connection string. Then **Save Changes**, which redeploys.
4. On start the container migrates the Neon database and runs the bootstrap. From then on, data,
   passwords and progress survive sleeps, restarts and redeploys. The accounts are created once,
   from the temporary passwords, and are never reset.

The app accepts `postgres://` and `postgresql://` URLs and uses psycopg 3, with connection
health checks for Neon's idle suspend. The free tier's storage (0.5 GB at the time of writing) holds
a few hundred thousand events. Purge old batches under Logs if it fills up.

### Any Docker host

```bash
docker build -t cyberdefense-soc .
docker run -d --name soc -p 8000:8000 -v soc-data:/data \
  -e BOOTSTRAP_ANALYST_PASSWORD='<temporary password>' \
  -e BOOTSTRAP_LEAD_PASSWORD='<temporary password>' \
  cyberdefense-soc
```

Put an HTTPS reverse proxy in front of it. The image runs with `APP_ENV=production` and
`SESSION_COOKIE_SECURE=true`, so sign-in only works over HTTPS. Browsers also accept it on
`http://localhost` for a quick local check.

On start the container:
1. migrates the database (`alembic upgrade head`);
2. runs `python -m app.manage bootstrap`, which installs the mentor persona, the 11 native rules,
   the asset directory and lab intel, and creates `analyst` and `lead` only if their temporary-password
   secrets are set. It never prints or generates passwords and never changes existing accounts;
3. serves on `$PORT` as an unprivileged user.

**Client IP**: the audit trail and the per-IP login limit need the real client address.
- `CLIENT_IP_HEADER` names a header that the edge proxy always overwrites. On Render it is
  `cf-connecting-ip`, because Render serves through Cloudflare.
- Otherwise, `TRUSTED_PROXY_HOPS` gives the number of proxies that append to `X-Forwarded-For`, and
  the address is read from the right end, which clients cannot forge.
- With neither set, the TCP peer is used (a plain Docker host with no proxy).

A wrong value can only merge clients together in the rate limiter; it cannot let one client choose
its own address. On Render, `X-Forwarded-For`'s right end turned out to be a rotating internal
proxy (10.x), which is why the Blueprint uses the Cloudflare header.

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
incident metrics stay at zero / "—" until those records exist.
Event severity is a property of the single log record (most are Informational or Low; a few, such as
1102 *audit log cleared*, are High). Alert severity reflects the rule that correlated the evidence.

## Detection engine (Phase 3)

Rules are Sigma-inspired YAML evaluated by a Python engine (`backend/app/detection/`) over the
normalized events. They run automatically after every ingestion (scoped to the ingested log sources);
seniors can also run them manually. Supported syntax: selections with `contains`, `startswith`,
`endswith`, `re`, `all`, `cidr`, `gt/gte/lt/lte` modifiers and wildcards; `and/or/not`, parentheses,
`1 of sel*`, `all of them`; aggregations `count()`, `count(field)` (distinct), `sum(field)` with
`by` grouping and a `timeframe`. Matching events are grouped per entity into a sliding window that
keeps extending while matches continue, and events already attached to an alert of the same rule are
never re-alerted, so re-runs are idempotent.

| ID | Rule | Logic | ATT&CK |
|---|---|---|---|
| CDS-DR-001 | Multiple Failed Login Attempts | ≥5 × 4625 per account / 10m | T1110 |
| CDS-DR-002 | Potential Password Spraying Pattern | ≥5 distinct accounts failing from one IP / 15m | T1110.003 |
| CDS-DR-003 | Suspicious PowerShell Activity | 4688 powershell with encoded/hidden/bypass/download arguments | T1059.001, T1027 |
| CDS-DR-004 | Unusual Privileged Account Activity | members added to admin groups (4728/4732/4756) | T1098, T1078 |
| CDS-DR-005 | Suspicious Outbound Network Connection | ≥5 internal→external flows to a non-standard port / 1h | T1071, T1571 |
| CDS-DR-006 | Multiple Account Lockouts | ≥3 × 4740 / 30m | T1110, T1531 |
| CDS-DR-007 | Unusual Web Server Requests | ≥10 probe-like requests per client / 10m | T1190, T1595 |
| CDS-DR-008 | Unusual Data Transfer Volume | ≥200 MB outbound per host / 1h | T1041, T1048 |
| CDS-DR-009 | Windows Security Audit Log Cleared | 1102 | T1070.001 |
| CDS-DR-010 | SSH Brute Force Against Linux Host | ≥10 failed SSH logins per source / 10m | T1110 |
| CDS-DR-011 | Executable Started From User Downloads Folder | 4688 with an image under `\Users\…\Downloads\*.exe` | T1204.002 |

Seniors tune threshold, window, severity, confidence and enablement (versioned, audited with a
reason); alerts record the rule version that produced them. Sigma rules can be validated (read-only
dry run against stored events) by everyone and imported by seniors.

**Simulated security activity.** The generator can mix in 1–6 unlabelled activities drawn from 13
patterns (brute force leading to compromise, password spraying, encoded PowerShell from Office, privileged
group misuse with log clearing, C2 beaconing, data exfiltration, web probing, SSH brute force, a
known-malicious downloaded executable, plus benign admin maintenance, approved offsite backups, an
approved software install and a stale service-account credential). The
ground truth (expected verdict, whether escalation is required, key facts) is stored only in a backend
table that the API never serializes; it is used later to grade investigations.

## Alert queue (Phase 4)

**Lifecycle.** New → Acknowledged → Investigating → Escalated / Resolved → Closed. Acknowledging
assigns the alert to you if it is unassigned. Starting an investigation creates the investigation
record. Escalation and resolution come from the investigation verdict (Phase 5), and closing or
reopening is a senior review step. Every change is appended to the alert's activity history and the
audit log.

**Assignment.** Juniors can take unassigned alerts or release their own; seniors (shift lead) can
assign to anyone. The queue supports bulk acknowledge and bulk assign.

**Priority model** (computed when the alert is raised, stored with an explanation per factor):

| Factor | Points |
|---|---|
| Severity | critical 40 · high 30 · medium 20 · low 10 · info 5 |
| Detection confidence | high 15 · medium 10 · low 5 |
| Asset importance (inventory criticality of the most important host involved) | critical 25 · high 18 · medium 10 · low 5 · unknown 8 |
| Context | privileged account +10 · executive +6 · external source +5 · +5 per related open alert on the same entity (max 10); capped at 20 |
| Business impact (from mapped ATT&CK tactics) | exfiltration/impact 10 · privilege escalation, persistence, C2 8 · execution, defense evasion 7 · … |

Score ≥ 75 → P1, ≥ 55 → P2, ≥ 35 → P3, else P4. The asset inventory and identity directory of the
fictional organization (`backend/app/org/directory.py`) provide the context.

**SLA.** Editable per priority (senior/manager, audited with a reason; open alerts are recalculated).
Defaults: P1 15 min / 4 h, P2 30 min / 8 h, P3 2 h / 24 h, P4 8 h / 72 h (acknowledge / respond). The
acknowledge clock stops on acknowledgement. The response clock stops on resolution or escalation, and
the last 25% of the window counts as *at risk*. The queue highlights alerts that need attention: SLA
at risk or breached, acknowledgement overdue, or an unassigned P1/P2.

## Investigations (Phase 5)

**Workspace.** "Start investigation" on an alert opens `/investigations/:id` with eleven panels:
Alert Overview, Related Events, Timeline, Source Information, Destination Information, User / Host
Context, Event Correlation (pivot on user, host or IP within ±30 min to ±24 h), MITRE ATT&CK Mapping,
Evidence Collection, Investigation Notes (autosaved, with the playbook checklist) and Final Verdict &
Escalation. Only the assigned analyst can edit. Seniors can read any investigation and add a review
note after submission.

**Evidence chain of custody.** Evidence is collected from log events, threat-intel lookups, asset and
identity records, or recorded as an analyst observation. Each item stores a content snapshot, a
mandatory description, the collector and time, and a SHA-256 of the canonical content. Custody
entries (collected / verified / retracted) are append-only, and "Verify integrity" recomputes the
hash. Evidence is never edited or deleted: it is retracted with a reason. After submission the record
is frozen.

**Verdicts.** True Positive, False Positive, Benign Positive or Inconclusive. The justification needs
at least 50 characters, and an escalation needs a reason of at least 20. Submitting escalates or
resolves the alert.

**Answer keys stay on the server.** Each simulated activity's expected verdict, escalation
requirement and key facts are stored in `simulated_activities` and are never serialized before
submission (`tests/test_investigations.py` checks the workspace payload for leaks). An alert is
graded against the simulated activity that produced the majority of its events. Uploaded or
unlabeled data is reported as *Not graded*.

**Mentor evaluation** (Michael Carter; explanation in Azerbaijani and English):

| Component | Points | How |
|---|---|---|
| Classification | 40 | exact verdict 40 · Benign/False Positive confusion 20 · Inconclusive but escalated where a True Positive was expected 15 · otherwise 0 |
| Evidence | 30 | relevant log events (12) · pivot beyond the alert's own events (10) · context evidence such as TI, asset or identity (5) · precision ≥ 70% relevant (3) |
| Justification | 30 | key identifiers named (10) · length (8) · cites evidence IDs or event codes (6) · ATT&CK mapping consistent with the verdict (6) |
| Escalation | penalty | missed escalation −15 · unnecessary escalation −5 |

Outcomes: correct conclusion with strong evidence, correct with weak justification, incorrect
conclusion, incomplete investigation, incorrect escalation, unnecessary escalation. Time spent is
recorded but never scored.

**Playbooks** (`/playbooks`, mapped from the alert's rule): failed logins (CDS-DR-001/002/010),
suspicious PowerShell (003), privileged account change / log clearing (004/009), suspicious outbound
connection (005), unusual data transfer (008) and account lockouts (006).

**Threat intelligence** (`/threat-intel`): a lab-only indicator store seeded with documentation-range
IPs, domains and sample SHA-256 values (malicious C2, suspicious scanners, benign backup vendor and
DNS). There are no external lookups. A lookup also reports sightings in the ingested logs. Seniors
(`intel:manage`) can add indicators and deactivate or reactivate them with an audited reason.

## Incidents, cases, reports and shifts (Phase 6)

**Incidents** are raised automatically when an investigation is submitted with an escalation. The
incident takes its severity from the alert (at least *high* for P1 alerts), the affected hosts and
accounts from the evidence, and the techniques from the analyst's ATT&CK mapping. Lifecycle:
Active → Contained → Resolved → Closed (and Reopen). Senior analysts (`incidents:manage`) drive the
lifecycle, record containment actions, assign an owner and edit the impact. Any analyst can add notes.
Resolving needs a resolution summary of at least 30 characters, and it resolves the escalated alerts
behind the incident. Every change is appended to the incident timeline and the audit log.

**Cases** group alerts, incidents and evidence: ID, title, description, severity (automatic or set),
status (Open, In progress, Pending review, Closed), owner, linked records, attached evidence (from the
linked investigations, with their SHA-256), an append-only timeline with notes, and a final assessment.
Closing requires a verdict and an assessment of at least 50 characters. Only the owner or a senior
analyst can change a case, while anyone can add notes. Seniors can reopen a closed case.

**Reports** (`/reports`) are written for one case or one incident and have ten sections: Executive
Summary, Incident Overview, Detection Details, Investigation Timeline, Evidence, Analysis, MITRE
ATT&CK Mapping, Impact Assessment, Final Verdict and Recommended Actions. Six sections are written by
the analyst (autosaved). The factual parts (alerts, timeline, evidence with hashes, techniques,
affected assets and accounts, recorded verdicts) are assembled from the database. The editor scores
report quality out of 100 against concrete checks: each section written, outcome stated in the
summary, at least two evidence IDs cited in the analysis, an affected host or account named in the
impact, a verdict consistent with the investigation, and at least three recommended actions.
Finalizing freezes the facts and records the SHA-256 of the PDF.

The PDF comes from a small built-in writer (`backend/app/reporting/pdf.py`) using the standard PDF
fonts, so no extra dependency is needed. It uses A4 pages, a running header marking the lab
environment and DRAFT/FINAL, and "Page X of Y" footers. Characters outside Windows-1252, such as the
Azerbaijani ə/ş/ğ/ı, are transliterated in the PDF.

**Shift management** (`/shifts`). Start a shift (4–12 h), see live shift statistics computed from your
recorded actions (alerts acknowledged, investigations started and submitted, escalations, incidents,
reports), your open alerts, pending investigations and the current queue. End the shift with
handover notes (at least 30 characters) and optionally a named recipient. The summary is frozen with
the shift. The next analyst sees the latest handover and acknowledges it, which is audited.

## Training, Testing Lab, MITRE and performance (Phase 7)

**Scenarios** (`/learning?tab=scenarios`). Ten guided investigations, each with an ID, difficulty,
background (English and Azerbaijani), log sources, the rule that raises the initial alert and a task
list. *Start scenario* generates fresh, quiet background traffic for the scenario's log sources plus
the scenario's activity, ingests it, runs detection and opens an investigation on the initial alert,
assigned to you. The answer key (expected verdict, escalation, timeline, decisive evidence, Michael
Carter's feedback and common mistakes in Azerbaijani) stays on the server until the investigation is
submitted; the scenario page then shows the debrief next to your verdict and score.

| ID | Scenario | Difficulty | Initial alert | Expected |
|---|---|---|---|---|
| SCN-01 | Brute Force Leading to Account Compromise | beginner | CDS-DR-001 | TP, escalate |
| SCN-02 | Password Spraying From an Internal Kiosk | intermediate | CDS-DR-002 | TP, escalate |
| SCN-03 | Suspicious PowerShell Execution | intermediate | CDS-DR-003 | TP, escalate |
| SCN-04 | Suspicious File Hash | intermediate | CDS-DR-011 | TP, escalate |
| SCN-05 | Possible Command-and-Control Traffic | advanced | CDS-DR-005 | TP, escalate |
| SCN-06 | Privileged Account Misuse | advanced | CDS-DR-004 | TP, escalate |
| SCN-07 | Suspicious Web Activity | beginner | CDS-DR-007 | TP, no escalation (failed probing) |
| SCN-08 | Unusual Data Transfer | advanced | CDS-DR-008 | TP, escalate |
| SCN-09 | Administrative Maintenance on Servers | intermediate | CDS-DR-003 | Benign Positive |
| SCN-10 | Service Account Lockouts | intermediate | CDS-DR-006 | False Positive |

(The "Expected" column is documentation for instructors; the application never shows it before submission.)

**Detection Rule Testing Lab** (`/detection-rules/lab`). Runs any rule against one of three labeled
synthetic datasets (baseline day, busy day, quiet night) built in memory from the lab generator plus
every simulated pattern. Labels come from the patterns' ground truth. TP is a malicious event the
rule alerted on, FP is a benign event it alerted on, and TN is a benign event it did not alert on. FN
is a *target* event it missed: a malicious event that matches the rule's selection and comes from
activity the rule is designed for. Other malicious activity is reported as out of scope. The lab
shows precision, recall, F1, the confusion matrix, the alerts the rule would raise (malicious, benign
or mixed, with their source activity) and sample events per class. Threshold and window overrides
apply to the test only. Nothing is persisted or executed. Each test is audited.

**MITRE ATT&CK** (`/mitre`). Techniques grouped by tactic with filtering and a "covered by a rule"
view. For each one: technique ID, name and tactics, a description, how it appears in logs,
investigation recommendations, related detection rules, related alerts and training scenarios, and an
Azerbaijani note. It is a defensive reference only.

**Learning Center** (`/learning`). Twelve topics in Azerbaijani with English terms kept: SOC
fundamentals, SIEM, log analysis, Windows Event Logs, Linux authentication logs, alert triage, incident
response, MITRE ATT&CK, detection engineering, false positives and negatives, evidence handling, and
reporting. Each topic has sections, key terms, links to the matching platform pages, rules and
scenarios, and a three-question knowledge check. Answers are graded on the server (pass with 2 of 3)
and explanations are returned only after submission. Attempts are stored.

**My Performance** (`/performance`). An XP ledger (`xp_ledger`, one entry per source) that only counts
evaluated work:
- mentor-graded investigations earn their score × the scenario difficulty (1.0 / 1.25 / 1.5);
- finalized reports earn half their quality score;
- knowledge checks earn 20 XP the first time they are passed.

Time, clicks, retries and ungraded work earn nothing. The page shows level, current and longest streak
(days with evaluated work), completed investigations, accuracy, average score, average time (shown,
never rewarded), escalation quality, report quality, learning progress, completed scenarios, score
components by rubric area, outcomes, recent graded work, XP history, and a mentor tip aimed at the
weakest rubric area.

## Tests

```bash
cd backend && source .venv/bin/activate && python -m pytest -q
cd frontend && npm run typecheck && npm test && npm run lint && npm run build
# the same backend suite against PostgreSQL (throwaway database; it is dropped and recreated):
TEST_DATABASE_URL=postgresql://user:pass@127.0.0.1/soc_test python -m pytest -q
```

Results at the end of Phase 8:
- backend: 221 pytest tests pass, including the 33-test security suite (`tests/test_security.py`);
- frontend: 44 Vitest tests pass (one test is skipped on purpose: it only applies while some modules are still scheduled);
- type check, lint (no errors) and production build all pass.

Every phase was also exercised in a real browser with Playwright against the running backend. A
final sweep visited every page as both demo users at desktop and phone widths and found no console
errors, server errors, placeholders or horizontal overflow. `npm audit` and `pip-audit` report no
known vulnerabilities.

## Known limitations

- **SQLite by default, PostgreSQL supported.** The whole test suite and every migration pass on
  both (`TEST_DATABASE_URL=postgresql://… pytest`). SQLite is right for a single-instance lab. Detection loads a log source's events into memory
  for each run. Measured with about 87k events: generating and ingesting a
  lab batch takes 3–5 s, the dashboard answers in under 250 ms and event search in under 50 ms, but it is not built for production
  volumes.
- **No real-time push**: pages refresh on load or when you click Refresh; there are no WebSockets.
- **The mentor is rule-based**: Michael Carter's evaluation uses a transparent rubric against each
  scenario's server-side ground truth, not a language model. Free-text justifications are checked for
  named entities, length, evidence citations and ATT&CK references, not for meaning.
- **Uploads are not graded**: alerts raised on uploaded files have no answer key, so only evidence and
  justification are assessed.
- **The PDF writer** uses the standard PDF fonts, so Azerbaijani-specific letters are transliterated
  in PDFs (they display correctly in the web UI).
- **Single organisation, no SSO/MFA**: authentication is local accounts with Argon2id; there is no
  multi-tenant separation.
- **Training-aware Testing Lab**: lab datasets include the scenario patterns, so a determined learner
  could study the lab before a scenario. The lab shows labels only, never scenario answer keys.

## Next steps

1. PostgreSQL with incremental (streaming) detection and a background job queue for ingestion.
2. Live updates for the alert queue and incidents (Server-Sent Events).
3. SSO/OIDC and MFA for analyst accounts; per-team tenancy.
4. Instructor views: cohort dashboards, assigning scenarios, reviewing submissions at scale.
5. More scenarios (lateral movement, phishing mailbox triage, cloud audit logs) and randomized variants of each.
6. An embeddable Unicode font for PDFs, so Azerbaijani letters are not transliterated.

## Phase plan

| Phase | Scope | Status |
|------:|-------|--------|
| 1 | Foundation, authentication, onboarding, profile, roles, navigation | **Done** |
| 2 | SOC dashboard, log ingestion, normalization, Log Explorer, Windows Event ID reference | **Done** |
| 3 | Python detection engine, 11 rules, Sigma-inspired definitions and import | **Done** |
| 4 | Alert queue, priority model, SLA, assignment, lifecycle | **Done** |
| 5 | Investigation workspace, evidence chain of custody, playbooks, threat intel, mentor evaluation | **Done** |
| 6 | Incidents, case management, reports (PDF), shift management | **Done** |
| 7 | Scenarios, Detection Rule Testing Lab, MITRE ATT&CK, Learning Center, performance | **Done** |
| 8 | Integration, security review, performance, QA, UI refinement | **Done** |
