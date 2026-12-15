# Learning Center Expansion: Architecture Review and Implementation Plan

Status: **draft for approval**. No code has been changed for this plan.
Scope: 5 new tracks, 43 modules (Windows Event Logs 10, Linux Logs 8, SIEM 10, Phishing Analysis 7, Malware Triage 8).

---

## Part A. What exists today (architecture review)

### A1. Backend (FastAPI + SQLAlchemy + Alembic)

| Area | Where | What it does now |
|---|---|---|
| Networking content model | `app/training/networking/track.py` | `TrackModule` → `Lesson` (sub-topic) → `Section` (body, simple, example, table, code, note) + `Question`; `PTLab` (Packet Tracer task); `Soc` (evidence, tasks, conclusion, model answer, key points); `Task` (choice or text, `tool`, hint, evidence). |
| Module content | `app/training/networking/mods/m01…m23.py` (≈10,000 lines) | One Python file per module, written with short builders `S()`, `Q()`, `L()`, `T()`, `PT()` from `mods/_h.py`. |
| Registry | `mods/registry.py` | Roadmap order, categories, `prepare()` shuffles options per item in a stable way. |
| Grading | `track.py` | `grade_lesson`, `grade_tasks`, `validate_tasks`; pass marks: lesson n−1 (n>2), lab and SOC 75 %. |
| Progress | `networking/progress.py` | Derived only from `track_attempts` rows. Gating: all lesson checks → lab → SOC. XP items: 5 per lesson check, 40 lab, 60 SOC, once each. |
| Persistence | `TrackAttempt` (`track_attempts`) | `user_id, track, module, part (lesson/lab/soc/pt), item, answers JSON, correct, total, passed, created_at`. **Already has a `track` column**: new tracks need no new attempts table. |
| XP | `services/performance.py` `sync_ledger` | Builds the `xp_ledger` idempotently from evaluated work; networking entries use `source_type="network"`. Leaderboard reads the ledger. |
| API | `api/routes/training.py` | `/learning/tracks`, `/learning/tracks/networking`, `/…/{key}`, `/…/lessons/{lesson}/check`, `/…/lab`, `/…/soc`, `/…/pt/{id}` (self-reported, no XP), `/…/certificate`. |
| Answer secrecy | `track.theory()`, `track.lab()`, `track.soc()` | Public views strip `correct`, `accept`, `explanation`, `model_answer`; they are returned only in the grading response. Tests check this. |
| Certificate | `services/performance.py` `networking_certificate` | Computed on request; ID = hash of user + track + completion time. Not stored, no public verification yet. |
| Existing short topics | `app/training/learning.py` | 13 single topics (incl. `windows-logs`, `linux-logs`, `siem`). **These stay unchanged.** |
| Scenarios | `app/simulation/scenarios.py` | Full SOC investigations in the workspace, with `difficulty` beginner/intermediate/advanced and XP multiplier. |
| SOC reports | `services/reports.py`, `Report` model | 10-section case report with an automatic quality score. It is workspace-scoped and tied to cases/incidents, so **it is not reused directly** for capstone reports (see B6). |
| Detection lab | `detection/lab.py` | Rule testing on synthetic datasets with a confusion matrix; useful for SIEM modules 5–6. |
| Synthetic data | `ingestion/generator.py`, `ingestion/samples` | Existing generator of synthetic events (Windows, Linux, web, firewall). |
| Auth | `require_permission(Permission.TRAINING_ACCESS)` | All Learning routes need it. Trainees have it. |

### A2. Frontend (React 19 + Vite + Tailwind)

| Area | Where | Note |
|---|---|---|
| Track list | `pages/NetworkingTrackPage.tsx` | Networking-specific. |
| Module page | `pages/NetworkModulePage.tsx` (623 lines) | Five tabs: Theory → Check → Lab → SOC → Done. Components inside are generic in shape but typed `Net*`. |
| Lab tools | `components/networking/` | `LabTerminal`, `CiscoCli`, `CaptureViewer`, `SubnetCalculator`; pure TypeScript interpreters (`terminalEngine.ts`, `cliEngine.ts`): nothing is ever executed on a real machine. **This is the pattern for the new simulators.** |
| Routes | `App.tsx` | `/learning/networking`, `/learning/networking/:moduleKey`, `/learning/networking/tools`, `/learning/networking/certificate`. |

### A3. What can be reused as is

- `TrackAttempt` table, gating and XP logic (generalised, not rewritten).
- Section/Lesson/Question/Task data shapes and builders.
- Grading and answer-hiding rules.
- The five-tab module page and the "pure interpreter" lab-tool approach.
- The leaderboard and XP ledger.

---

## Part B. Technical design

### B1. A generic track engine, Networking kept intact

- New package `app/training/tracks/` holding the **same** data classes, moved out of `networking/track.py`.
- `networking/track.py` stays as a thin re-export, so every existing import and the 23 module files keep working **without edits**.
- A track registry: `TRACKS = {"networking": …, "windows": …, "linux": …, "siem": …, "phishing": …, "malware": …}`, each with key, title, categories, modules and XP source type.

**Networking is not rewritten.** Its content files, keys, progress rows and XP references stay byte-for-byte the same. A regression test pins its 23 modules, its XP totals and its existing API responses.

### B2. API

- New generic routes:
  - `/api/learning/tracks/{track}`
  - `/api/learning/tracks/{track}/{module}`
  - `…/lessons/{lesson}/check`
  - `…/lab`
  - `…/soc`
  - `…/ext/{task}`
  - `…/report`
  - `/api/learning/tracks/{track}/certificate`
- The existing `/learning/tracks/networking/...` URLs keep answering exactly as today. The generic route resolves `networking` to the same code.
- `/learning/tracks` lists all six tracks with progress.

### B3. Database changes (additive only, one Alembic migration)

| Table | Purpose |
|---|---|
| `track_attempts` | **unchanged**. New parts: `ext` (external tool task, self-reported) and `report` (capstone report grade). |
| `track_reports` (new) | Capstone incident reports. Columns: `user_id`, `track`, `module`, `sections` JSON (10 fields), `status` draft/submitted, `score`, `rubric` JSON, `feedback` JSON, `submitted_at`. Per user, not per workspace: it is learning history. |
| `certificates` (new) | Issued certificates. Columns: `cert_id` (unique), `user_id`, `track`, `issued_at`, `full_name_at_issue`. Once issued, a certificate is stored, so it can be verified later. |

No existing column is changed or dropped.

### B4. Module content structure for the new tracks

Same five parts as Networking, plus three extensions.

1. **Theory:** sub-topics with sections, tables, code (commands/queries) and SOC notes. 8–12 sub-topics per module.
2. **Knowledge check:** every sub-topic has its own questions, a mix of multiple-choice and scenario-based (a log excerpt plus a question). Explanations are shown only after submitting.
3. **Interactive lab:** 6–10 tasks per module, answered with the new simulators (B5), graded on the server.
4. **External tool tasks** (`ExtTask`, a generalisation of `PTLab`):
   - Contents: title, tool, installation/setup steps, step-by-step instructions, expected result, completion checklist, and a note on limitations or version differences.
   - Self-reported. **Never XP.**
   - Stored as `part="ext"`.
   - Required for the certificate (B8).
5. **SOC scenario:** evidence, graded questions and a written conclusion. After submission, the mentor solution is shown: approach, how to read the evidence, findings, common mistakes and alternative interpretations, and the recommended conclusion.

Two further extensions:
- **Difficulty level** on every lab task and SOC scenario (B7).
- **Capstone report** on the last module of each track (B6).

Content goes in one Python file per module, like Networking (`app/training/tracks/windows/w01_architecture.py`…). It is served by the API, never bundled into the frontend, so answers cannot leak through frontend source.

### B5. The five new lab simulators

All five follow the existing rule: a **pure interpreter over a fixed synthetic dataset**. They have no `eval`, no shell, no network fetch and no access to the host. The dataset comes from the module's lab endpoint; answers are graded on the server.

| Tool | Front-end component | Dataset | Supported (documented on screen) |
|---|---|---|---|
| Event Viewer Simulator | `EventViewer` | Windows events as structured records, rendered as a list, details and XML | Filter by Event ID, level, channel, user, host, time range; free-text search; XML view; each filter shows the matching `Get-WinEvent -FilterHashtable` / `-FilterXPath` example. |
| Linux Terminal Simulator | `LinuxTerminal` (new engine next to `terminalEngine.ts`) | Files such as `/var/log/auth.log`, `secure`, `audit/audit.log`, `nginx/access.log`, a journal | `cat`, `head`, `tail`, `grep` (‑i ‑v ‑c ‑E ‑o), `awk` (`-F`, `$N`, simple patterns, `print`), `sort`, `uniq -c`, `wc -l`, `cut`, pipes, `journalctl` (‑u ‑\-since ‑\-until ‑p), `ausearch` (‑m ‑k ‑ua ‑i), `last`, `lastb`. Unsupported options give a clear "not supported in this simulator" message. |
| SIEM Query Console | `SiemConsole` | Multi-source normalised events (Windows, Linux, firewall, proxy, DNS, email) | **Two separate parsers.** SPL subset: `search`, `where`, `stats count/dc/values by`, `timechart span=`, `top`, `rare`, `table`, `sort`, `head`, `eval` (basic), `lookup` (built-in TI table). KQL subset: `where`, `project`, `summarize count()/dcount() by`, `bin()`, `top`, `order by`, `take`, `extend`, `join kind=inner`. Each has a syntax reference. Results table and a time chart. Labelled clearly as an educational simulation, not Splunk or Sentinel. |
| Phishing Workspace | `PhishingWorkspace` | Synthetic `.eml`-style messages | Raw/parsed header view; Received-hop table with time gaps; SPF/DKIM/DMARC result interpretation from `Authentication-Results`; URL breakdown (scheme, host, punycode/homograph check, redirect chain from the synthetic record); attachment metadata (name, type, size, hash, macro flags); one-click IOC list. **Links are never opened or fetched.** |
| Malware Triage Workspace | `MalwareWorkspace` | Synthetic file metadata only | Hashes (MD5, SHA-1, SHA-256), a pre-computed strings list with filter, PE headers/sections/imports/entropy table, a YARA-subset evaluator (`strings` + `condition` with `and/or/not`, `any of`, `N of`, `filesize`, `uint16(0) == 0x5A4D`) run against the synthetic samples, synthetic sandbox reports (process tree, network, files, registry), and IOC export. **No file bytes are executed. Samples are descriptions, not binaries.** |

Each simulator also gets an "All tools" page, like `/learning/networking/tools`.

### B6. Capstone incident report

- The capstone of each track ends with a structured **10-section report** form:
  1. Incident Summary
  2. Investigation Scope
  3. Evidence Collected
  4. Timeline
  5. IOCs
  6. MITRE ATT&CK Mapping
  7. Severity Assessment
  8. Analyst Findings
  9. Recommended Actions
  10. Conclusion
- The student can save a draft and then submit.
- **Evaluation is a rubric run on the server, explained per section.** Planned checks:
  - The required IOCs are present.
  - The MITRE technique IDs are correct for this case, and wrong ones are flagged.
  - The severity matches, or is justified.
  - The timeline contains the key events in the correct order.
  - There are at least N actionable recommendations.
  - The conclusion states the right verdict.
  - Each narrative section meets a minimum length.
- After submission, the student sees: score per section, mentor feedback (what was missing and why it matters) and the mentor's model report.
- The capstone passes at 70 %. Reports are kept in learning history and can be reopened read-only.
- **Honest limitation:** this is an automatic rubric, not a human or AI reviewer. It checks facts and structure, not writing style. The page says so.

### B7. Difficulty levels

- Every lab task and SOC scenario is tagged **Beginner / Intermediate / Advanced**.
- Difficulty rises inside each module (first tasks beginner, last tasks advanced) and across each track (module 1 mostly beginner, capstone advanced).

| Level | Guidance | Data | Evidence |
|---|---|---|---|
| Beginner | Hint visible and explains which filter/command | Small dataset (≈20–80 rows) | One source |
| Intermediate | Hint available on click | Larger dataset (≈200–800 rows) | 2 sources |
| Advanced | Objective only; mentor explanation after submission | Full dataset (≈1,000–3,000 rows) | Correlated sources, written conclusion |

- XP rules are **not changed**: 5 / 40 / 60 per lesson check / lab / SOC, plus capstone report XP (proposed: 80).
- Difficulty changes guidance and data, not XP. This avoids changing existing XP semantics.

### B8. Certificates for every track

A certificate is issued when all of these are true:

- every module is completed (lesson checks, lab and SOC scenario all passed);
- every required external tool task is marked done;
- the capstone report is submitted and passed.

It is never issued for opening or reading modules.

When first eligible, the certificate is stored in `certificates`. It shows student name, track, issue date, unique ID and platform branding.

Verification: a public page `/verify/CERT-…` and endpoint `GET /api/certificates/{id}`. They show only: valid or not, the name on the certificate, track, issue date. No email, no username, no progress data. The endpoint is rate-limited.

**Networking:** its certificate rule stays as it is today, because Networking has no capstone report and its Packet Tracer tasks were optional. Its certificate becomes stored and verifiable, with **the same ID** already shown to students.

### B9. Cross-module investigation

**One synthetic company used by every track.** "CDS Lab Corp" has fixed users, hosts and IP ranges (private and documentation ranges only), and one coherent multi-stage incident story. Every track sees a different slice of the same story:

1. The **Phishing** track analyses the lure email sent to `a.karimova` (sender, SPF fail, look-alike domain).
2. The **Windows** track sees her workstation: 4624, an Office child process, an encoded PowerShell script block (4104), and a scheduled task (4698).
3. The **Malware** track triages the dropped (synthetic) file: hashes, strings revealing the C2 domain, PE imports, a YARA hit.
4. The **Linux** track sees SSH logins from the workstation to a Linux server, a sudo abuse attempt, and a cron persistence entry.
5. The **SIEM** track correlates all of it, with SPL and KQL, into one attack chain and timeline.

Each track first has its own self-contained practice data. From roughly the middle of each track, lab tasks start using the shared story ("this IP appeared in the phishing module, find it in Linux logs").

**"Joint Investigations" section** (in addition to the 43 modules): 3 cross-track cases, each unlocked when its prerequisite tracks are done.

| Case | Prerequisite tracks | Difficulty |
|---|---|---|
| A | Windows + SIEM | intermediate |
| B | Phishing + Windows + Malware | advanced |
| C | All 5 tracks: the full incident | advanced, with a final 10-section report |

This shared dataset is pure static data in `app/training/labdata/cds_corp.py`, with a test that checks the story is internally consistent (same IPs, times in order, hashes match).

### B10. Frontend structure

- `NetworkModulePage` components are made generic: `TrackModulePage` and `TrackPage`, parameterised by track key and by which lab tools exist.
- Networking keeps its current URLs and looks the same. A visual check is done before and after.
- New routes:
  - `/learning/tracks/:track`
  - `/learning/tracks/:track/:module`
  - `/learning/tracks/:track/tools`
  - `/learning/tracks/:track/certificate`
  - `/learning/joint`
  - `/verify/:certId` (public)
- Learning Center → Tracks tab: all six tracks with progress bars and certificate state.
- Every new page has a "Back" link, is checked at phone width, and uses the current design system (`Card`, `Badge`, `Callout`, `Segmented` and others).

---

## Part C. Phases and the order of work

**Phase 0: foundation** (no visible content yet). It ends with a short demo of the engine running a single sample module, then your approval.

- Extract the generic engine (B1).
- Add the generic API (B2).
- Run the migration (B3).
- Build ExtTask, difficulty tags, report model and stored certificates.
- Make the frontend generic (B10).
- Build the cross-track company dataset (B9).
- Run Networking regression tests: all 282 backend and 106 frontend tests must stay green.

**Phase 1: Windows Event Logs** (10 modules + Event Viewer Simulator).

- **Pilot first:** module W1 is written completely and shown to you, to approve depth, tone, question style, lab and external tasks.
- Then W2–W10, including the capstone report. Track demo, then your approval.

**Phases 2–5:**

| Phase | Track | Modules | New tool |
|---|---|---|---|
| 2 | Linux Logs | 8 | Linux Terminal |
| 3 | SIEM | 10 | SIEM Console |
| 4 | Phishing Analysis | 7 | Phishing Workspace |
| 5 | Malware Triage | 8 | Malware Workspace |

Each phase is approved separately. I do not move to the next phase without your approval.

**Phase 6:** Joint Investigations A–C and the final acceptance run (Part E).

---

## Part D. Testing in each phase

Automated (backend, pytest):

- **Content integrity:** every module has its required sub-topics; every sub-topic has questions; every lab has 6–10 tasks, each with a difficulty tag; every capstone has a report rubric; no duplicate IDs; every choice question has exactly one correct option.
- **Technical accuracy guards:** every Windows Event ID used is in a reviewed allow-list (4624, 4625, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4719, 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4738, 4740, 4756, 4768, 4769, 4771, 4776, 1102, 7045, 4103, 4104, Sysmon 1/3/7/8/10/11/12/13/22, …). Lab answers must be derivable from the dataset shipped to that lab: a test runs the reference solution against the dataset.
- **Secrecy:** public module, lab and SOC responses contain no `correct`, `accept`, `explanation`, `model_answer` or report rubric.
- **Gating and XP:**
  - lessons, then lab, then SOC, then report;
  - XP is awarded once;
  - ext tasks never create XP;
  - leaderboard totals are right.
- **Certificates:**
  - not issued with one module missing;
  - not issued with an ext task missing;
  - not issued with a failed report;
  - issued and stored once;
  - verify endpoint shows only the allowed fields.
- **Simulator engines (vitest):**
  - command and query parsing;
  - supported vs unsupported syntax messages;
  - SPL and KQL kept separate;
  - the YARA subset;
  - no `eval` / `Function` / network use (lint rule plus test).
- **Regression:** the full existing suite, plus a pinned Networking snapshot.

Manual and browser (Playwright, on the local QA server):

- a full module walkthrough per track;
- a phone-width check for every new page;
- screenshots shown to you before each approval.

Postgres: the migration is run on a copy built with the current main, as was done for workspaces.

---

## Part E. Final acceptance checklist (your section 16)

Each item maps to a test or a demo:

- 43 modules
- Networking intact
- consistent architecture
- labs working
- answers hidden
- ext tasks with no XP
- meaningful SOC evidence
- joint investigations
- difficulty levels
- reports submitted and evaluated
- certificates gated
- synthetic and safe data
- responsive layout
- no regressions

---

## Part F. Safety rules applied everywhere

- All hosts, users, IPs, domains, emails, hashes and files are synthetic. IPs come from private ranges and RFC 5737 documentation ranges; domains use `.example`, `.test` and invented look-alikes in the `.example` space.
- No real malware samples or bytes, and no real C2 or phishing URLs. Malware content covers recognition and triage only: no build, deploy, evasion or weaponisation steps.
- Simulators never execute input; links are never fetched.
- External tool tasks run only on the student's own machine against their own logs or the provided sample files (synthetic EVTX/JSON exports where needed). Sysmon/YARA/PEStudio instructions are defensive.

---

## Part G. Decisions needed from you

1. **Joint Investigations:** add them as a separate section with 3 cases, in addition to the 43 modules (recommended).
2. **Capstone XP:** 80 XP for a passed capstone report (recommended), or no extra XP.
3. **Networking certificate:** keep its current rule (recommended). The alternative is to add a Networking capstone report later as a separate task.
4. **Pilot:** show module W1 complete before writing W2–W10 (recommended).

## Part H. Volume and pace (honest estimate)

- Networking modules are 250–680 lines of content each. The 43 new modules are roughly 20,000–25,000 lines of content plus about 5 simulators.
- That spans many working sessions: Phase 0 is about 1–2 sessions, and each track is several sessions. Quality is not traded for speed: module by module, each with tests.
