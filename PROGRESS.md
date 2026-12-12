# Build progress (autonomous run)

Specification: `docs/specification.md`. Phases are built in order; each phase is committed when its
tests pass. If a run is interrupted, resume from the first phase not marked done.

| Phase | Scope | Status |
|------:|-------|--------|
| 1 | Foundation, authentication, onboarding, profile | done |
| 2 | Dashboard, log ingestion, Log Explorer, Windows Event ID reference | done |
| 3 | Detection engine (8+ rules, Sigma-inspired), MITRE ATT&CK data | in progress |
| 4 | Alert queue, priority, SLA, assignment, lifecycle | pending |
| 5 | Investigation workspace (11 panels), evidence chain of custody, playbooks, threat intel, mentor evaluation | pending |
| 6 | Incidents, case management, PDF reports, shift management | pending |
| 7 | Scenarios (10), Detection Rule Testing Lab, MITRE page, Learning Center, performance/XP | pending |
| 8 | Integration, security review, performance, QA, UI refinement, final summary | pending |

## Verification commands
- Backend: `cd backend && .venv/bin/python -m pytest -q`
- Frontend: `cd frontend && npx tsc -b && npx vitest run && npx oxlint src && npm run build`
