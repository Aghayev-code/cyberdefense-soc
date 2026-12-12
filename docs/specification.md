CYBERDEFENSE SECURITY — JUNIOR SOC ANALYST WORK SIMULATION PLATFORM
1. PROJECT OBJECTIVE
Build a realistic, professional, enterprise-style SOC Analyst Work Simulation Platform.
The platform must simulate the daily responsibilities of a Junior SOC Analyst working in a real cybersecurity company.
The user is not simply playing a cybersecurity game. The user is an employee working inside a fictional Security Operations Center (SOC), receiving security alerts, analyzing logs, investigating suspicious activities, documenting evidence, communicating with senior analysts, and making security decisions.
The platform should feel like a real corporate SOC environment.
Company: CYBERDEFENSE SECURITY
Position: Junior SOC Analyst
Senior Analyst / Mentor: Michael Carter
The entire application interface, navigation, logs, alerts, technical terminology, and reports must be in English.
Mentor explanations, learning materials, and educational feedback should be available in Azerbaijani.
The platform must use synthetic and authorized lab data only. All scenarios must be defensive simulations. Do not execute malware, perform real attacks, scan external systems, or interact with unauthorized infrastructure.
2. CORE DEVELOPMENT PRINCIPLES
Follow these principles throughout the project:

1. Professional enterprise-level UI/UX.
2. Realistic SOC workflows rather than simple educational quizzes.
3. Every important action must have a meaningful consequence.
4. All important data must be stored persistently in the database.
5. Dashboard metrics must reflect actual application data.
6. No fake functionality or decorative buttons.
7. No hardcoded dashboard statistics presented as real metrics.
8. No revealing scenario answers before the user submits an investigation.
9. Every module must have a clear purpose and connection to the SOC workflow.
10. The application must be modular, scalable, and maintainable.
11. Use realistic synthetic logs and security events.
12. Clearly distinguish imported logs from generated lab logs.
13. Keep the user experience suitable for someone learning Junior SOC Analyst responsibilities.

Do not sacrifice functionality for visual appearance.
3. DEVELOPMENT WORKFLOW — STRICT PHASE SYSTEM
Implement the project in 8 phases.
IMPORTANT:

* Implement ONLY ONE PHASE at a time.
* Start with PHASE 1.
* Do not begin PHASE 2 automatically.
* After completing each phase, run relevant tests.
* Verify that the implemented functionality works.
* Fix errors before declaring the phase complete.
* Provide a summary of what was implemented.
* Explain how to run and test the application.
* Wait for my explicit approval before proceeding to the next phase.
* Do not skip requirements or silently postpone unfinished functionality.

If a feature belongs to a later phase, create only the necessary architecture or placeholder navigation in earlier phases. Never present a nonfunctional placeholder as a completed feature.
PHASE 1 — FOUNDATION AND AUTHENTICATION
Implement:

* Project architecture.
* Frontend and backend setup.
* Database configuration.
* Authentication system.
* Login page.
* User profile.
* Initial onboarding.
* Company identity and SOC environment layout.
* Navigation structure.
* Role and permission foundations.
* Initial demo account.

Only Authentication, Onboarding, and Profile need to be fully functional in Phase 1.
Other modules may have professional placeholder pages, but must clearly indicate that they will be implemented in later phases.
Security requirements:

* Hash passwords securely.
* Use environment variables for secrets.
* Never hardcode production credentials.
* Use secure session or token handling.
* Validate backend input.
* Implement basic authentication protection.
* Require the demo user to change the temporary password on first login.
* Never use the demo password in production.

PHASE 2 — SOC DASHBOARD AND LOG MANAGEMENT
Implement the real SOC dashboard, log ingestion, normalization, filtering, and event management.
PHASE 3 — DETECTION ENGINE
Implement configurable Python-based detection rules and alert generation.
PHASE 4 — ALERT MANAGEMENT
Implement alert queue, severity, priority, SLA, assignment, and alert lifecycle.
PHASE 5 — INVESTIGATION WORKSPACE
Implement the investigation environment, evidence collection, playbooks, and mentor evaluation.
PHASE 6 — INCIDENT AND CASE MANAGEMENT
Implement incident creation, case management, reporting, and documentation.
PHASE 7 — SOC TRAINING AND ADVANCED LABS
Implement scenarios, Detection Rule Testing Lab, MITRE ATT&CK mapping, and advanced learning features.
PHASE 8 — FINAL INTEGRATION AND QUALITY ASSURANCE
Complete integration, security checks, performance optimization, testing, and UI refinement.
4. APPLICATION NAVIGATION
Create a professional sidebar with the following 14 sections:

1. Overview
2. Alert Queue
3. Log Explorer
4. Investigations
5. Incidents
6. Case Management
7. Detection Rules
8. MITRE ATT&CK
9. Threat Intelligence
10. Playbooks
11. SOC Reports
12. Shift Management
13. Learning Center
14. My Performance

Each section must eventually have its own meaningful functionality.
Do not implement all modules in Phase 1. Follow the phase system.
5. SOC WORKFLOW AND DATA RELATIONSHIPS
The application must follow a realistic security operations lifecycle:
Raw Log → Normalized Event → Detection Rule → Alert → Investigation → Incident → Case → Report
Not every event must generate an alert.
Not every alert must become an incident.
Not every incident must become a case.
The relationships must be represented correctly in the database.
Every event, alert, investigation, incident, and case must have unique identifiers and timestamps.
The application should preserve the relationships between these records.
6. USER ROLE AND MENTOR SYSTEM
The user works as a Junior SOC Analyst.
Senior Analyst / Mentor:
Name: Michael Carter
Role: Senior SOC Analyst
Company: CYBERDEFENSE SECURITY
Michael Carter should act as an experienced colleague and mentor.
He should:

* Assign tasks.
* Explain unfamiliar security concepts.
* Review investigation decisions.
* Provide constructive feedback.
* Identify mistakes.
* Explain why a decision was correct or incorrect.
* Evaluate the quality of investigation reports.
* Recommend relevant learning materials.
* Give professional feedback about escalation decisions.

Mentor communication should feel like realistic workplace communication, not a generic chatbot.
Investigation Evaluation
Evaluate the user's investigation using:

* Alert classification: 40%
* Evidence identification and linking: 30%
* Investigation justification: 30%

Escalation quality may influence the final evaluation.
The mentor should distinguish between:

* Correct conclusion with strong evidence.
* Correct conclusion with weak justification.
* Incorrect conclusion.
* Incomplete investigation.
* Incorrect escalation.
* Unnecessary escalation.

Do not reveal the expected answer before the user submits the investigation.
After submission, provide a detailed explanation in Azerbaijani.
7. LOG INGESTION AND NORMALIZATION
Support the following log categories:

* Windows Event Logs
* Linux Authentication Logs
* Application Logs
* Firewall Logs
* Network Logs
* Web Server Logs

Support these file formats:

* JSON
* CSV
* Plain Text

The system should:

* Validate uploaded files.
* Parse supported formats.
* Normalize events into a common structure.
* Preserve original raw log data.
* Record ingestion timestamps.
* Identify parsing errors.
* Show successfully processed and rejected records.
* Allow filtering and searching.
* Clearly identify whether data is synthetic, imported, or generated by the platform.

Use a normalized event structure with fields such as:

* Event ID
* Timestamp
* Source IP
* Destination IP
* Username
* Hostname
* Event Type
* Action
* Status
* Severity
* Raw Message
* Data Source
* Related Alert ID

Do not assume every log source contains every field.
Handle missing and malformed fields safely.
8. WINDOWS EVENT ID REFERENCE
Create a reference section for important Windows Security Event IDs.
Include at least:

* 4624 — Successful logon
* 4625 — Failed logon
* 4634 — Account logoff
* 4648 — Logon using explicit credentials
* 4672 — Special privileges assigned to a new logon
* 4688 — Process creation
* 4720 — User account created
* 4726 — User account deleted
* 4732 — Member added to a security-enabled local group
* 4740 — User account locked out

For every Event ID, show:

* Event ID
* Event name
* What it means
* Why a SOC Analyst may care
* Common investigation context
* Relevant MITRE ATT&CK technique, when applicable

Important: These Event IDs are references, not automatic proof of malicious activity.
Explain that context and event correlation are necessary.
9. DETECTION ENGINE
Build a Python-based detection engine.
Create at least 8 configurable detection rules.
Each rule should have:

* Rule ID
* Rule Name
* Description
* Severity
* Detection Logic
* Event Conditions
* Threshold
* Time Window
* Enabled / Disabled status
* MITRE ATT&CK mapping
* False Positive considerations

Detection examples:

1. Multiple Failed Login Attempts
2. Potential Password Spraying Pattern
3. Suspicious PowerShell Activity
4. Unusual Privileged Account Activity
5. Suspicious Outbound Network Connection
6. Multiple Account Lockouts
7. Unusual Web Server Requests
8. Unusual Data Transfer Volume

These rules must analyze synthetic or authorized imported logs.
Do not execute suspicious commands or payloads.
The purpose is to detect and investigate events, not reproduce attacks.
Sigma Rule Compatibility
Introduce Sigma-inspired detection rule definitions.
Where practical, allow rules to be represented using a structured YAML-like format compatible with Sigma concepts.
Each rule should include:

* title
* id
* status
* description
* logsource
* detection
* condition
* level
* tags

The platform does not need to implement the complete Sigma specification.
Clearly distinguish native platform rules from imported Sigma-compatible rules.
10. MITRE ATT&CK INTEGRATION
Integrate the MITRE ATT&CK framework as a defensive reference.
For relevant detection rules and scenarios, show:

* Tactic
* Technique ID
* Technique Name
* Description
* Related detection rule
* Related alert
* Investigation recommendations

Examples of relevant techniques may include:

* T1110 — Brute Force
* T1078 — Valid Accounts
* T1059 — Command and Scripting Interpreter
* T1041 — Exfiltration Over C2 Channel

Use MITRE ATT&CK as a classification and investigation reference.
Do not provide operational instructions for carrying out techniques.
The user should understand how security events relate to adversary behavior from a defensive perspective.
11. SOC DASHBOARD
Create a professional dashboard with database-backed metrics.
Include:

* Total Events
* Total Alerts
* Critical Alerts
* High Severity Alerts
* Open Investigations
* Active Incidents
* Resolved Incidents
* Average MTTD
* Average MTTR
* Events Per Second (EPS)
* Alert Trend Chart
* Severity Distribution
* Recent Security Events
* Recent Alerts
* Analyst Activity

All metrics must be calculated from actual stored data.
Do not use static numbers to simulate a working SOC.
If there is insufficient data, show an appropriate empty state.
Explain metric calculations in the interface where useful.
12. ALERT MANAGEMENT AND SLA
Create a realistic alert queue.
Each alert should contain:

* Alert ID
* Alert Name
* Description
* Severity
* Priority
* Detection Rule
* Related Events
* Source
* Created At
* Assigned Analyst
* Status
* SLA Deadline

Alert statuses:

* New
* Acknowledged
* Investigating
* Escalated
* Resolved
* Closed

Implement a priority model that considers:

* Alert severity
* Confidence
* Asset importance
* Context
* Potential business impact

Add a configurable SLA system.
The interface should show:

* Remaining SLA time
* SLA status
* Overdue alerts
* Alerts requiring attention

Use realistic simulated time progression where appropriate.
Do not create arbitrary urgency merely for gamification.
13. INVESTIGATION WORKSPACE
Create a detailed investigation interface.
It should contain 11 useful investigation panels:

1. Alert Overview
2. Related Events
3. Timeline
4. Source Information
5. Destination Information
6. User and Host Context
7. Event Correlation
8. MITRE ATT&CK Mapping
9. Evidence Collection
10. Investigation Notes
11. Final Verdict and Escalation

The user must be able to:

* Review related events.
* Build a timeline.
* Identify relevant evidence.
* Add investigation notes.
* Link evidence to findings.
* Classify the alert.
* Decide whether escalation is necessary.
* Submit a final verdict.

Possible verdicts:

* True Positive
* False Positive
* Benign Positive
* Inconclusive

The system must require a justification for the final verdict.
14. EVIDENCE CHAIN OF CUSTODY
Implement an evidence tracking system.
Every collected piece of evidence should contain:

* Evidence ID
* Related Alert / Investigation
* Evidence Type
* Original Source
* Collection Timestamp
* Collected By
* Description
* Integrity Hash, where applicable
* Related Finding

The system should preserve an audit trail of evidence-related actions.
If evidence is modified or removed, record the action in the audit history.
Do not allow users to silently alter previously submitted evidence records.
The purpose is to teach professional evidence documentation and integrity practices.
15. INVESTIGATION PLAYBOOKS
Create practical defensive investigation playbooks.
Each playbook should include:

* Playbook Name
* Triggering Alert
* Investigation Objective
* Recommended Checks
* Relevant Logs
* Evidence to Collect
* Escalation Criteria
* Possible Outcomes
* Documentation Requirements

Create playbooks for:

1. Multiple Failed Login Attempts
2. Suspicious PowerShell Activity
3. Unusual Privileged Account Activity
4. Suspicious Outbound Connection
5. Unusual Data Transfer
6. Multiple Account Lockouts

Playbooks should guide the analyst without revealing the exact scenario answer.
The user must still analyze evidence and make their own decision.
16. SCENARIO-BASED SOC TRAINING
Create at least 10 realistic investigation scenarios.
All scenarios must use synthetic data and a safe isolated simulation environment.
Required scenarios:

1. Brute Force → Possible Account Compromise
2. Password Spraying Pattern
3. Suspicious PowerShell Activity
4. Suspicious File Hash Detection
5. Possible Command-and-Control Communication
6. Privileged Account Misuse
7. Suspicious Web Server Activity
8. Unusual Data Transfer
9. Authorized Administrator Maintenance — Benign Positive
10. Service Account Lockout — False Positive

Each scenario should contain:

* Scenario ID
* Difficulty
* Background
* Initial Alert
* Relevant Logs
* Timeline
* Investigation Tasks
* Evidence
* Expected Verdict
* Explanation
* Mentor Feedback

Anti-spoiler requirements:

* Never expose expected verdicts through frontend source or ordinary API responses before submission.
* Store answer keys and mentor evaluation notes securely on the backend.
* Return only the information necessary for the current investigation.
* Reveal explanations only after the user submits the investigation.
* Validate submissions on the backend.

Include both malicious-looking and legitimate activity.
Teach the user that unusual activity does not automatically mean malicious activity.
17. DETECTION RULE TESTING LAB
Create a dedicated Detection Rule Testing Lab.
Its purpose is to teach how detection logic is evaluated.
The user should be able to:

* Select an existing detection rule.
* Review its conditions.
* Test it against a synthetic dataset.
* View matched events.
* View unmatched events.
* Compare expected and actual results.
* Understand false positives and false negatives.
* Receive an explanation of why the rule matched or failed.

Display:

* True Positives
* False Positives
* True Negatives
* False Negatives
* Precision
* Recall

Use controlled synthetic datasets with known labels.
Do not execute real attacks or generate malicious payloads.
The testing environment must remain isolated from external systems.
18. CASE MANAGEMENT AND REPORTING
Allow the user to create cases from investigations.
A case should include:

* Case ID
* Title
* Description
* Severity
* Related Alerts
* Related Incidents
* Evidence
* Timeline
* Analyst Notes
* Final Assessment
* Status
* Created At
* Closed At

Allow the user to generate a professional investigation report.
Report sections:

1. Executive Summary
2. Incident Overview
3. Detection Details
4. Investigation Timeline
5. Evidence
6. Analysis
7. MITRE ATT&CK Mapping
8. Impact Assessment
9. Final Verdict
10. Recommended Actions

Reports should be exportable as PDF.
19. SHIFT MANAGEMENT
Create a simulated SOC shift system.
Include:

* Current Shift
* Shift Start
* Shift End
* Assigned Analyst
* Open Alerts
* Pending Investigations
* Handover Notes
* Shift Summary

Allow the user to write handover notes for the next analyst.
The next shift should be able to review unresolved alerts and important investigation context.
20. PERFORMANCE AND GAMIFICATION
Implement a professional performance system.
Include:

* XP
* Level
* Streak
* Completed Investigations
* Accuracy
* Average Investigation Time
* Report Quality
* Escalation Quality
* Learning Progress

Award XP based on meaningful work:

* Correct alert classification
* Evidence quality
* Accurate investigation
* Appropriate escalation
* Complete documentation
* Successful scenario completion

Do not reward speed at the expense of accuracy.
Do not award XP for simply clicking buttons.
Store all progress in the database.
21. LEARNING CENTER
Create a learning section with contextual explanations.
Learning materials should cover:

* SOC Fundamentals
* SIEM Fundamentals
* Log Analysis
* Windows Event Logs
* Linux Authentication Logs
* Alert Triage
* Incident Response
* MITRE ATT&CK
* Detection Engineering
* False Positives and False Negatives
* Evidence Handling
* Investigation Reporting

When the user encounters a new concept, provide an option to learn about it.
Explanations should be in Azerbaijani while retaining important English technical terminology.
Use practical examples from the current simulation.
22. TECHNICAL STACK
Use the following technology stack unless the existing project architecture has a strong technical reason to retain an alternative.
Frontend:

* React
* TypeScript
* Tailwind CSS
* Modern component architecture
* Responsive design
* Professional charts and tables

Backend:

* Python
* FastAPI
* Pydantic
* SQLAlchemy

Database:

* SQLite for the initial version
* Database migrations where appropriate

Authentication:

* Secure password hashing
* JWT or secure session-based authentication
* Protected routes

Testing:

* Pytest for backend
* Appropriate frontend tests

Additional requirements:

* Modular folder structure.
* Reusable components.
* Clear separation between frontend and backend.
* Input validation.
* Error handling.
* Logging.
* Environment configuration.
* No unnecessary dependencies.
* Clear setup instructions.
* Seed data for the demo environment.

If the existing project already uses a working stack, inspect it first and do not unnecessarily replace it.
23. UI/UX DESIGN REQUIREMENTS
The platform must look like a professional enterprise SOC product.
Design direction:

* Dark SOC dashboard aesthetic.
* Professional typography.
* Clear information hierarchy.
* High-quality data tables.
* Useful charts.
* Consistent spacing.
* Subtle animations.
* Clear severity indicators.
* Professional alert cards.
* Responsive layout.

Avoid:

* Childish game-like interfaces.
* Excessive gradients.
* Unnecessary animations.
* Oversized decorative elements.
* Fake terminal effects.
* Random statistics.
* Empty buttons.
* Decorative features without functionality.

The result should resemble a modern professional security operations platform.
24. PHASE 1 EXECUTION INSTRUCTIONS
Start by inspecting the existing project directory.
Before changing anything:

1. Identify the existing files and folder structure.
2. Identify the existing framework and dependencies.
3. Check what has already been implemented.
4. Identify existing functionality that must be preserved.
5. Report any architectural problems.
6. Propose the exact Phase 1 implementation plan.

Then implement Phase 1 only.
Do not delete or rewrite working code unnecessarily.
After implementation:

* Run the frontend.
* Run the backend.
* Test registration/login if implemented.
* Test authentication protection.
* Test profile functionality.
* Test onboarding.
* Verify database persistence.
* Check browser console errors.
* Check backend errors.
* Fix issues before finishing.

At the end, provide:

1. What was implemented.
2. Files and modules created or modified.
3. Technologies used.
4. How to run the project.
5. Demo login details, if applicable.
6. Tests performed and their results.
7. Known limitations.
8. What will be implemented in Phase 2.

STOP after Phase 1.
Wait for my approval before starting Phase 2.
FINAL INSTRUCTION
Build this as a serious SOC Analyst Work Simulation Platform, not as a basic cybersecurity learning website.
The ultimate goal is to help me understand how a Junior SOC Analyst works in a real company: how alerts arrive, how logs are analyzed, how evidence is collected, how incidents are investigated, how decisions are justified, and how reports are written.
Prioritize realism, technical accuracy, practical learning, security, and maintainable architecture.
START WITH PROJECT INSPECTION AND PHASE 1 ONLY.