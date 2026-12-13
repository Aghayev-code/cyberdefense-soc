"""Defensive triage playbooks. They describe what to verify and document; none contains offensive steps."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Check:
    id: str
    text: str
    hint: str = ""


@dataclass(frozen=True)
class Playbook:
    key: str
    name: str
    triggers: tuple[str, ...]          # rule ids
    trigger_text: str
    objective: str
    checks: tuple[Check, ...]
    logs: tuple[str, ...]
    evidence: tuple[str, ...]
    escalation_criteria: tuple[str, ...]
    outcomes: dict[str, str]
    documentation: tuple[str, ...]
    mitre: tuple[str, ...] = field(default=())
    az_summary: str = ""


PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook(
        key="PB-01-failed-logins", name="Multiple Failed Login Attempts",
        triggers=("CDS-DR-001", "CDS-DR-002", "CDS-DR-010"),
        trigger_text="Repeated authentication failures for one account (4625, SSH failures) or one source failing against many accounts (password spraying).",
        objective="Decide whether the failures are a guessing attack, and above all whether any attempt succeeded.",
        checks=(
            Check("pb1-source", "Identify the source of the failures (IP, workstation name) and whether it is internal, managed and expected for this user.",
                  "Compare the source with the user's assigned workstation in the identity context."),
            Check("pb1-pattern", "Characterize the pattern: one account many times (brute force) or many accounts few times (spraying).",
                  "Count distinct TargetUserName per source in the Event Correlation panel."),
            Check("pb1-success", "Search for a successful logon (4624 / SSH Accepted) from the same source after the failures.",
                  "A success after failures turns an attempt into a likely compromise."),
            Check("pb1-reason", "Read the failure reason / sub-status (e.g. 0xC000006A bad password, 0xC0000064 unknown user)."),
            Check("pb1-followup", "If a logon succeeded, review what the account did next (other hosts, file servers, privilege use)."),
            Check("pb1-context", "Check for benign explanations: recent password change, stale saved credentials, a known scanner or SSO proxy."),
        ),
        logs=("Windows Security (4625, 4624, 4740, 4771/4776 if present)", "Linux auth.log (sshd)", "VPN / firewall logs for the source"),
        evidence=("Representative failed logon events", "Any successful logon from the same source", "Identity context of the targeted account(s)"),
        escalation_criteria=("A logon succeeded from the attacking source", "A privileged or executive account was targeted successfully",
                             "Follow-up activity (new hosts, data access) by the account after the success"),
        outcomes={"true_positive": "Guessing attack; escalate if any attempt succeeded, otherwise block the source and document.",
                  "benign_positive": "Expected activity such as an authorized security assessment (must be documented).",
                  "false_positive": "A misconfigured client with an old password: no attack. Ask the owner to update the credential."},
        documentation=("Source, targeted accounts and time range", "Whether any attempt succeeded", "Actions taken or recommended (block, reset, MFA)"),
        mitre=("T1110", "T1110.001", "T1110.003", "T1078"),
        az_summary="Uğursuz girişlərdə əsas sual: hücum uğurlu oldumu? Mənbəni, nümunəni (brute force və ya password spraying) və eyni mənbədən uğurlu giriş olub-olmadığını yoxla.",
    ),
    Playbook(
        key="PB-02-powershell", name="Suspicious PowerShell Execution",
        triggers=("CDS-DR-003",),
        trigger_text="PowerShell started with obfuscation or evasion parameters (encoded command, hidden window, execution policy bypass, download cradle).",
        objective="Determine whether the execution was authorized administration or malicious code execution.",
        checks=(
            Check("pb2-parent", "Identify the parent process. Office applications, browsers or script hosts launching PowerShell are high risk.",
                  "ParentProcessName in the 4688 event."),
            Check("pb2-user", "Identify the user and whether they are an administrator expected to run scripts on this host."),
            Check("pb2-cmdline", "Review the command line. Note encoding and hidden-window flags; decode encoded content in an isolated analysis tool only. Never run it.",
                  "Document what the content is, not how to reproduce it."),
            Check("pb2-change", "Look for an approved change or maintenance window that covers this activity.",
                  "Application logs from change management (change-mgmt) on the same host."),
            Check("pb2-network", "Check for network connections from the host shortly after execution (unusual ports, internet addresses)."),
            Check("pb2-intel", "Look up any destination addresses or hashes in threat intelligence."),
        ),
        logs=("Windows Security 4688 (process creation)", "PowerShell 4104 (script block) if available", "Firewall / network flows from the host",
              "Change management records"),
        evidence=("The process creation event with its parent", "Network connections that followed", "Change ticket or its absence"),
        escalation_criteria=("Parent process is an Office application or browser", "Connection to an untrusted internet address followed",
                             "No authorization (change ticket) for the activity"),
        outcomes={"true_positive": "Malicious execution; escalate for containment of the host.",
                  "benign_positive": "Authorized administration (change ticket, admin account, expected script path).",
                  "false_positive": "The rule matched harmless text; tune the rule."},
        documentation=("Host, user, parent process and command line summary", "Network follow-up", "Authorization evidence"),
        mitre=("T1059.001", "T1027"),
        az_summary="PowerShell alertində ana prosesə (parent process), istifadəçiyə və təsdiqlənmiş dəyişiklik (change ticket) olub-olmadığına bax. Kodu heç vaxt işə salma.",
    ),
    Playbook(
        key="PB-03-privileged", name="Unusual Privileged Account Activity",
        triggers=("CDS-DR-004", "CDS-DR-009"),
        trigger_text="Membership added to administrative groups, new privileged accounts, or audit log clearing.",
        objective="Confirm whether the privilege change was authorized and performed by an authorized administrator.",
        checks=(
            Check("pb3-actor", "Identify who made the change (SubjectUserName) and whether they are an IT administrator."),
            Check("pb3-target", "Identify the account that received privileges; check whether it is new (4720) and its naming convention."),
            Check("pb3-ticket", "Look for an approved change ticket covering the change."),
            Check("pb3-logclear", "Check whether the Security log was cleared (1102) near the change: a strong sign of concealment."),
            Check("pb3-followup", "Review logons by the new or elevated account afterwards."),
        ),
        logs=("Windows Security 4720, 4728, 4732, 4756, 4672, 1102", "Change management records"),
        evidence=("Account creation and group membership events", "Identity context of the actor", "Log-clear event if present"),
        escalation_criteria=("Actor is not an authorized administrator", "No change ticket", "Audit log cleared"),
        outcomes={"true_positive": "Unauthorized privilege escalation or persistence; escalate immediately.",
                  "benign_positive": "Authorized administration under a change ticket.",
                  "false_positive": "The group is not privileged; tune the rule."},
        documentation=("Actor, target account and group", "Authorization evidence", "Related log clearing"),
        mitre=("T1098", "T1136", "T1078", "T1070.001"),
        az_summary="İmtiyazlı qrupa əlavə olunmada sual budur: dəyişikliyi kim edib və ona icazə verilibmi? Change ticket axtar, log təmizlənməsini (1102) yoxla.",
    ),
    Playbook(
        key="PB-04-outbound", name="Suspicious Outbound Network Connection",
        triggers=("CDS-DR-005",),
        trigger_text="Repeated connections from an internal host to an internet address on a non-standard port.",
        objective="Decide whether the traffic is command-and-control or a legitimate application.",
        checks=(
            Check("pb4-dest", "Identify the destination IP and port and look them up in threat intelligence."),
            Check("pb4-timing", "Look at the timing: regular intervals with low jitter suggest beaconing.", "Compare timestamps in the Timeline panel."),
            Check("pb4-volume", "Compare bytes sent and received: tiny, constant requests are typical of beacons."),
            Check("pb4-process", "Find the process or user on the source host that could be responsible (4688 around the first connection)."),
            Check("pb4-business", "Check whether there is a business reason (known SaaS, vendor update service)."),
        ),
        logs=("Network flow logs", "Firewall logs", "Windows 4688 on the source host", "DNS logs"),
        evidence=("Flows to the destination", "Threat intelligence result", "Asset context of the source host"),
        escalation_criteria=("Destination is known malicious or has no business purpose", "Beacon-like regularity", "Related execution alerts on the host"),
        outcomes={"true_positive": "Likely C2; escalate for host isolation.",
                  "benign_positive": "Legitimate application on a non-standard port; document the owner.",
                  "false_positive": "Misclassified internal address; fix the rule's network ranges."},
        documentation=("Source host, destination, port, time range and interval", "Threat intel result", "Responsible process if found"),
        mitre=("T1071", "T1571"),
        az_summary="Kənara gedən bağlantıda təyinat ünvanını threat intel-də yoxla, zaman intervalının müntəzəmliyinə (beaconing) və göndərilən/alınan bayt nisbətinə bax.",
    ),
    Playbook(
        key="PB-05-data-transfer", name="Unusual Data Transfer",
        triggers=("CDS-DR-008",),
        trigger_text="Large outbound transfer volume from one host to internet destinations.",
        objective="Determine whether data left the organization without authorization.",
        checks=(
            Check("pb5-dest", "Identify the destination and check threat intel / approved vendor lists."),
            Check("pb5-volume", "Quantify the volume and compare uploads with downloads."),
            Check("pb5-source", "Identify the source host's role (file server, workstation) and the user or service account involved."),
            Check("pb5-precursor", "Look for preceding data collection: bulk exports, archive creation, unusual file access."),
            Check("pb5-schedule", "Check whether a scheduled job (backup, replication) explains the transfer.", "Application logs on the source host."),
        ),
        logs=("Network flows / firewall bytes", "Application logs (backup agent, HR system)", "Windows logons on the source host"),
        evidence=("Transfer flows with byte counts", "Precursor activity (exports)", "Job or vendor records"),
        escalation_criteria=("Unknown destination", "Sensitive data source (HR, Finance)", "No scheduled job or approval"),
        outcomes={"true_positive": "Possible exfiltration; escalate immediately.",
                  "benign_positive": "Approved backup or replication to a contracted provider.",
                  "false_positive": "Byte counters double-counted; fix the data source."},
        documentation=("Volume, destination and time range", "Data involved if known", "Authorization evidence"),
        mitre=("T1041", "T1048"),
        az_summary="Böyük həcmli ötürmədə təyinatın təsdiqlənmiş tərəfdaş olub-olmadığını, planlı iş (backup) olub-olmadığını və əvvəlcədən məlumat toplanması (export) baş verib-vermədiyini yoxla.",
    ),
    Playbook(
        key="PB-06-lockouts", name="Account Lockouts",
        triggers=("CDS-DR-006",),
        trigger_text="Several account lockouts (4740) in a short period.",
        objective="Find the cause of the lockouts: an attack, or a client still using an old password.",
        checks=(
            Check("pb6-caller", "Identify the caller computer for each lockout (CallerComputerName) and the source of the failures."),
            Check("pb6-account", "Identify the account type: user or service account."),
            Check("pb6-reset", "Check for a recent password change or reset (4723/4724) of the account."),
            Check("pb6-app", "Check application logs on the caller host for authentication errors with a stored credential."),
            Check("pb6-spread", "Check whether failures come from many sources (attack) or one known server (stale credential)."),
        ),
        logs=("Windows Security 4740, 4625, 4724, 4723", "Application logs on the caller host"),
        evidence=("Lockout events with caller computer", "Password reset event", "Application error logs"),
        escalation_criteria=("Failures from many or unknown sources", "Targeted privileged accounts without a reset explanation"),
        outcomes={"true_positive": "Guessing attack causing lockouts; follow the failed-logins playbook.",
                  "benign_positive": "Expected lockouts during an authorized test.",
                  "false_positive": "Stale credential on a server or device after a password change; coordinate an update."},
        documentation=("Account, caller host and time range", "Root cause", "Owner contacted"),
        mitre=("T1110", "T1531"),
        az_summary="Hesab bloklanmasında bloklanmanın haradan gəldiyini (caller computer) və bu yaxınlarda parolun dəyişdirilib-dəyişdirilmədiyini yoxla. Çox vaxt səbəb köhnə parolu saxlayan xidmətdir.",
    ),
    Playbook(
        key="PB-07-suspicious-file", name="Suspicious File Execution",
        triggers=("CDS-DR-011",),
        trigger_text="An executable was started from a user's Downloads folder.",
        objective="Decide whether the downloaded program is malicious, approved software, or unknown, using its hash and context.",
        checks=(
            Check("pb7-hash", "Find the file's SHA256 in the endpoint agent log and look it up in Threat Intelligence."),
            Check("pb7-origin", "Identify how the file arrived (browser download, email attachment, removable media)."),
            Check("pb7-request", "Check for an approved software request or allowlist entry covering the program."),
            Check("pb7-children", "Review child processes started by the program (scheduled tasks, scripts, services)."),
            Check("pb7-network", "Check for network connections from the host shortly after execution."),
        ),
        logs=("Windows Security 4688 (process creation)", "Endpoint agent file events", "Network connection logs"),
        evidence=("Process creation event", "File hash and threat intelligence result", "Child process and network events"),
        escalation_criteria=("Hash matches known-malicious intelligence", "Persistence created or outbound connections to unknown hosts",
                             "Unknown unsigned program with no approved request"),
        outcomes={"true_positive": "Malicious program executed; escalate for host isolation and reimaging.",
                  "benign_positive": "Approved installer covered by a service-desk request and the allowlist.",
                  "false_positive": "The rule matched a program that is not actually located in a Downloads folder (parsing issue)."},
        documentation=("File name, path and SHA256", "Threat intelligence verdict and source", "Child processes and connections",
                       "Approval record or its absence"),
        mitre=("T1204.002", "T1053.005"),
        az_summary="Yüklənmiş faylın SHA256 hash-ını Threat Intelligence ilə yoxla, təsdiqlənmiş sorğu (service-desk request) olub-olmadığını, faylın yaratdığı child process-ləri (məs. scheduled task) və şəbəkə bağlantılarını araşdır.",
    ),
    Playbook(
        key="PB-08-account-creation", name="Suspicious Account Creation",
        triggers=("CDS-DR-012",),
        trigger_text="A domain user account was created by an account that does not normally manage accounts.",
        objective="Decide whether the new account was created through an approved process or as a backdoor, and what it has been used for.",
        checks=(
            Check("pb8-creator", "Identify the creator (SubjectUserName) and the new account (TargetUserName) in the 4720 event."),
            Check("pb8-role", "Check the creator's role in the identity directory: are they allowed to manage accounts?"),
            Check("pb8-signin", "Find how the creator signed in before the change (source address, VPN, workstation) and whether that is usual."),
            Check("pb8-request", "Look for an approved onboarding or service-desk request for the new account."),
            Check("pb8-usage", "Trace logons and group changes of the new account after it was created."),
        ),
        logs=("Windows Security 4720, 4722, 4724, 4738 (account management)", "Windows Security 4624 (logons)", "VPN gateway logs"),
        evidence=("Account creation event with creator and new account", "Creator's sign-in event and its source",
                  "Identity record of the creator", "Logons of the new account"),
        escalation_criteria=("Creator is not authorised to manage accounts", "Creator signed in from an unusual source",
                             "The new account was used soon after creation or added to privileged groups", "No approved request exists"),
        outcomes={"true_positive": "Backdoor account created with stolen or misused credentials; escalate, disable both accounts.",
                  "benign_positive": "Delegated help-desk staff created the account for an approved onboarding request.",
                  "false_positive": "The event was mis-attributed (for example an automation account missing from the rule's filter)."},
        documentation=("Creator and new account names", "Creation time and host", "Sign-in source of the creator",
                       "Request reference or its absence", "Activity of the new account"),
        mitre=("T1136", "T1078"),
        az_summary="Hesabı kim yaradıb, onun buna səlahiyyəti varmı, haradan daxil olub, təsdiqlənmiş sorğu varmı və yeni hesab sonra nə edib: bu beş sualı sübutla cavablandır.",
    ),
)

BY_KEY = {p.key: p for p in PLAYBOOKS}


def for_rule(rule_id: str | None) -> Playbook | None:
    return next((p for p in PLAYBOOKS if rule_id in p.triggers), None)


def serialize(p: Playbook) -> dict:
    return {
        "key": p.key, "name": p.name, "triggers": list(p.triggers), "trigger_text": p.trigger_text, "objective": p.objective,
        "checks": [c.__dict__ for c in p.checks], "logs": list(p.logs), "evidence": list(p.evidence),
        "escalation_criteria": list(p.escalation_criteria), "outcomes": p.outcomes, "documentation": list(p.documentation),
        "mitre": list(p.mitre), "az_summary": p.az_summary,
    }
