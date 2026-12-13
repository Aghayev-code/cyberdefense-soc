"""MITRE ATT&CK techniques referenced by platform rules and scenarios.

Defensive reference only: what the behaviour looks like in logs and how to investigate it.
Technique and tactic names follow MITRE ATT&CK Enterprise (https://attack.mitre.org).
"""
from dataclasses import dataclass, field

TACTICS = [
    ("TA0043", "Reconnaissance"), ("TA0001", "Initial Access"), ("TA0002", "Execution"), ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"), ("TA0005", "Defense Evasion"), ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"), ("TA0008", "Lateral Movement"), ("TA0009", "Collection"), ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"), ("TA0040", "Impact"),
]
TACTIC_NAME = dict(TACTICS)


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    description: str
    log_evidence: tuple[str, ...]
    investigation: tuple[str, ...]
    az: str
    parent: str | None = None
    data_sources: tuple[str, ...] = field(default=())

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


T = Technique
TECHNIQUES: dict[str, Technique] = {t.id: t for t in [
    T("T1110", "Brute Force", ("TA0006",),
      "Adversaries try many passwords against one or more accounts to gain access when credentials are unknown.",
      ("Bursts of failed logons (Windows 4625, sshd 'Failed password') for the same account or from the same source",
       "Account lockouts (4740) following the failures", "A successful logon (4624) from the same source after the failures"),
      ("Count failures per account and per source in the time window", "Check whether any attempt succeeded afterwards",
       "Identify the source: internal host, VPN pool or internet address; check reputation",
       "Review what the account did after any successful logon"),
      "Brute Force – parol məlum olmadıqda çoxlu parol sınaqları ilə hesaba giriş cəhdidir. Əsas sual: cəhdlərdən sonra uğurlu giriş (4624) olubmu?",
      data_sources=("Windows Security", "Linux auth", "Application authentication logs")),
    T("T1110.001", "Password Guessing", ("TA0006",),
      "Many passwords are tried against a single account.",
      ("Repeated 4625 for one TargetUserName from one source",),
      ("Confirm the targeted account and whether it is privileged", "Check for a subsequent success from the same source"),
      "Password Guessing – bir hesaba qarşı çoxlu parol yoxlanılması.", parent="T1110"),
    T("T1110.003", "Password Spraying", ("TA0006",),
      "One or a few common passwords are tried against many accounts to stay below lockout thresholds.",
      ("Failed logons for many different accounts from a single source within a short period",
       "Usually one or two attempts per account"),
      ("Count distinct accounts targeted by the source", "Look for any successful logon from that source",
       "Check whether the targeted accounts share a pattern (e.g. directory export)"),
      "Password Spraying – bir mənbədən çoxlu fərqli hesaba az sayda parol cəhdi. Lockout-dan yayınmaq üçün istifadə olunur.",
      parent="T1110"),
    T("T1078", "Valid Accounts", ("TA0001", "TA0003", "TA0004", "TA0005"),
      "Adversaries use legitimate credentials, which makes their activity look like normal user behaviour.",
      ("Successful logons (4624) at unusual times, from unusual sources or with unusual logon types",
       "Special privileges assigned (4672) to accounts that rarely use them"),
      ("Compare with the account's normal working hours, hosts and source addresses",
       "Check for preceding failures or password changes", "Ask the account owner or manager to confirm the activity"),
      "Valid Accounts – hücumçu real istifadəçi adı və parolla daxil olur, buna görə fəaliyyət normal görünür. Kontekst (vaxt, mənbə, host) həlledicidir."),
    T("T1059", "Command and Scripting Interpreter", ("TA0002",),
      "Command interpreters such as PowerShell, cmd or bash are used to execute commands and scripts.",
      ("Process creation (4688) of interpreters with unusual parameters", "Script block logging (4104)"),
      ("Review the full command line and parent process", "Decide whether the user normally runs scripts on that host"),
      "Command and Scripting Interpreter – PowerShell, cmd, bash kimi interpretatorlarla əmr icrası. Əmr sətri və parent process mütləq yoxlanılmalıdır."),
    T("T1059.001", "PowerShell", ("TA0002",),
      "PowerShell is abused for execution, often with encoded commands, hidden windows or download cradles.",
      ("4688 with powershell.exe and -EncodedCommand / -enc, -nop, -w hidden, -ExecutionPolicy Bypass",
       "4104 script blocks containing FromBase64String, DownloadString or IEX"),
      ("Decode any encoded command in an isolated analysis environment (never run it)",
       "Check the parent process (Office application, browser, scheduled task?)",
       "Check whether the user or an approved change explains the activity", "Look for network connections from the host afterwards"),
      "PowerShell – administrator alətidir, amma encoded command, hidden window və download əmrləri şübhə yaradır. Eyni parametrlər icazəli admin skriptlərində də ola bilər – kontekstə bax.",
      parent="T1059"),
    T("T1027", "Obfuscated Files or Information", ("TA0005",),
      "Content is encoded or obfuscated to hide its purpose from analysts and security tools.",
      ("Base64-encoded command lines", "Unusually long or high-entropy command arguments"),
      ("Decode safely and document the decoded content as evidence", "Assess what the decoded command would do"),
      "Obfuscation – məzmunun base64 və s. ilə gizlədilməsi. Analitik onu təhlükəsiz şəkildə decode edib sübut kimi sənədləşdirməlidir."),
    T("T1098", "Account Manipulation", ("TA0003", "TA0004"),
      "Accounts or group memberships are changed to keep or raise access, e.g. adding an account to Administrators.",
      ("4728 / 4732 / 4756 member added to a privileged group", "4738 user account changed"),
      ("Who made the change (SubjectUserName) and is that person authorised?", "Is there an approved change ticket?",
       "Was the added account created recently (4720)?"),
      "Account Manipulation – hesabın və ya qrup üzvlüyünün dəyişdirilməsi (məs. Administrators qrupuna əlavə). Dəyişikliyi kimin etdiyi və icazəsi olub-olmadığı yoxlanılmalıdır."),
    T("T1136", "Create Account", ("TA0003",),
      "New accounts are created to maintain access.",
      ("4720 user account created", "Linux 'new user' entries"),
      ("Confirm the account against HR or helpdesk requests", "Check the creator and the account's subsequent activity"),
      "Create Account – yeni hesab yaradılması. HR/helpdesk sorğusu ilə uyğunluğu yoxla."),
    T("T1053.005", "Scheduled Task", ("TA0002", "TA0003", "TA0004"),
      "Scheduled tasks are created to run a program automatically, for example at every logon.",
      ("4698 scheduled task created", "Process creation of schtasks.exe with /create, especially from an unusual parent"),
      ("Identify the parent process that created the task", "Check the task's program path and trigger",
       "Compare against software deployment and change records"),
      "Scheduled Task – proqramın avtomatik işə düşməsi üçün tapşırıq yaradılması (persistence). Tapşırığı hansı prosesin yaratdığını və proqramın yolunu yoxla.",
      parent="T1053"),
    T("T1071", "Application Layer Protocol", ("TA0011",),
      "Command-and-control traffic blends in with normal application protocols such as HTTPS or DNS.",
      ("Regular, periodic connections from one host to the same external address (beaconing)",
       "Small, similar request sizes at fixed intervals"),
      ("Measure the interval and its regularity", "Check the destination's reputation and ownership",
       "Identify the process on the host responsible for the traffic"),
      "Application Layer Protocol – C2 trafiki adi HTTPS/DNS kimi görünür. Müntəzəm intervallı (beaconing) bağlantılar əsas göstəricidir."),
    T("T1571", "Non-Standard Port", ("TA0011",),
      "Traffic uses a port not normally associated with the protocol to evade simple filtering.",
      ("Outbound connections to external hosts on unusual ports (e.g. 4444, 8443, 6667)",),
      ("Check whether a business application legitimately uses that port", "Review destination reputation"),
      "Non-Standard Port – qeyri-standart portdan istifadə. Əvvəlcə biznes tətbiqinin həmin portu istifadə edib-etmədiyini yoxla."),
    T("T1041", "Exfiltration Over C2 Channel", ("TA0010",),
      "Data is stolen over the existing command-and-control channel.",
      ("Large outbound byte counts from one host to one external address", "Upload volume much larger than download"),
      ("Compare with the host's normal upload volume", "Identify the destination and whether it is an approved service",
       "Determine what data the host or user can access"),
      "Exfiltration Over C2 Channel – məlumatın C2 kanalı ilə çıxarılması. Normal həcmlə müqayisə et və hədəfin icazəli xidmət olub-olmadığını yoxla."),
    T("T1048", "Exfiltration Over Alternative Protocol", ("TA0010",),
      "Data is exfiltrated over a protocol different from the main command-and-control channel (e.g. FTP, DNS).",
      ("Unusual outbound protocols or volumes",),
      ("Identify the protocol and destination", "Check for approved transfer services"),
      "Alternative Protocol ilə exfiltration – FTP, DNS və s. kimi fərqli protokolla məlumat çıxarılması."),
    T("T1190", "Exploit Public-Facing Application", ("TA0001",),
      "Weaknesses in internet-facing applications are exploited to gain access.",
      ("Web requests containing traversal (../), SQL or script injection strings", "Spikes of 4xx/5xx responses from one source"),
      ("Check whether any probe received a 200 response or unusual response size", "Review application errors at the same time",
       "Identify whether the source is a known scanner"),
      "Exploit Public-Facing Application – internetə açıq tətbiqdəki zəifliyin istismarı. Ən vacib sual: hər hansı sorğu uğurlu (200) cavab alıbmı?"),
    T("T1595", "Active Scanning", ("TA0043",),
      "Infrastructure is probed to find hosts, open ports and vulnerabilities.",
      ("Many denied connections or 404 responses from one source", "Requests for common admin or config paths"),
      ("Confirm nothing succeeded", "Consider blocking at the perimeter if the source is persistent"),
      "Active Scanning – açıq port və zəifliklərin axtarılması. Adətən internet fon səs-küyüdür, amma uğurlu cavab olub-olmadığını yoxla."),
    T("T1070.001", "Clear Windows Event Logs", ("TA0005",),
      "Event logs are cleared to remove evidence of activity.",
      ("1102 audit log cleared", "104 System log cleared"),
      ("Who cleared the log and from which session?", "Collect logs from other sources (SIEM copy, domain controller) for the gap period"),
      "Clear Windows Event Logs – izləri silmək üçün log-ların təmizlənməsi. Normal əməliyyatlarda nadirdir, ciddi qəbul edilməlidir.",
      parent="T1070"),
    T("T1204.002", "User Execution: Malicious File", ("TA0002",),
      "A user is tricked into opening a malicious file.",
      ("Process creation from user download or email attachment folders", "File hash matching threat intelligence"),
      ("Check the file hash against threat intelligence", "Identify how the file arrived (email, web download, USB)",
       "Check for child processes and network connections"),
      "Malicious File – istifadəçinin zərərli faylı açması. Fayl hash-ını Threat Intelligence ilə yoxla və faylın necə gəldiyini müəyyən et."),
    T("T1531", "Account Access Removal", ("TA0040",),
      "Access to accounts is removed or locked to disrupt users.",
      ("Many account lockouts (4740) or deletions (4726) in a short time",),
      ("Determine the cause of the lockouts (attack, misconfigured service, expired credential)",),
      "Account Access Removal – hesabların bloklanması və ya silinməsi. Lockout-ların səbəbini müəyyən et: hücum, yoxsa səhv konfiqurasiya?"),
]}


def technique(tid: str) -> Technique | None:
    return TECHNIQUES.get(tid.upper())


def serialize(t: Technique) -> dict:
    return {"id": t.id, "name": t.name, "tactics": [{"id": x, "name": TACTIC_NAME[x]} for x in t.tactics],
            "description": t.description, "log_evidence": list(t.log_evidence), "investigation": list(t.investigation),
            "az": t.az, "parent": t.parent, "url": t.url}
