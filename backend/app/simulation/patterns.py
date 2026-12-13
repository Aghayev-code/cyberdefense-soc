"""Synthetic activity patterns for the isolated lab.

Each pattern produces log records in the native format of each source (the same formats the
lab generator emits) plus hidden ground truth: the expected verdict and whether escalation to
Tier 2 is required. Ground truth is stored server-side (SimulatedActivity) and is only revealed
after an analyst submits an investigation.

Nothing here is an attack tool: records are text describing activity, external addresses come
from RFC 5737 documentation ranges, and "encoded commands" decode to a harmless marker string.
"""
from __future__ import annotations

import base64
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.core.enums import LogCategory
from app.ingestion.generator import DOMAIN, SERVERS, USERS, WORKSTATIONS

W, L, FW, NET, WEB, APP = (LogCategory.WINDOWS, LogCategory.LINUX_AUTH, LogCategory.FIREWALL, LogCategory.NETWORK,
                          LogCategory.WEB, LogCategory.APPLICATION)

TRUE_POSITIVE, FALSE_POSITIVE, BENIGN_POSITIVE, INCONCLUSIVE = "true_positive", "false_positive", "benign_positive", "inconclusive"


@dataclass
class PatternOutput:
    records: dict[LogCategory, list] = field(default_factory=dict)
    facts: dict = field(default_factory=dict)  # hidden: key entities used by the mentor evaluation

    def add(self, cat: LogCategory, *recs) -> None:
        self.records.setdefault(cat, []).extend(recs)


@dataclass(frozen=True)
class Pattern:
    key: str
    expected_verdict: str
    escalation_required: bool
    duration_minutes: int
    build: Callable[[random.Random, datetime], PatternOutput]
    rules: tuple[str, ...]  # native rules expected to fire


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _win(t: datetime, code: int, computer: str, **fields) -> dict:
    return {"TimeCreated": _iso(t), "Channel": "Security", "EventID": code, "Computer": f"{computer}.cyberdefense.lab",
            **fields}


def _net(t: datetime, rng: random.Random, src: str, dst: str, port: int, out_b: int, in_b: int, service: str = "ssl",
         duration: float | None = None) -> dict:
    return {"ts": f"{t.timestamp():.6f}", "uid": f"C{rng.getrandbits(48):012x}", "src_ip": src,
            "src_port": rng.randint(49152, 65535), "dst_ip": dst, "dst_port": port, "proto": "tcp", "service": service,
            "duration": f"{duration if duration is not None else rng.uniform(0.3, 4):.3f}", "orig_bytes": out_b,
            "resp_bytes": in_b, "conn_state": "SF", "query": ""}


def _fw(t: datetime, rng: random.Random, action: str, src: str, dst: str, port: int, sent: int, rcvd: int, policy: str) -> dict:
    return {"date": t.strftime("%Y-%m-%d"), "time": t.strftime("%H:%M:%S"), "devname": "FW-EDGE01", "action": action,
            "srcip": src, "srcport": rng.randint(49152, 65535), "dstip": dst, "dstport": port, "proto": "tcp",
            "policyid": 10, "policyname": policy, "sentbyte": sent, "rcvdbyte": rcvd}


def _app(t: datetime, host: str, level: str, service: str, action: str, status: str, message: str, **kw) -> dict:
    return {"timestamp": _iso(t), "host": host, "level": level, "service": service, "action": action, "status": status,
            "message": message, **kw}


def _pick_user(rng: random.Random, exclude: set[str] = frozenset()) -> str:
    return rng.choice([u for u in USERS if u not in exclude])


# ---------------------------------------------------------------- malicious patterns

def brute_force_compromise(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    user = _pick_user(rng)
    src, src_host = f"10.20.5.{rng.randint(20, 90)}", "UNKNOWN-PC"
    for i in range(rng.randint(9, 14)):
        ti = t + timedelta(seconds=i * rng.randint(9, 16))
        o.add(W, _win(ti, 4625, "SRV-DC01", TargetUserName=user, TargetDomainName=DOMAIN, LogonType="3", IpAddress=src,
                      WorkstationName=src_host, Status="0xC000006D", SubStatus="0xC000006A",
                      FailureReason="Unknown user name or bad password.", Keywords="Audit Failure"))
        last = ti
    ok = last + timedelta(seconds=rng.randint(20, 60))
    o.add(W, _win(ok, 4624, "SRV-DC01", TargetUserName=user, TargetDomainName=DOMAIN, LogonType="3", IpAddress=src,
                  WorkstationName=src_host, LogonProcessName="NtLmSsp", AuthenticationPackageName="NTLM", Keywords="Audit Success"))
    for k in range(3):
        o.add(W, _win(ok + timedelta(minutes=2 + k * 3), 4624, "SRV-FILE01", TargetUserName=user, TargetDomainName=DOMAIN,
                      LogonType="3", IpAddress=src, WorkstationName=src_host, Keywords="Audit Success"))
    o.facts = {"user": user, "source_ip": src, "success_after_failures": True,
               "key_points": ["failures followed by a successful logon from the same unmanaged source",
                              "the source is not the user's assigned workstation " + WORKSTATIONS[user][0],
                              "the account then accessed SRV-FILE01"]}
    return o


def password_spray(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    src = f"10.20.5.{rng.randint(100, 160)}"
    targets = rng.sample(USERS, 14)
    for i, user in enumerate(targets):
        o.add(W, _win(t + timedelta(seconds=i * rng.randint(15, 30)), 4625, "SRV-DC01", TargetUserName=user,
                      TargetDomainName=DOMAIN, LogonType="3", IpAddress=src, WorkstationName="LAB-KIOSK", Status="0xC000006D",
                      SubStatus="0xC000006A", FailureReason="Unknown user name or bad password.", Keywords="Audit Failure"))
    winner = targets[-3]
    o.add(W, _win(t + timedelta(minutes=9), 4624, "SRV-DC01", TargetUserName=winner, TargetDomainName=DOMAIN, LogonType="3",
                  IpAddress=src, WorkstationName="LAB-KIOSK", Keywords="Audit Success"))
    o.facts = {"source_ip": src, "accounts_targeted": len(targets), "compromised_user": winner,
               "key_points": ["one source tried 14 different accounts once each", f"{winner} logged on successfully from the same source"]}
    return o


_MARKER = 'Write-Output "CYBERDEFENSE lab simulation marker - no action performed"'


def encoded_powershell(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    user = _pick_user(rng)
    ws, ip = WORKSTATIONS[user]
    enc = base64.b64encode(_MARKER.encode("utf-16-le")).decode()
    o.add(W, _win(t, 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN,
                  NewProcessName="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                  CommandLine='"WINWORD.EXE" /n "C:\\Users\\%s\\Downloads\\Invoice_Q4_2026.docm"' % user,
                  ParentProcessName="C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(seconds=41), 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN,
                  NewProcessName="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                  CommandLine=f"powershell.exe -nop -w hidden -enc {enc}",
                  ParentProcessName="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", Keywords="Audit Success"))
    c2 = "203.0.113.66"
    for k in range(6):
        tk = t + timedelta(seconds=60 + k * 120)
        o.add(NET, _net(tk, rng, ip, c2, 8443, rng.randint(300, 700), rng.randint(200, 1500)))
    o.facts = {"user": user, "host": ws, "parent_process": "WINWORD.EXE", "destination_ip": c2,
               "key_points": ["PowerShell was started by WINWORD.EXE (macro document from Downloads)",
                              "hidden window and encoded command", "the host then connected to 203.0.113.66:8443"]}
    return o


def privileged_misuse(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    actor = rng.choice(["d.brown", "k.nowak", "g.rossi"])
    ws, ip = WORKSTATIONS[actor]
    new = f"helpdesk.tmp{rng.randint(10, 99)}"
    o.add(W, _win(t, 4624, "SRV-DC01", TargetUserName=actor, TargetDomainName=DOMAIN, LogonType="10", IpAddress=ip,
                  WorkstationName=ws, Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(seconds=5), 4672, "SRV-DC01", SubjectUserName=actor, SubjectDomainName=DOMAIN,
                  PrivilegeList="SeSecurityPrivilege SeBackupPrivilege SeTakeOwnershipPrivilege", Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(minutes=3), 4720, "SRV-DC01", SubjectUserName=actor, TargetUserName=new,
                  TargetDomainName=DOMAIN, Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(minutes=4), 4732, "SRV-DC01", SubjectUserName=actor, TargetUserName="Administrators",
                  MemberName=f"CN={new},OU=Users,DC=cyberdefense,DC=lab", Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(minutes=7), 1102, "SRV-DC01", SubjectUserName=actor, SubjectDomainName=DOMAIN,
                  Keywords="Audit Success"))
    o.facts = {"actor": actor, "new_account": new, "host": "SRV-DC01",
               "key_points": [f"{actor} is not an IT administrator", f"created {new} and added it to Administrators",
                              "no change ticket exists", "the Security log was cleared minutes later"]}
    return o


def c2_beacon(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    user = _pick_user(rng)
    ws, ip = WORKSTATIONS[user]
    dst = "203.0.113.133"
    for k in range(36):
        tk = t + timedelta(seconds=k * 300 + rng.randint(-4, 4))
        o.add(NET, _net(tk, rng, ip, dst, 4444, rng.randint(180, 260), rng.randint(90, 160), service="-", duration=rng.uniform(0.1, 0.4)))
        if k % 6 == 0:
            o.add(FW, _fw(tk, rng, "accept", ip, dst, 4444, rng.randint(180, 260), rng.randint(90, 160), "LAN-to-Internet"))
    o.facts = {"host": ws, "source_ip": ip, "destination_ip": dst, "interval_seconds": 300,
               "key_points": ["connections every 5 minutes with very low jitter", "tiny, constant request sizes",
                              "non-standard port 4444 to an internet address with no business purpose"]}
    return o


def data_exfiltration(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    user = _pick_user(rng)
    ws, ip = WORKSTATIONS[user]
    dst = "198.51.100.200"
    total = 0
    for k in range(12):
        size = rng.randint(25_000_000, 45_000_000)
        total += size
        tk = t + timedelta(minutes=k * 4, seconds=rng.randint(0, 50))
        o.add(NET, _net(tk, rng, ip, dst, 443, size, rng.randint(4000, 9000), duration=rng.uniform(60, 200)))
        o.add(FW, _fw(tk, rng, "accept", ip, dst, 443, size, rng.randint(4000, 9000), "LAN-to-Internet"))
    o.add(APP, _app(t - timedelta(minutes=6), "SRV-APP01", "INFO", "hr-portal", "export", "success",
                    f"Bulk export of employee records (rows=18342) requested by {user}", user=user, src_ip=ip))
    o.facts = {"user": user, "host": ws, "destination_ip": dst, "bytes": total,
               "key_points": ["a bulk HR export preceded the transfers", f"~{total // 1_000_000} MB uploaded to an unknown address",
                              "upload volume far exceeds download volume"]}
    return o


def web_attack(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    src = "203.0.113.91"
    probes = ["/index.php?page=../../../../etc/passwd", "/download?file=..%2f..%2f..%2fwindows%2fwin.ini",
              "/search?q=1%27%20union%20select%20username,password%20from%20users--",
              "/login?user=admin'%20or%20'1'='1", "/comment?text=<script>alert(1)</script>",
              "/api/v1/tickets?id=1;exec%20xp_cmdshell", "/cgi-bin/cmd.exe?/c+dir", "/static/../../../etc/shadow"]
    for i in range(rng.randint(40, 60)):
        ti = t + timedelta(seconds=i * rng.randint(3, 8))
        path = rng.choice(probes)
        status = rng.choices([404, 403, 400, 500], [0.55, 0.3, 0.1, 0.05])[0]
        o.add(WEB, f'{src} - - [{ti.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" {status} {rng.randint(150, 600)} "-" "Mozilla/5.0 (compatible; scan-lab/1.0)"')
    o.facts = {"source_ip": src, "successful_requests": 0,
               "key_points": ["automated traversal and injection probes from one internet address",
                              "no request returned 200: attempted, not successful", "block the source; escalation not required"]}
    return o


def ssh_bruteforce(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    src = "203.0.113.19"
    for i in range(rng.randint(25, 40)):
        ti = t + timedelta(seconds=i * rng.randint(4, 9))
        ts = ti.strftime("%Y-%m-%dT%H:%M:%S+00:00")
        user = rng.choice(["root", "admin", "ubuntu", "deploy"])
        pid, port = rng.randint(1000, 39999), rng.randint(30000, 65000)
        o.add(L, f"{ts} bastion-01 sshd[{pid}]: Failed password for {user} from {src} port {port} ssh2")
    o.facts = {"source_ip": src, "host": "bastion-01", "successful_logins": 0,
               "key_points": ["repeated failed SSH passwords from one internet address", "no accepted login from that address"]}
    return o


def suspicious_file_hash(rng: random.Random, t: datetime) -> PatternOutput:
    from app.investigation.intel import SAMPLE_HASHES

    o = PatternOutput()
    user = _pick_user(rng)
    ws, ip = WORKSTATIONS[user]
    path = f"C:\\Users\\{user}\\Downloads\\update_helper.exe"
    digest = SAMPLE_HASHES["update_helper.exe"]
    o.add(APP, _app(t - timedelta(seconds=40), ws, "WARN", "endpoint-agent", "file_created", "success",
                    f"New executable written by chrome.exe: {path} (sha256={digest}, signer=unsigned)",
                    user=user, file_name="update_helper.exe", file_path=path, sha256=digest, signer="unsigned"))
    o.add(W, _win(t, 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN, NewProcessName=path,
                  CommandLine=f'"{path}" /silent', ParentProcessName="C:\\Windows\\explorer.exe", Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(seconds=12), 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN,
                  NewProcessName="C:\\Windows\\System32\\schtasks.exe",
                  CommandLine='schtasks.exe /create /tn "UpdateHelper" /tr "%LOCALAPPDATA%\\UpdateHelper\\uh.exe" /sc onlogon',
                  ParentProcessName=path, Keywords="Audit Success"))
    dst = "198.51.100.77"
    for k in range(4):
        o.add(NET, _net(t + timedelta(seconds=30 + k * 90), rng, ip, dst, 443, rng.randint(900, 2400), rng.randint(3000, 9000)))
    o.facts = {"user": user, "host": ws, "file": "update_helper.exe", "sha256": digest, "destination_ip": dst,
               "key_points": ["an unsigned executable was downloaded and run from the user's Downloads folder",
                              "its SHA256 matches a known-malicious fake updater in threat intelligence",
                              "it created a logon scheduled task (persistence) and connected to 198.51.100.77"]}
    return o


def suspicious_account_creation(rng: random.Random, t: datetime) -> PatternOutput:
    """A non-IT account, signed in over VPN from an unfamiliar address, creates a new account that is then used at once."""
    o = PatternOutput()
    actor = _pick_user(rng, exclude={"r.aliyev"})
    vpn = f"203.0.113.{rng.randint(150, 199)}"
    new = f"svc-sync{rng.randint(10, 99)}"
    o.add(APP, _app(t - timedelta(minutes=4), "SRV-APP01", "INFO", "vpn-gateway", "vpn_login", "success",
                    f"VPN session established for {actor} from {vpn} (first login from this address; MFA push approved)",
                    user=actor, src_ip=vpn))
    o.add(W, _win(t, 4624, "SRV-DC01", TargetUserName=actor, TargetDomainName=DOMAIN, LogonType="10", IpAddress="10.20.250.14",
                  WorkstationName="VPN-POOL", Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(minutes=2), 4720, "SRV-DC01", SubjectUserName=actor, SubjectDomainName=DOMAIN, TargetUserName=new,
                  TargetDomainName=DOMAIN, Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(minutes=2, seconds=8), 4724, "SRV-DC01", SubjectUserName=actor, TargetUserName=new,
                  TargetDomainName=DOMAIN, Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(minutes=2, seconds=15), 4722, "SRV-DC01", SubjectUserName=actor, TargetUserName=new,
                  TargetDomainName=DOMAIN, Keywords="Audit Success"))
    for k, host in enumerate(["SRV-FILE01", "SRV-SQL01"]):
        o.add(W, _win(t + timedelta(minutes=9 + k * 4), 4624, host, TargetUserName=new, TargetDomainName=DOMAIN, LogonType="3",
                      IpAddress="10.20.250.14", WorkstationName="VPN-POOL", Keywords="Audit Success"))
    o.facts = {"actor": actor, "new_account": new, "vpn_ip": vpn,
               "key_points": [f"{actor} is not an IT administrator and has no account-management role",
                              f"{actor} signed in over VPN from {vpn}, an address never seen for this user",
                              f"{new} was created, given a password and enabled within seconds, with no service-desk request",
                              f"{new} was used minutes later to log on to SRV-FILE01 and SRV-SQL01"]}
    return o


def multi_stage_intrusion(rng: random.Random, t: datetime) -> PatternOutput:
    """One intrusion seen through several alerts: download, discovery, beaconing on a non-standard port, then a large upload."""
    o = PatternOutput()
    user = _pick_user(rng)
    ws, ip = WORKSTATIONS[user]
    fname = "Shipping_Label_8841.exe"
    path = f"C:\\Users\\{user}\\Downloads\\{fname}"
    digest = "%064x" % rng.getrandbits(256)  # not in threat intelligence: no lookup will settle it
    dst = "203.0.113.214"
    o.add(APP, _app(t - timedelta(seconds=50), ws, "WARN", "endpoint-agent", "file_created", "success",
                    f"New executable written by msedge.exe: {path} (sha256={digest}, signer=unsigned)",
                    user=user, file_name=fname, file_path=path, sha256=digest, signer="unsigned"))
    o.add(W, _win(t, 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN, NewProcessName=path, CommandLine=f'"{path}"',
                  ParentProcessName="C:\\Windows\\explorer.exe", Keywords="Audit Success"))
    for k, cmd in enumerate(["whoami /all", 'net group "Domain Admins" /domain', "nltest /dclist:cyberdefense.lab"]):
        o.add(W, _win(t + timedelta(seconds=30 + k * 20), 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN,
                      NewProcessName="C:\\Windows\\System32\\cmd.exe", CommandLine=f"cmd.exe /c {cmd}", ParentProcessName=path,
                      Keywords="Audit Success"))
    for k in range(8):
        tk = t + timedelta(minutes=2 + k * 2, seconds=rng.randint(-3, 3))
        o.add(NET, _net(tk, rng, ip, dst, 8088, rng.randint(200, 400), rng.randint(150, 900), service="-", duration=rng.uniform(0.2, 0.8)))
    total = 0
    for k in range(6):
        size = rng.randint(38_000_000, 52_000_000)
        total += size
        tk = t + timedelta(minutes=24 + k * 3)
        o.add(NET, _net(tk, rng, ip, dst, 8088, size, rng.randint(3000, 8000), service="-", duration=rng.uniform(60, 150)))
        o.add(FW, _fw(tk, rng, "accept", ip, dst, 8088, size, rng.randint(3000, 8000), "LAN-to-Internet"))
    o.facts = {"user": user, "host": ws, "file": fname, "destination_ip": dst, "bytes": total,
               "key_points": [f"{user} ran the unsigned {fname} from Downloads on {ws}",
                              "it immediately ran discovery commands (whoami, net group Domain Admins, nltest)",
                              f"the host then checked in with {dst}:8088 every two minutes",
                              f"about {total // 1_000_000} MB were uploaded to the same address: one intrusion, three alerts"]}
    return o


# ---------------------------------------------------------------- legitimate look-alikes

def admin_maintenance(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    o.add(APP, _app(t - timedelta(minutes=10), "SRV-APP01", "INFO", "change-mgmt", "change_window", "success",
                    "Change CHG-2026-1182 'Quarterly patch inventory' approved; maintenance window opened for it.admin on SRV-APP01, SRV-SQL01",
                    user="it.admin"))
    o.add(W, _win(t, 4624, "SRV-APP01", TargetUserName="it.admin", TargetDomainName=DOMAIN, LogonType="10",
                  IpAddress=WORKSTATIONS["r.aliyev"][1], WorkstationName="WS-002", Keywords="Audit Success"))
    o.add(W, _win(t + timedelta(seconds=4), 4672, "SRV-APP01", SubjectUserName="it.admin", SubjectDomainName=DOMAIN,
                  PrivilegeList="SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege", Keywords="Audit Success"))
    for k, host in enumerate(["SRV-APP01", "SRV-SQL01"]):
        o.add(W, _win(t + timedelta(minutes=2 + k * 6), 4688, host, SubjectUserName="it.admin", SubjectDomainName=DOMAIN,
                      NewProcessName="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                      CommandLine="powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Scripts\\Maintenance\\CHG-2026-1182_patch_inventory.ps1",
                      ParentProcessName="C:\\Windows\\explorer.exe", Keywords="Audit Success"))
    o.add(APP, _app(t + timedelta(minutes=20), "SRV-APP01", "INFO", "change-mgmt", "change_window", "success",
                    "Change CHG-2026-1182 completed; maintenance window closed", user="it.admin"))
    o.facts = {"user": "it.admin", "change_ticket": "CHG-2026-1182",
               "key_points": ["the script ran inside an approved change window (CHG-2026-1182)",
                              "it.admin is an IT administrator", "script path matches the change description; no network follow-up"]}
    return o


def backup_transfer(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    src, dst = SERVERS["SRV-FILE01"], "198.51.100.21"
    o.add(APP, _app(t - timedelta(minutes=2), "SRV-FILE01", "INFO", "backup-agent", "backup_job", "success",
                    "Scheduled job OFFSITE-NIGHTLY started: replicating D:\\Shares to offsite.backup-provider.example (198.51.100.21)",
                    user="svc_backup"))
    o.add(W, _win(t - timedelta(minutes=1), 4648, "SRV-FILE01", SubjectUserName="svc_backup", TargetUserName="svc_backup",
                  TargetServerName="offsite.backup-provider.example", ProcessName="C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe",
                  IpAddress=src, Keywords="Audit Success"))
    total = 0
    for k in range(10):
        size = rng.randint(150_000_000, 220_000_000)
        total += size
        o.add(NET, _net(t + timedelta(minutes=k * 5), rng, src, dst, 443, size, rng.randint(50_000, 90_000), duration=rng.uniform(200, 280)))
    o.add(APP, _app(t + timedelta(minutes=52), "SRV-FILE01", "INFO", "backup-agent", "backup_job", "success",
                    f"Scheduled job OFFSITE-NIGHTLY finished: {total // 1_000_000} MB transferred", user="svc_backup"))
    o.facts = {"source_ip": src, "destination_ip": dst, "bytes": total,
               "key_points": ["the transfer matches the scheduled OFFSITE-NIGHTLY backup job",
                              "destination is the contracted off-site backup provider", "performed by svc_backup via the backup agent"]}
    return o


def service_account_lockout(rng: random.Random, t: datetime) -> PatternOutput:
    o = PatternOutput()
    app_ip = SERVERS["SRV-APP01"]
    o.add(W, _win(t - timedelta(minutes=30), 4724, "SRV-DC01", SubjectUserName="it.admin", TargetUserName="svc_sql",
                  TargetDomainName=DOMAIN, Keywords="Audit Success"))
    for k in range(4):
        tk = t + timedelta(minutes=k * 6)
        for j in range(3):
            o.add(W, _win(tk + timedelta(seconds=j * 5), 4625, "SRV-DC01", TargetUserName="svc_sql", TargetDomainName=DOMAIN,
                          LogonType="5", IpAddress=app_ip, WorkstationName="SRV-APP01", Status="0xC000006D", SubStatus="0xC000006A",
                          FailureReason="Unknown user name or bad password.", Keywords="Audit Failure"))
        o.add(W, _win(tk + timedelta(seconds=16), 4740, "SRV-DC01", TargetUserName="svc_sql", TargetDomainName=DOMAIN,
                      CallerComputerName="SRV-APP01", SubjectUserName="SRV-DC01$", Keywords="Audit Success"))
        o.add(APP, _app(tk + timedelta(seconds=17), "SRV-APP01", "ERROR", "payments-api", "db_connect", "failure",
                        "SQL connection pool: Login failed for user 'CYBERDEFENSE\\svc_sql' (stored credential rejected)", user="svc_sql"))
        if k < 3:
            o.add(W, _win(tk + timedelta(minutes=5), 4767, "SRV-DC01", SubjectUserName="SRV-DC01$", TargetUserName="svc_sql",
                          TargetDomainName=DOMAIN, Keywords="Audit Success"))
    o.facts = {"user": "svc_sql", "source_host": "SRV-APP01",
               "key_points": ["the password of svc_sql was reset 30 minutes earlier", "all failures come from SRV-APP01 (the application server)",
                              "the application logs show its stored credential being rejected: a stale password, not an attack"]}
    return o


def approved_software_install(rng: random.Random, t: datetime) -> PatternOutput:
    from app.investigation.intel import SAMPLE_HASHES

    o = PatternOutput()
    user = _pick_user(rng)
    ws, _ip = WORKSTATIONS[user]
    path = f"C:\\Users\\{user}\\Downloads\\7z2409-x64.exe"
    digest = SAMPLE_HASHES["7z2409-x64.exe"]
    o.add(APP, _app(t - timedelta(minutes=5), "SRV-APP01", "INFO", "service-desk", "software_request", "success",
                    f"Request RITM-40417 approved: install 7-Zip 24.09 (catalogue SW-0112) on {ws} for {user}", user=user))
    o.add(APP, _app(t - timedelta(seconds=30), ws, "INFO", "endpoint-agent", "file_created", "success",
                    f"New executable written by chrome.exe: {path} (sha256={digest}, signer=Igor Pavlov)",
                    user=user, file_name="7z2409-x64.exe", file_path=path, sha256=digest, signer="Igor Pavlov"))
    o.add(W, _win(t, 4688, ws, SubjectUserName=user, SubjectDomainName=DOMAIN, NewProcessName=path,
                  CommandLine=f'"{path}"', ParentProcessName="C:\\Windows\\explorer.exe", Keywords="Audit Success"))
    o.facts = {"user": user, "host": ws, "file": "7z2409-x64.exe", "sha256": digest, "request": "RITM-40417",
               "key_points": ["the installer hash is on the software allowlist (SW-0112)",
                              "an approved service-desk request covers the installation", "no persistence or unusual network activity"]}
    return o


PATTERNS: dict[str, Pattern] = {p.key: p for p in [
    Pattern("brute_force_compromise", TRUE_POSITIVE, True, 15, brute_force_compromise, ("CDS-DR-001",)),
    Pattern("password_spray", TRUE_POSITIVE, True, 12, password_spray, ("CDS-DR-002",)),
    Pattern("encoded_powershell", TRUE_POSITIVE, True, 15, encoded_powershell, ("CDS-DR-003", "CDS-DR-005")),
    Pattern("privileged_misuse", TRUE_POSITIVE, True, 10, privileged_misuse, ("CDS-DR-004", "CDS-DR-009", "CDS-DR-012")),
    Pattern("c2_beacon", TRUE_POSITIVE, True, 185, c2_beacon, ("CDS-DR-005",)),
    Pattern("data_exfiltration", TRUE_POSITIVE, True, 50, data_exfiltration, ("CDS-DR-008",)),
    Pattern("web_attack", TRUE_POSITIVE, False, 8, web_attack, ("CDS-DR-007",)),
    Pattern("ssh_bruteforce", TRUE_POSITIVE, False, 6, ssh_bruteforce, ("CDS-DR-010",)),
    Pattern("suspicious_file_hash", TRUE_POSITIVE, True, 8, suspicious_file_hash, ("CDS-DR-011",)),
    Pattern("admin_maintenance", BENIGN_POSITIVE, False, 25, admin_maintenance, ("CDS-DR-003",)),
    Pattern("backup_transfer", BENIGN_POSITIVE, False, 55, backup_transfer, ("CDS-DR-008",)),
    Pattern("service_account_lockout", FALSE_POSITIVE, False, 25, service_account_lockout, ("CDS-DR-006",)),
    Pattern("approved_software_install", BENIGN_POSITIVE, False, 6, approved_software_install, ("CDS-DR-011",)),
    Pattern("suspicious_account_creation", TRUE_POSITIVE, True, 16, suspicious_account_creation, ("CDS-DR-012",)),
    Pattern("multi_stage_intrusion", TRUE_POSITIVE, True, 45, multi_stage_intrusion, ("CDS-DR-011", "CDS-DR-005", "CDS-DR-008")),
]}
