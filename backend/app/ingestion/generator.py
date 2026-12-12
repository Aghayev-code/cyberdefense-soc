"""Lab traffic generator.

Produces realistic *baseline* activity for the fictional CYBERDEFENSE SECURITY
lab network in each source's native log format. The output is fed through the
normal ingestion pipeline, so generated events are parsed exactly like imported
ones. Only RFC 5737 documentation ranges are used for "internet" addresses and
everything is synthetic. Background noise that every real SOC sees (mistyped
passwords, internet scanners hitting the edge, crawler 404s) is included at
realistic, low rates. Attack scenarios are NOT generated here.
"""
import csv
import io
import json
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.core.enums import LogCategory, LogFormat

DOMAIN = "CYBERDEFENSE"

USERS = [
    "a.mammadova", "r.aliyev", "j.smith", "e.huseynova", "m.garcia", "l.chen", "t.ivanova", "o.karimov",
    "s.patel", "n.quliyeva", "d.brown", "k.nowak", "f.rahimli", "p.martin", "z.abbasova", "h.kim",
    "b.ismayilov", "c.lee", "g.rossi", "v.hasanov",
]
ADMINS = ["it.admin", "r.aliyev"]
SERVICE_ACCOUNTS = ["svc_backup", "svc_sql", "svc_monitor"]
WORKSTATIONS = {u: (f"WS-{i + 1:03d}", f"10.20.1.{i + 11}") for i, u in enumerate(USERS)}
SERVERS = {
    "SRV-DC01": "10.20.0.10", "SRV-FILE01": "10.20.0.20", "SRV-SQL01": "10.20.0.30", "SRV-APP01": "10.20.0.40",
}
LINUX_HOSTS = {"web-01": "10.20.2.10", "app-01": "10.20.2.20", "bastion-01": "10.20.2.5"}
DMZ_WEB_PUBLIC = "192.0.2.10"
EXTERNAL_SERVICES = ["192.0.2.80", "192.0.2.81", "198.51.100.20", "198.51.100.21", "198.51.100.53"]
SCANNERS = [f"203.0.113.{n}" for n in (7, 19, 45, 66, 91, 120, 133, 178, 201, 244)]
CRAWLERS = ["203.0.113.150", "203.0.113.151", "198.51.100.77"]

INTENSITY = {"low": 120, "normal": 400, "high": 1200}  # events per hour across all categories
CATEGORY_SHARE = {
    LogCategory.WINDOWS: 0.35, LogCategory.NETWORK: 0.20, LogCategory.FIREWALL: 0.15,
    LogCategory.WEB: 0.15, LogCategory.LINUX_AUTH: 0.08, LogCategory.APPLICATION: 0.07,
}
# Relative activity by hour of day in the office timezone (UTC+4).
_HOUR_WEIGHT = [0.15, 0.1, 0.1, 0.1, 0.1, 0.15, 0.3, 0.6, 1.0, 1.0, 1.0, 0.95, 0.8, 0.95, 1.0, 1.0, 0.95, 0.85, 0.6, 0.4, 0.3, 0.25, 0.2, 0.15]

DEFAULT_FORMAT = {
    LogCategory.WINDOWS: LogFormat.JSON, LogCategory.LINUX_AUTH: LogFormat.TEXT, LogCategory.FIREWALL: LogFormat.TEXT,
    LogCategory.NETWORK: LogFormat.CSV, LogCategory.WEB: LogFormat.TEXT, LogCategory.APPLICATION: LogFormat.JSON,
}


@dataclass
class GeneratedFile:
    category: LogCategory
    file_format: LogFormat
    filename: str
    content: bytes
    records: int


def estimate_events(hours: int, intensity: str, categories: list[LogCategory]) -> int:
    rate = INTENSITY[intensity]
    return int(sum(rate * CATEGORY_SHARE[c] for c in categories) * hours)


def _timestamps(rng: random.Random, start: datetime, end: datetime, n: int) -> list[datetime]:
    span = (end - start).total_seconds()
    out = []
    while len(out) < n:
        t = start + timedelta(seconds=rng.random() * span)
        if rng.random() <= _HOUR_WEIGHT[(t.hour + 4) % 24]:
            out.append(t)
    return sorted(out)


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


# --------------------------------------------------------------------------- per-category record builders

def _windows(rng: random.Random, t: datetime) -> list[dict]:
    user = rng.choice(USERS)
    ws, ws_ip = WORKSTATIONS[user]
    r = rng.random()
    base = {"TimeCreated": _iso(t), "Channel": "Security"}
    if r < 0.38:
        server = rng.choice(["SRV-FILE01", "SRV-DC01", "SRV-APP01"])
        lt = rng.choices(["3", "2", "10"], [0.8, 0.15, 0.05])[0]
        host, ip = (ws, "127.0.0.1") if lt == "2" else (server, ws_ip)
        return [{**base, "EventID": 4624, "Computer": f"{host}.cyberdefense.lab", "TargetUserName": user,
                 "TargetDomainName": DOMAIN, "LogonType": lt, "IpAddress": ip, "IpPort": str(rng.randint(49152, 65535)),
                 "LogonProcessName": "User32" if lt == "2" else "NtLmSsp", "AuthenticationPackageName": "Kerberos" if lt != "2" else "Negotiate",
                 "WorkstationName": ws, "Keywords": "Audit Success"}]
    if r < 0.60:
        return [{**base, "EventID": 4634, "Computer": f"{rng.choice(['SRV-FILE01', 'SRV-APP01'])}.cyberdefense.lab",
                 "TargetUserName": user, "TargetDomainName": DOMAIN, "LogonType": "3", "Keywords": "Audit Success"}]
    if r < 0.80:
        proc = rng.choice([
            ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", '"chrome.exe" --type=renderer'),
            ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", '"OUTLOOK.EXE"'),
            ("C:\\Windows\\explorer.exe", "C:\\Windows\\Explorer.EXE"),
            ("C:\\Windows\\System32\\notepad.exe", '"notepad.exe" C:\\Users\\Public\\notes.txt'),
            ("C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", '"EXCEL.EXE" /dde'),
            ("C:\\Windows\\System32\\taskhostw.exe", "taskhostw.exe"),
        ])
        return [{**base, "EventID": 4688, "Computer": f"{ws}.cyberdefense.lab", "SubjectUserName": user,
                 "SubjectDomainName": DOMAIN, "NewProcessName": proc[0], "CommandLine": proc[1],
                 "ParentProcessName": "C:\\Windows\\explorer.exe", "Keywords": "Audit Success"}]
    if r < 0.86:
        admin = rng.choice(ADMINS + SERVICE_ACCOUNTS)
        return [{**base, "EventID": 4672, "Computer": "SRV-DC01.cyberdefense.lab", "SubjectUserName": admin,
                 "SubjectDomainName": DOMAIN, "PrivilegeList": "SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege",
                 "Keywords": "Audit Success"}]
    if r < 0.90:
        admin = rng.choice(ADMINS)
        return [{**base, "EventID": 4688, "Computer": f"{rng.choice(list(SERVERS))}.cyberdefense.lab",
                 "SubjectUserName": admin, "SubjectDomainName": DOMAIN,
                 "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                 "CommandLine": rng.choice(['powershell.exe -Command "Get-Service | Where-Object Status -eq Stopped"',
                                            'powershell.exe -Command "Get-EventLog -LogName System -Newest 50"',
                                            'powershell.exe -File C:\\Scripts\\disk_report.ps1']),
                 "ParentProcessName": "C:\\Windows\\explorer.exe", "Keywords": "Audit Success"}]
    if r < 0.95:
        # A mistyped password followed by a successful logon a few seconds later.
        t2 = t + timedelta(seconds=rng.randint(3, 20))
        common = {"Computer": "SRV-DC01.cyberdefense.lab", "TargetUserName": user, "TargetDomainName": DOMAIN,
                  "LogonType": "3", "IpAddress": ws_ip, "WorkstationName": ws}
        return [{**base, "EventID": 4625, **common, "Status": "0xC000006D", "SubStatus": "0xC000006A",
                 "FailureReason": "Unknown user name or bad password.", "Keywords": "Audit Failure"},
                {"TimeCreated": _iso(t2), "Channel": "Security", "EventID": 4624, **common, "Keywords": "Audit Success"}]
    if r < 0.997:
        return [{**base, "EventID": 4648, "Computer": f"{rng.choice(list(SERVERS))}.cyberdefense.lab",
                 "SubjectUserName": "svc_backup", "TargetUserName": "svc_backup", "TargetServerName": "SRV-FILE01",
                 "ProcessName": "C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe", "IpAddress": SERVERS["SRV-APP01"],
                 "Keywords": "Audit Success"}]
    # Rare helpdesk account administration
    new_user = f"temp.contractor{rng.randint(10, 99)}"
    return [{**base, "EventID": 4720, "Computer": "SRV-DC01.cyberdefense.lab", "SubjectUserName": "it.admin",
             "TargetUserName": new_user, "TargetDomainName": DOMAIN, "Keywords": "Audit Success"}]


def _linux(rng: random.Random, t: datetime) -> list[str]:
    host = rng.choice(list(LINUX_HOSTS))
    ts = t.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    pid = rng.randint(1000, 39999)
    r = rng.random()
    if r < 0.30:
        user = rng.choice(["deploy", "ansible", *ADMINS])
        src = rng.choice([WORKSTATIONS["r.aliyev"][1], LINUX_HOSTS["bastion-01"], "10.20.0.40"])
        port = rng.randint(40000, 65000)
        t2 = (t + timedelta(seconds=rng.randint(30, 900))).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        return [f"{ts} {host} sshd[{pid}]: Accepted publickey for {user} from {src} port {port} ssh2: ED25519 SHA256:{rng.getrandbits(64):016x}",
                f"{ts} {host} sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid={rng.randint(1000, 1100)}) by (uid=0)",
                f"{t2} {host} sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}"]
    if r < 0.55:
        return [f"{ts} {host} CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
                f"{ts} {host} CRON[{pid}]: pam_unix(cron:session): session closed for user root"]
    if r < 0.75:
        user = rng.choice(["deploy", *ADMINS])
        cmd = rng.choice(["/usr/bin/systemctl restart nginx", "/usr/bin/apt-get update", "/usr/bin/journalctl -u app --since today",
                          "/usr/bin/tail -n 200 /var/log/nginx/error.log", "/usr/bin/docker ps"])
        return [f"{ts} {host} sudo[{pid}]:   {user} : TTY=pts/{rng.randint(0, 3)} ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"]
    # Internet background noise on the exposed bastion host: scattered, single attempts.
    src = rng.choice(SCANNERS)
    name = rng.choice(["admin", "test", "oracle", "ubuntu", "user", "pi", "postgres", "guest"])
    port = rng.randint(30000, 65000)
    return [f"{ts} bastion-01 sshd[{pid}]: Invalid user {name} from {src} port {port}",
            f"{ts} bastion-01 sshd[{pid}]: Failed password for invalid user {name} from {src} port {port} ssh2",
            f"{ts} bastion-01 sshd[{pid}]: Disconnected from invalid user {name} {src} port {port} [preauth]"]


def _firewall(rng: random.Random, t: datetime) -> list[dict]:
    r = rng.random()
    base = {"date": t.strftime("%Y-%m-%d"), "time": t.strftime("%H:%M:%S"), "devname": "FW-EDGE01"}
    if r < 0.60:
        user = rng.choice(USERS)
        port = rng.choices([443, 80, 53], [0.8, 0.1, 0.1])[0]
        return [{**base, "action": "accept", "srcip": WORKSTATIONS[user][1], "srcport": rng.randint(49152, 65535),
                 "dstip": rng.choice(EXTERNAL_SERVICES), "dstport": port, "proto": "udp" if port == 53 else "tcp",
                 "policyid": 10, "policyname": "LAN-to-Internet", "sentbyte": rng.randint(400, 20000), "rcvdbyte": rng.randint(1000, 400000)}]
    if r < 0.80:
        return [{**base, "action": "accept", "srcip": rng.choice(EXTERNAL_SERVICES + CRAWLERS), "srcport": rng.randint(1024, 65535),
                 "dstip": DMZ_WEB_PUBLIC, "dstport": 443, "proto": "tcp", "policyid": 20, "policyname": "Internet-to-DMZ-Web",
                 "sentbyte": rng.randint(300, 3000), "rcvdbyte": rng.randint(2000, 90000)}]
    port = rng.choice([22, 23, 445, 3389, 1433, 5900, 8080])
    return [{**base, "action": "deny", "srcip": rng.choice(SCANNERS), "srcport": rng.randint(1024, 65535),
             "dstip": DMZ_WEB_PUBLIC, "dstport": port, "proto": "tcp", "policyid": 0, "policyname": "implicit-deny",
             "sentbyte": 0, "rcvdbyte": 0}]


_NET_COLUMNS = ["ts", "uid", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "query"]


def _network(rng: random.Random, t: datetime) -> list[dict]:
    user = rng.choice(USERS)
    src = WORKSTATIONS[user][1]
    uid = f"C{rng.getrandbits(48):012x}"
    r = rng.random()
    if r < 0.35:
        return [{"ts": f"{t.timestamp():.6f}", "uid": uid, "src_ip": src, "src_port": rng.randint(49152, 65535),
                 "dst_ip": SERVERS["SRV-DC01"], "dst_port": 53, "proto": "udp", "service": "dns",
                 "duration": f"{rng.uniform(0.001, 0.05):.4f}", "orig_bytes": rng.randint(40, 80), "resp_bytes": rng.randint(60, 300),
                 "conn_state": "SF", "query": rng.choice(["portal.cyberdefense.lab", "updates.example.com", "mail.example.net",
                                                          "cdn.example.org", "fileshare.cyberdefense.lab"])}]
    if r < 0.80:
        return [{"ts": f"{t.timestamp():.6f}", "uid": uid, "src_ip": src, "src_port": rng.randint(49152, 65535),
                 "dst_ip": rng.choice(EXTERNAL_SERVICES), "dst_port": 443, "proto": "tcp", "service": "ssl",
                 "duration": f"{rng.uniform(0.2, 120):.3f}", "orig_bytes": rng.randint(800, 60000), "resp_bytes": rng.randint(2000, 2_500_000),
                 "conn_state": rng.choices(["SF", "RSTO", "S0"], [0.9, 0.08, 0.02])[0], "query": ""}]
    return [{"ts": f"{t.timestamp():.6f}", "uid": uid, "src_ip": src, "src_port": rng.randint(49152, 65535),
             "dst_ip": SERVERS["SRV-FILE01"], "dst_port": 445, "proto": "tcp", "service": "smb",
             "duration": f"{rng.uniform(1, 600):.3f}", "orig_bytes": rng.randint(2000, 800000), "resp_bytes": rng.randint(5000, 9_000_000),
             "conn_state": "SF", "query": ""}]


_BROWSER_UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]


def _web(rng: random.Random, t: datetime) -> list[str]:
    ts = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
    r = rng.random()
    if r < 0.85:
        ip = rng.choice(EXTERNAL_SERVICES + [WORKSTATIONS[u][1] for u in USERS[:6]])
        method, path, status = rng.choice([
            ("GET", "/", 200), ("GET", "/login", 200), ("POST", "/login", 302), ("GET", "/dashboard", 200),
            ("GET", "/static/css/app.css", 200), ("GET", "/static/js/app.js", 200), ("GET", "/api/v1/tickets?page=1", 200),
            ("POST", "/api/v1/tickets", 201), ("GET", "/favicon.ico", 200), ("POST", "/login", 401), ("GET", "/logout", 302),
        ])
        size = rng.randint(300, 48000)
        ua = rng.choice(_BROWSER_UA)
        ref = "https://portal.cyberdefense.lab/" if path != "/" else "-"
        return [f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"']
    if r < 0.97:
        ip = rng.choice(CRAWLERS)
        path = rng.choice(["/robots.txt", "/sitemap.xml", "/wp-login.php", "/.env", "/admin/", "/phpmyadmin/", "/old/index.html"])
        status = 200 if path in ("/robots.txt", "/sitemap.xml") else 404
        return [f'{ip} - - [{ts}] "GET {path} HTTP/1.1" {status} {rng.randint(150, 900)} "-" "Mozilla/5.0 (compatible; ExampleBot/2.1)"']
    return [f'{rng.choice(EXTERNAL_SERVICES)} - - [{ts}] "GET /api/v1/reports/export HTTP/1.1" 503 {rng.randint(100, 400)} "-" "{rng.choice(_BROWSER_UA)}"']


def _application(rng: random.Random, t: datetime) -> list[dict]:
    user = rng.choice(USERS)
    ip = WORKSTATIONS[user][1]
    r = rng.random()
    base = {"timestamp": _iso(t), "host": rng.choice(["SRV-APP01", "app-01"])}
    if r < 0.45:
        return [{**base, "level": "INFO", "service": "auth-service", "action": "login", "status": "success", "user": user,
                 "src_ip": ip, "message": f"User {user} authenticated via SSO"}]
    if r < 0.50:
        return [{**base, "level": "WARN", "service": "auth-service", "action": "login", "status": "failure", "user": user,
                 "src_ip": ip, "message": f"Authentication failed for {user}: invalid credentials"}]
    if r < 0.80:
        return [{**base, "level": "INFO", "service": "hr-portal", "action": "view_record", "status": "success", "user": user,
                 "src_ip": ip, "message": f"Employee record viewed (record_id=HR-{rng.randint(1000, 9999)})"}]
    if r < 0.93:
        return [{**base, "level": "INFO", "service": "payments-api", "action": "authorize", "status": "success", "user": user,
                 "src_ip": ip, "message": f"Payment authorization approved (amount={rng.randint(10, 5000)}.00 AZN)"}]
    return [{**base, "level": "ERROR", "service": "payments-api", "action": "authorize", "status": "failure", "user": user,
             "src_ip": ip, "message": "Upstream timeout from card processor after 30000 ms"}]


BUILDERS: dict[LogCategory, Callable[[random.Random, datetime], list]] = {
    LogCategory.WINDOWS: _windows, LogCategory.LINUX_AUTH: _linux, LogCategory.FIREWALL: _firewall,
    LogCategory.NETWORK: _network, LogCategory.WEB: _web, LogCategory.APPLICATION: _application,
}

_EXT = {LogFormat.JSON: "jsonl", LogFormat.CSV: "csv", LogFormat.TEXT: "log"}


def serialize(records: list, fmt: LogFormat, *, json_array: bool = False, columns: list[str] | None = None) -> str:
    if fmt is LogFormat.JSON:
        if json_array:
            return json.dumps(records, indent=2) + "\n"
        return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    if fmt is LogFormat.CSV:
        cols = columns or list(dict.fromkeys(k for r in records for k in r))
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(records)
        return buf.getvalue()
    lines = []
    for r in records:
        if isinstance(r, str):
            lines.append(r)
        else:
            lines.append(" ".join(f'{k}="{v}"' if " " in str(v) else f"{k}={v}" for k, v in r.items()))
    return "\n".join(lines) + "\n"


def generate_records(category: LogCategory, count: int, start: datetime, end: datetime, rng: random.Random) -> list:
    out: list = []
    for t in _timestamps(rng, start, end, count):
        out.extend(BUILDERS[category](rng, t))
        if len(out) >= count:
            break
    return out[:count]


def generate(hours: int, intensity: str, categories: list[LogCategory], *, seed: int | None = None,
             end: datetime | None = None) -> list[GeneratedFile]:
    end = end or datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    # Some builders emit follow-up records up to 15 minutes later (session close,
    # retry after a typo); keep every record at or before `end`.
    end = end - timedelta(minutes=16)
    rng = random.Random(seed)
    files = []
    rate = INTENSITY[intensity]
    for cat in categories:
        count = max(1, int(rate * CATEGORY_SHARE[cat] * hours))
        records = generate_records(cat, count, start, end, rng)
        fmt = DEFAULT_FORMAT[cat]
        content = serialize(records, fmt, columns=_NET_COLUMNS if cat is LogCategory.NETWORK else None)
        files.append(GeneratedFile(cat, fmt, f"lab-generator/{cat.value}.{_EXT[fmt]}", content.encode(), len(records)))
    return files
