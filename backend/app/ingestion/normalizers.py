"""Category-specific normalization into the common event schema.

Every normalizer receives either a dict (JSON/CSV) or a str (plain text line)
and returns the column values for an `Event`. Problems that make a record
unusable raise `RecordRejected`; problems with optional fields become warnings.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from typing import Any

from app.core.enums import EventStatus, LogCategory, Severity
from app.ingestion.fields import (
    clean_int,
    clean_ip,
    clean_str,
    is_empty,
    map_fields,
    norm_key,
    parse_kv,
    parse_severity,
)
from app.ingestion.timeparse import TimestampError, parse_timestamp


class RecordRejected(ValueError):
    pass


@dataclass
class Context:
    default_tz: tzinfo
    default_hostname: str | None
    now: datetime


@dataclass
class Draft:
    """Intermediate representation while normalizing one record."""

    fields: dict[str, Any]
    extra: dict[str, Any]
    warnings: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- helpers

_SYSLOG_HEADER = re.compile(
    r"^(?:<\d{1,3}>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>[\w.\-]+)\s+(?P<prog>[\w\-./()]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

_SUCCESS_WORDS = {"success", "succeeded", "successful", "ok", "allowed", "true", "auditsuccess", "accepted", "0x0", "pass", "passed", "completed"}
_FAILURE_WORDS = {"failure", "failed", "fail", "denied", "error", "false", "auditfailure", "rejected", "blocked", "invalid"}


def status_from(value: Any) -> EventStatus | None:
    if is_empty(value):
        return None
    word = norm_key(str(value))
    if word in _SUCCESS_WORDS:
        return EventStatus.SUCCESS
    if word in _FAILURE_WORDS:
        return EventStatus.FAILURE
    return None


def _combine_date_time(record: dict[str, Any]) -> None:
    """Firewalls often log `date=2026-12-12 time=08:00:01` separately."""
    keys = {norm_key(k): k for k in record}
    if "date" in keys and "time" in keys:
        d, t = str(record[keys["date"]]).strip(), str(record[keys["time"]]).strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d) and re.fullmatch(r"\d{2}:\d{2}:\d{2}(\.\d+)?", t):
            record.pop(keys["date"])
            record[keys["time"]] = f"{d}T{t}"


def _draft(record: dict[str, Any], skip: set[str] | None = None) -> Draft:
    record = dict(record)
    _combine_date_time(record)
    fields, extra = map_fields(record, skip)
    return Draft(fields, extra)


def _timestamp(d: Draft, ctx: Context) -> datetime:
    try:
        return parse_timestamp(d.fields.get("timestamp"), ctx.default_tz, ctx.now)
    except TimestampError as exc:
        raise RecordRejected(str(exc)) from None


def _common(d: Draft, ctx: Context) -> dict[str, Any]:
    w = d.warnings
    f = d.fields
    return {
        "timestamp": _timestamp(d, ctx),
        "source_ip": clean_ip(f.get("source_ip"), w, "source IP"),
        "destination_ip": clean_ip(f.get("destination_ip"), w, "destination IP"),
        "source_port": clean_int(f.get("source_port"), w, "source port", 0, 65535),
        "destination_port": clean_int(f.get("destination_port"), w, "destination port", 0, 65535),
        "protocol": (clean_str(f.get("protocol"), 16, w, "protocol") or "").lower() or None,
        "username": clean_str(f.get("username"), 128, w, "username"),
        "hostname": clean_str(f.get("hostname"), 255, w, "hostname") or ctx.default_hostname,
        "process_name": clean_str(f.get("process_name"), 512, w, "process name"),
        "command_line": clean_str(f.get("command_line"), 8192, w, "command line"),
        "http_method": (clean_str(f.get("http_method"), 16, w, "HTTP method") or "").upper() or None,
        "url": clean_str(f.get("url"), 4096, w, "URL"),
        "http_status": clean_int(f.get("http_status"), w, "HTTP status", 100, 599),
        "user_agent": clean_str(f.get("user_agent"), 512, w, "user agent"),
        "bytes_out": clean_int(f.get("bytes_out"), w, "bytes out"),
        "bytes_in": clean_int(f.get("bytes_in"), w, "bytes in"),
        "event_code": None,
    }


def _finish(d: Draft, values: dict[str, Any], *, event_type: str, action: str, status: EventStatus,
            severity: Severity, message: str, data_source: str) -> dict[str, Any]:
    explicit = parse_severity(d.fields.get("severity"))
    values.update(
        event_type=event_type,
        action=action[:64],
        status=status.value,
        severity=(explicit or severity).value,
        message=message[:2000],
        data_source=data_source[:64],
        extra=_jsonable(d.extra) or None,
        parse_warnings=d.warnings or None,
    )
    return values


def _jsonable(extra: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for k, v in list(extra.items())[:60]:
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[k[:64]] = v if not isinstance(v, str) else v[:1000]
        else:
            out[k[:64]] = str(v)[:1000]
    return out


def _as_dict(data: Any, parse_line) -> dict[str, Any]:
    if isinstance(data, dict):
        return data
    return parse_line(data)


def _syslog_or_kv(line: str) -> dict[str, Any]:
    """`<syslog header> key=value ...` or plain `key=value ...`."""
    m = _SYSLOG_HEADER.match(line)
    rest = m["msg"] if m else line
    record: dict[str, Any] = parse_kv(rest)
    if not record:
        raise RecordRejected("no key=value fields found")
    if m:
        record.setdefault("_syslog_time", m["ts"])
        record.setdefault("_syslog_host", m["host"])
    keys = {norm_key(k) for k in record}
    if m and not keys & {"timestamp", "time", "ts", "timecreated", "eventtime", "datetime", "date"}:
        record["timestamp"] = record.pop("_syslog_time")
    else:
        record.pop("_syslog_time", None)
    if m and not keys & {"computer", "hostname", "host", "devname", "device", "devicename", "dvc"}:
        record["host"] = record.pop("_syslog_host")
    else:
        record.pop("_syslog_host", None)
    return record


# --------------------------------------------------------------------------- Windows

# code -> (event_type, action, default status, severity, description)
WINDOWS_EVENTS: dict[int, tuple[str, str, EventStatus, Severity, str]] = {
    4624: ("authentication", "logon", EventStatus.SUCCESS, Severity.INFORMATIONAL, "An account was successfully logged on"),
    4625: ("authentication", "logon", EventStatus.FAILURE, Severity.LOW, "An account failed to log on"),
    4634: ("authentication", "logoff", EventStatus.SUCCESS, Severity.INFORMATIONAL, "An account was logged off"),
    4647: ("authentication", "logoff", EventStatus.SUCCESS, Severity.INFORMATIONAL, "User initiated logoff"),
    4648: ("authentication", "explicit_credential_logon", EventStatus.SUCCESS, Severity.LOW, "A logon was attempted using explicit credentials"),
    4672: ("privilege_use", "special_privileges_assigned", EventStatus.SUCCESS, Severity.LOW, "Special privileges assigned to new logon"),
    4688: ("process_execution", "process_created", EventStatus.SUCCESS, Severity.INFORMATIONAL, "A new process has been created"),
    4689: ("process_execution", "process_exited", EventStatus.SUCCESS, Severity.INFORMATIONAL, "A process has exited"),
    4697: ("system_change", "service_installed", EventStatus.SUCCESS, Severity.MEDIUM, "A service was installed in the system"),
    4698: ("system_change", "scheduled_task_created", EventStatus.SUCCESS, Severity.MEDIUM, "A scheduled task was created"),
    4719: ("policy_change", "audit_policy_changed", EventStatus.SUCCESS, Severity.HIGH, "System audit policy was changed"),
    4720: ("account_management", "user_account_created", EventStatus.SUCCESS, Severity.MEDIUM, "A user account was created"),
    4722: ("account_management", "user_account_enabled", EventStatus.SUCCESS, Severity.LOW, "A user account was enabled"),
    4723: ("account_management", "password_change_attempt", EventStatus.SUCCESS, Severity.LOW, "An attempt was made to change an account's password"),
    4724: ("account_management", "password_reset", EventStatus.SUCCESS, Severity.LOW, "An attempt was made to reset an account's password"),
    4725: ("account_management", "user_account_disabled", EventStatus.SUCCESS, Severity.LOW, "A user account was disabled"),
    4726: ("account_management", "user_account_deleted", EventStatus.SUCCESS, Severity.MEDIUM, "A user account was deleted"),
    4728: ("account_management", "group_member_added", EventStatus.SUCCESS, Severity.MEDIUM, "A member was added to a security-enabled global group"),
    4732: ("account_management", "group_member_added", EventStatus.SUCCESS, Severity.MEDIUM, "A member was added to a security-enabled local group"),
    4756: ("account_management", "group_member_added", EventStatus.SUCCESS, Severity.MEDIUM, "A member was added to a security-enabled universal group"),
    4740: ("account_management", "account_locked_out", EventStatus.SUCCESS, Severity.MEDIUM, "A user account was locked out"),
    4767: ("account_management", "account_unlocked", EventStatus.SUCCESS, Severity.LOW, "A user account was unlocked"),
    4771: ("authentication", "kerberos_preauth_failed", EventStatus.FAILURE, Severity.LOW, "Kerberos pre-authentication failed"),
    4776: ("authentication", "credential_validation", EventStatus.UNKNOWN, Severity.INFORMATIONAL, "The computer attempted to validate the credentials for an account"),
    1102: ("policy_change", "audit_log_cleared", EventStatus.SUCCESS, Severity.HIGH, "The audit log was cleared"),
    4104: ("process_execution", "powershell_script_block", EventStatus.SUCCESS, Severity.INFORMATIONAL, "PowerShell script block logged"),
    7045: ("system_change", "service_installed", EventStatus.SUCCESS, Severity.MEDIUM, "A new service was installed in the system"),
    5156: ("network_connection", "connection_allowed", EventStatus.SUCCESS, Severity.INFORMATIONAL, "The Windows Filtering Platform permitted a connection"),
    5157: ("network_connection", "connection_blocked", EventStatus.FAILURE, Severity.LOW, "The Windows Filtering Platform blocked a connection"),
}

LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
               "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive"}


def normalize_windows(data: Any, ctx: Context) -> dict[str, Any]:
    record = _as_dict(data, _syslog_or_kv)
    d = _draft(record, skip={"severity"})
    # Only an explicit "severity" key overrides; Windows "Level" is not a SOC severity.
    for k, v in record.items():
        if norm_key(k) == "severity":
            d.fields["severity"] = v
    code = clean_int(d.fields.get("event_code"), d.warnings, "EventID", 0, 65535)
    if code is None:
        raise RecordRejected("missing or invalid Windows EventID")
    values = _common(d, ctx)
    values["event_code"] = str(code)
    event_type, action, status, severity, description = WINDOWS_EVENTS.get(
        code, ("windows_event", f"event_{code}", EventStatus.UNKNOWN, Severity.INFORMATIONAL, f"Windows event {code}")
    )
    explicit_status = status_from(d.fields.get("status"))
    if code == 4776 and not explicit_status:
        st = str(d.extra.get("Status", "")).lower()
        explicit_status = EventStatus.SUCCESS if st in ("0x0", "0") else (EventStatus.FAILURE if st else None)
    status = explicit_status or status
    if code in (4728, 4732, 4756):
        # For group membership events TargetUserName is the *group*; the acting
        # account is SubjectUserName and the added member is MemberName/MemberSid.
        if values["username"]:
            d.extra["GroupName"] = values["username"]
        actor = next((d.extra[k] for k in d.extra if norm_key(k) == "subjectusername"), None)
        values["username"] = clean_str(actor, 128, d.warnings, "username")

    details = []
    if values["username"]:
        details.append(f"account={values['username']}")
    lt = d.extra.get("LogonType")
    if lt is not None:
        details.append(f"logon_type={lt} ({LOGON_TYPES.get(str(lt), 'unknown')})")
    if values["source_ip"]:
        details.append(f"source={values['source_ip']}")
    if values["process_name"]:
        details.append(f"process={values['process_name']}")
    channel = str(d.extra.pop("Channel", "") or ("Microsoft-Windows-PowerShell/Operational" if code == 4104 else "Security"))
    message = description + (f" ({', '.join(details)})" if details else "")
    if code not in WINDOWS_EVENTS and not is_empty(d.fields.get("message")):
        message = str(d.fields["message"])
    return _finish(d, values, event_type=event_type, action=action, status=status, severity=severity,
                   message=message, data_source=f"WinEventLog:{channel}")


# --------------------------------------------------------------------------- Linux auth

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
LINUX_PATTERNS: list[tuple[re.Pattern[str], str, str, EventStatus, Severity]] = [
    (re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) from " + _IP + r" port (?P<port>\d+)"),
     "authentication", "ssh_login", EventStatus.FAILURE, Severity.LOW),
    (re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP + r" port (?P<port>\d+)"),
     "authentication", "ssh_login", EventStatus.SUCCESS, Severity.INFORMATIONAL),
    (re.compile(r"^Invalid user (?P<user>\S*) from " + _IP + r"(?: port (?P<port>\d+))?"),
     "authentication", "ssh_invalid_user", EventStatus.FAILURE, Severity.LOW),
    (re.compile(r"^pam_unix\((?P<svc>[^:]+):auth\): authentication failure;.*?(?:rhost=(?P<ip>\S*))?\s*(?:user=(?P<user>\S+))?\s*$"),
     "authentication", "pam_auth_failure", EventStatus.FAILURE, Severity.LOW),
    (re.compile(r"^\s*(?P<user>\S+) : (?P<count>\d+) incorrect password attempts? ;.*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$"),
     "privilege_use", "sudo_auth_failure", EventStatus.FAILURE, Severity.MEDIUM),
    (re.compile(r"^\s*(?P<user>\S+) : (?:TTY=\S+ ; )?PWD=\S+ ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$"),
     "privilege_use", "sudo_command", EventStatus.SUCCESS, Severity.LOW),
    (re.compile(r"^pam_unix\((?P<svc>[^:]+):session\): session opened for user (?P<user>[^\s(]+)"),
     "authentication", "session_opened", EventStatus.SUCCESS, Severity.INFORMATIONAL),
    (re.compile(r"^pam_unix\((?P<svc>[^:]+):session\): session closed for user (?P<user>[^\s(]+)"),
     "authentication", "session_closed", EventStatus.SUCCESS, Severity.INFORMATIONAL),
    (re.compile(r"^new user: name=(?P<user>[^,\s]+)"),
     "account_management", "user_account_created", EventStatus.SUCCESS, Severity.MEDIUM),
    (re.compile(r"^delete user '(?P<user>[^']+)'"),
     "account_management", "user_account_deleted", EventStatus.SUCCESS, Severity.MEDIUM),
    (re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
     "account_management", "group_member_added", EventStatus.SUCCESS, Severity.MEDIUM),
    (re.compile(r"Consecutive login failures for user (?P<user>\S+) account temporarily locked"),
     "account_management", "account_locked_out", EventStatus.SUCCESS, Severity.MEDIUM),
    (re.compile(r"^Disconnected from (?:invalid user |authenticating user |user )?(?P<user>\S+)? ?" + _IP + r" port (?P<port>\d+)"),
     "authentication", "connection_closed", EventStatus.SUCCESS, Severity.INFORMATIONAL),
]


def _parse_syslog_line(line: str) -> dict[str, Any]:
    m = _SYSLOG_HEADER.match(line)
    if not m:
        raise RecordRejected("line does not match the syslog format '<timestamp> <host> <program>[pid]: <message>'")
    return {"timestamp": m["ts"], "host": m["host"], "program": m["prog"], "pid": m["pid"], "message": m["msg"]}


def normalize_linux_auth(data: Any, ctx: Context) -> dict[str, Any]:
    record = _as_dict(data, _parse_syslog_line)
    d = _draft(record)
    values = _common(d, ctx)
    message = str(d.fields.get("message") or "").strip()
    if not message:
        raise RecordRejected("missing log message")
    program = str(d.extra.pop("program", "") or d.extra.pop("Program", "") or d.extra.pop("app", "") or "")
    program = program.split("/")[-1] or "unknown"
    event_type, action, status, severity = "linux_auth", "other", EventStatus.UNKNOWN, Severity.INFORMATIONAL
    for pattern, et, ac, st, sev in LINUX_PATTERNS:
        m = pattern.search(message)
        if not m:
            continue
        event_type, action, status, severity = et, ac, st, sev
        g = m.groupdict()
        if g.get("user"):
            values["username"] = clean_str(g["user"], 128, d.warnings, "username")
        if g.get("ip"):
            values["source_ip"] = clean_ip(g["ip"], d.warnings, "source IP")
        if g.get("port"):
            values["source_port"] = clean_int(g["port"], d.warnings, "source port", 0, 65535)
        if g.get("invalid"):
            d.extra["invalid_user"] = True
        if g.get("method"):
            d.extra["auth_method"] = g["method"]
        if g.get("cmd"):
            values["command_line"] = clean_str(g["cmd"], 8192, d.warnings, "command line")
            values["process_name"] = "sudo"
        if g.get("target"):
            d.extra["run_as_user"] = g["target"]
        if g.get("group"):
            d.extra["group"] = g["group"]
        if g.get("count"):
            d.extra["failed_attempts"] = int(g["count"])
        break
    if program == "sshd":
        values["destination_port"] = values["destination_port"] or 22
        values["protocol"] = values["protocol"] or "tcp"
    d.extra["program"] = program
    return _finish(d, values, event_type=event_type, action=action, status=status, severity=severity,
                   message=message, data_source=f"linux:auth:{program}")


# --------------------------------------------------------------------------- Firewall

_ALLOW = {"allow", "allowed", "accept", "accepted", "permit", "permitted", "pass", "passed", "close", "built"}
_DENY = {"deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected", "reset", "resetboth", "resetclient", "resetserver", "teardown-deny"}


def normalize_firewall(data: Any, ctx: Context) -> dict[str, Any]:
    record = _as_dict(data, _syslog_or_kv)
    d = _draft(record)
    values = _common(d, ctx)
    raw_action = d.fields.get("action")
    if is_empty(raw_action):
        raise RecordRejected("missing firewall action (allow/deny)")
    word = norm_key(str(raw_action))
    if word in _ALLOW:
        action, status, severity = "allow", EventStatus.SUCCESS, Severity.INFORMATIONAL
    elif word in _DENY:
        action, status, severity = "deny", EventStatus.FAILURE, Severity.LOW
    else:
        action, status, severity = word or "unknown", EventStatus.UNKNOWN, Severity.INFORMATIONAL
        d.warnings.append(f"unrecognised firewall action {str(raw_action)[:32]!r}")
    if not values["source_ip"] and not values["destination_ip"]:
        raise RecordRejected("firewall record has neither a valid source nor destination IP")
    proto = (values["protocol"] or "ip").upper()
    src = f"{values['source_ip'] or '?'}" + (f":{values['source_port']}" if values["source_port"] is not None else "")
    dst = f"{values['destination_ip'] or '?'}" + (f":{values['destination_port']}" if values["destination_port"] is not None else "")
    rule = d.extra.get("rule") or d.extra.get("policy") or d.extra.get("policyid") or d.extra.get("rule_name")
    message = f"{action.upper()} {proto} {src} -> {dst}" + (f" (rule {rule})" if rule else "")
    return _finish(d, values, event_type="firewall", action=action, status=status, severity=severity,
                   message=message, data_source="firewall")


# --------------------------------------------------------------------------- Network flows

_CONN_OK = {"sf", "s1", "s2", "s3", "rsto", "rstr", "established", "success", "completed", "closed", "ok"}
_CONN_FAIL = {"s0", "rej", "rstos0", "rstrh", "sh", "shr", "oth", "failed", "timeout", "refused"}


def normalize_network(data: Any, ctx: Context) -> dict[str, Any]:
    record = _as_dict(data, _syslog_or_kv)
    d = _draft(record)
    values = _common(d, ctx)
    if not values["source_ip"] or not values["destination_ip"]:
        raise RecordRejected("network record requires valid source and destination IPs")
    state = None
    for key in ("conn_state", "connstate", "state", "flow_state"):
        for k in list(d.extra):
            if norm_key(k) == norm_key(key):
                state = str(d.extra[k]).lower()
    if state is None and not is_empty(d.fields.get("status")):
        state = str(d.fields["status"]).lower()
    status = (EventStatus.SUCCESS if state in _CONN_OK else EventStatus.FAILURE if state in _CONN_FAIL
              else status_from(state) or EventStatus.UNKNOWN)
    query = next((d.extra[k] for k in d.extra if norm_key(k) in ("query", "dnsquery", "qname")), None)
    if query:
        event_type, action = "dns", "dns_query"
    else:
        event_type, action = "network_connection", str(d.fields.get("action") or "connection").lower()
    proto = (values["protocol"] or "ip").upper()
    message = (f"{proto} {values['source_ip']}:{values['source_port'] if values['source_port'] is not None else '?'}"
               f" -> {values['destination_ip']}:{values['destination_port'] if values['destination_port'] is not None else '?'}")
    if query:
        message += f" DNS query {query}"
    if values["bytes_out"] is not None or values["bytes_in"] is not None:
        message += f", sent {values['bytes_out'] or 0} B, received {values['bytes_in'] or 0} B"
    return _finish(d, values, event_type=event_type, action=action, status=status,
                   severity=Severity.INFORMATIONAL, message=message, data_source="network:flow")


# --------------------------------------------------------------------------- Web server

_CLF = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)


def _parse_clf(line: str) -> dict[str, Any]:
    m = _CLF.match(line)
    if not m:
        raise RecordRejected("line does not match the Common/Combined Log Format")
    out: dict[str, Any] = {"client_ip": m["ip"], "user": m["user"], "timestamp": m["ts"],
                           "status_code": m["status"], "response_bytes": m["bytes"]}
    parts = m["request"].split()
    if len(parts) >= 2 and re.fullmatch(r"[A-Z]{3,10}", parts[0]):
        out["method"], out["url"] = parts[0], parts[1]
        if len(parts) >= 3:
            out["http_version"] = parts[2]
    else:
        out["_unparsed_request"] = m["request"][:500]
    if m["referer"] not in (None, "-"):
        out["referer"] = m["referer"]
    if m["ua"] not in (None, "-"):
        out["user_agent"] = m["ua"]
    return out


def normalize_web(data: Any, ctx: Context) -> dict[str, Any]:
    record = _as_dict(data, _parse_clf)
    d = _draft(record)
    if d.fields.get("http_status") is None and not is_empty(d.fields.get("status")):
        if re.fullmatch(r"\d{3}", str(d.fields["status"]).strip()):
            d.fields["http_status"] = d.fields.pop("status")
    values = _common(d, ctx)
    unparsed = d.extra.pop("_unparsed_request", None)
    if unparsed is not None:
        d.extra["raw_request"] = unparsed
        d.warnings.append("HTTP request line could not be parsed into method and URL")
    if values["http_method"] is None and values["url"] is None and unparsed is None:
        raise RecordRejected("web record requires an HTTP method or URL")
    code = values["http_status"]
    status = EventStatus.UNKNOWN if code is None else (EventStatus.SUCCESS if code < 400 else EventStatus.FAILURE)
    severity = Severity.LOW if code is not None and code >= 500 else Severity.INFORMATIONAL
    message = f"{values['http_method'] or '?'} {values['url'] or (unparsed or '?')[:200]} -> {code if code is not None else '?'}"
    return _finish(d, values, event_type="web_request", action="http_request", status=status, severity=severity,
                   message=message, data_source="web:access")


# --------------------------------------------------------------------------- Application

_APP_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|FATAL|CRITICAL)\s+"
    r"(?:\[(?P<app>[^\]]+)\]\s+)?(?P<msg>.*)$",
    re.IGNORECASE,
)


def _parse_app_line(line: str) -> dict[str, Any]:
    m = _APP_LINE.match(line)
    if m:
        out: dict[str, Any] = {"timestamp": m["ts"], "level": m["level"], "message": m["msg"]}
        if m["app"]:
            out["service"] = m["app"]
        for k, v in parse_kv(m["msg"]).items():
            out.setdefault(k, v)
        return out
    kv = parse_kv(line)
    if kv:
        return kv
    raise RecordRejected("line does not match '<ISO timestamp> <LEVEL> [service] message' or key=value format")


def normalize_application(data: Any, ctx: Context) -> dict[str, Any]:
    record = _as_dict(data, _parse_app_line)
    d = _draft(record)
    values = _common(d, ctx)
    message = str(d.fields.get("message") or "").strip()
    if not message:
        raise RecordRejected("missing log message")
    service = next((str(d.extra[k]) for k in d.extra if norm_key(k) in ("service", "app", "application", "logger", "component")), "app")
    status = status_from(d.fields.get("status")) or EventStatus.UNKNOWN
    action = str(d.fields.get("action") or "log_entry").strip().lower().replace(" ", "_")
    return _finish(d, values, event_type="application", action=action, status=status,
                   severity=Severity.INFORMATIONAL, message=message, data_source=f"app:{service[:56]}")


NORMALIZERS = {
    LogCategory.WINDOWS: normalize_windows,
    LogCategory.LINUX_AUTH: normalize_linux_auth,
    LogCategory.FIREWALL: normalize_firewall,
    LogCategory.NETWORK: normalize_network,
    LogCategory.WEB: normalize_web,
    LogCategory.APPLICATION: normalize_application,
}
