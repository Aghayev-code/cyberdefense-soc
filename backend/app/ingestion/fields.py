"""Field alias resolution and safe value coercion shared by all normalizers."""
import ipaddress
import re
import shlex
from typing import Any

from app.core.enums import Severity


def norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


# Normalized field -> accepted source keys (compared after norm_key()).
ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "time", "ts", "timecreated", "eventtime", "datetime", "date", "timegenerated",
                  "receivedtime", "eventtimestamp", "logtime", "starttime"),
    "source_ip": ("srcip", "sourceip", "src", "ipaddress", "clientip", "client", "remoteaddr", "remoteip",
                  "sourceaddress", "srcaddr", "idorigh", "sip", "ip", "rhost", "cip", "callerip"),
    "destination_ip": ("dstip", "destinationip", "dst", "destaddress", "destinationaddress", "dstaddr", "idresph",
                       "dip", "serverip", "destip"),
    "source_port": ("srcport", "sport", "sourceport", "ipport", "idorigp", "spt"),
    "destination_port": ("dstport", "dport", "destinationport", "destport", "idrespp", "dpt"),
    "protocol": ("proto", "protocol", "transport", "ipprotocol"),
    "username": ("targetusername", "username", "user", "usr", "accountname", "login", "remoteuser", "subjectusername",
                 "userid", "principal"),  # not "uid": in Zeek logs it is the connection id
    "hostname": ("computer", "hostname", "host", "computername", "device", "devicename", "server", "servername",
                 "dvc", "node", "devname"),
    "event_code": ("eventid", "eventcode", "eventidentifier", "winlogeventid"),
    "action": ("action", "act", "operation", "activity", "event", "eventaction", "disposition"),
    "status": ("status", "outcome", "result", "keywords", "eventoutcome"),
    "severity": ("severity", "level", "priority", "loglevel", "sev"),
    "message": ("message", "msg", "description", "eventmessage", "summary"),
    "process_name": ("newprocessname", "processname", "process", "image", "exe"),
    "command_line": ("commandline", "cmdline", "processcommandline", "command"),
    "http_method": ("method", "httpmethod", "requestmethod", "csmethod", "verb"),
    "url": ("url", "uri", "uristem", "path", "csuristem", "requesturi", "requesturl"),
    "http_status": ("statuscode", "httpstatus", "scstatus", "responsecode", "httpstatuscode"),
    "user_agent": ("useragent", "httpuseragent", "csuseragent", "ua"),
    "bytes_out": ("bytesout", "bytessent", "sentbytes", "origbytes", "outbytes", "txbytes", "bytestoserver", "sentbyte"),
    "bytes_in": ("bytesin", "bytesreceived", "receivedbytes", "respbytes", "inbytes", "rxbytes", "bytestoclient",
                 "responsebytes", "scbytes", "rcvdbyte"),
}

_LOOKUP = {alias: field for field, aliases in ALIASES.items() for alias in aliases}
EMPTY = {"", "-", "null", "none", "n/a", "na"}


def map_fields(record: dict[str, Any], skip: set[str] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split a record into (normalized-candidate fields, unmapped extras). First alias wins by priority."""
    skip = skip or set()
    mapped: dict[str, tuple[int, str, Any]] = {}
    extra: dict[str, Any] = {}
    for key, value in record.items():
        nk = norm_key(str(key))
        field = _LOOKUP.get(nk)
        if field and field not in skip:
            if is_empty(value):
                continue
            priority = ALIASES[field].index(nk)
            if field not in mapped or priority < mapped[field][0]:
                if field in mapped:
                    # keep the displaced lower-priority alias (e.g. SubjectUserName) as an extra field
                    _, old_key, old_value = mapped[field]
                    extra[old_key] = old_value
                mapped[field] = (priority, str(key), value)
            else:
                extra[str(key)] = value
        else:
            if not is_empty(value):
                extra[str(key)] = value
    return {k: v for k, (_, _, v) in mapped.items()}, extra


def is_empty(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip().lower() in EMPTY)


def clean_str(value: Any, max_len: int, warnings: list[str], name: str) -> str | None:
    if is_empty(value):
        return None
    text = str(value).strip()
    if len(text) > max_len:
        warnings.append(f"{name} truncated to {max_len} characters")
        text = text[:max_len]
    return text


def clean_ip(value: Any, warnings: list[str], name: str) -> str | None:
    if is_empty(value):
        return None
    text = str(value).strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    if text.startswith("::ffff:") and "." in text:
        text = text[7:]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        warnings.append(f"invalid {name} {text[:64]!r} ignored")
        return None


def clean_int(value: Any, warnings: list[str], name: str, lo: int = 0, hi: int | None = None) -> int | None:
    if is_empty(value):
        return None
    try:
        number = int(float(str(value).strip()))
    except ValueError:
        warnings.append(f"invalid {name} {str(value)[:32]!r} ignored")
        return None
    if number < lo or (hi is not None and number > hi):
        warnings.append(f"{name} {number} out of range, ignored")
        return None
    return number


_SEVERITY_WORDS = {
    "informational": Severity.INFORMATIONAL, "information": Severity.INFORMATIONAL, "info": Severity.INFORMATIONAL,
    "notice": Severity.INFORMATIONAL, "debug": Severity.INFORMATIONAL, "trace": Severity.INFORMATIONAL,
    "low": Severity.LOW, "warn": Severity.LOW, "warning": Severity.LOW,
    "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM, "error": Severity.MEDIUM, "err": Severity.MEDIUM,
    "high": Severity.HIGH, "severe": Severity.HIGH,
    "critical": Severity.CRITICAL, "crit": Severity.CRITICAL, "fatal": Severity.CRITICAL,
    "alert": Severity.CRITICAL, "emergency": Severity.CRITICAL, "emerg": Severity.CRITICAL,
}


def parse_severity(value: Any) -> Severity | None:
    if is_empty(value):
        return None
    return _SEVERITY_WORDS.get(str(value).strip().lower())


_KV = re.compile(r'(?P<k>[A-Za-z_][\w.\-]*)=(?P<v>"(?:[^"\\]|\\.)*"|\S*)')


def parse_kv(text: str) -> dict[str, str]:
    """Parse `key=value key2="quoted value"` pairs."""
    out: dict[str, str] = {}
    for m in _KV.finditer(text):
        v = m["v"]
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            try:
                v = shlex.split(v)[0]
            except ValueError:
                v = v[1:-1]
        out[m["k"]] = v
    return out
