"""Unit tests for timestamp parsing, file readers and category normalizers."""
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from app.core.enums import LogFormat
from app.ingestion.normalizers import (
    Context,
    RecordRejected,
    normalize_application,
    normalize_firewall,
    normalize_linux_auth,
    normalize_network,
    normalize_web,
    normalize_windows,
)
from app.ingestion.readers import FileValidationError, decode, detect_format, read_records
from app.ingestion.timeparse import TimestampError, parse_timestamp

UTC = timezone.utc
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
CTX = Context(ZoneInfo("UTC"), None, NOW)


@pytest.mark.parametrize("value,expected", [
    ("2026-12-11T08:00:01Z", datetime(2026, 12, 11, 8, 0, 1, tzinfo=UTC)),
    ("2026-12-11T08:00:01.1234567Z", datetime(2026, 12, 11, 8, 0, 1, 123456, tzinfo=UTC)),
    ("2026-12-11T12:00:00+04:00", datetime(2026, 12, 11, 8, 0, tzinfo=UTC)),
    ("2026-12-11 08:00:00,250", datetime(2026, 12, 11, 8, 0, 0, 250000, tzinfo=UTC)),
    ("11/Dec/2026:10:00:00 +0200", datetime(2026, 12, 11, 8, 0, tzinfo=UTC)),
    ("Dec 11 08:00:00", datetime(2026, 12, 11, 8, 0, tzinfo=UTC)),
    (1765440000, datetime(2025, 12, 11, 8, 0, tzinfo=UTC)),
    ("1765440000000", datetime(2025, 12, 11, 8, 0, tzinfo=UTC)),
])
def test_timestamp_formats(value, expected):
    assert parse_timestamp(value, UTC, NOW) == expected


def test_syslog_year_rollover():
    now = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
    assert parse_timestamp("Dec 31 23:59:00", UTC, now).year == 2026


def test_naive_timestamp_uses_default_timezone():
    assert parse_timestamp("2026-12-11 12:00:00", ZoneInfo("Asia/Baku"), NOW) == datetime(2026, 12, 11, 8, 0, tzinfo=UTC)


@pytest.mark.parametrize("value", [None, "", "-", "yesterday", "09/12/2026 25:61", "1880-01-01T00:00:00Z", "2030-01-01T00:00:00Z"])
def test_invalid_timestamps(value):
    with pytest.raises(TimestampError):
        parse_timestamp(value, UTC, NOW)


# ---------------------------------------------------------------- readers

def test_decode_rejects_binary_empty_and_non_utf8():
    for bad in (b"", b"   \n", b"MZ\x90\x00\x03", b"\xff\xfe\xfa caf\xe9"):
        with pytest.raises(FileValidationError):
            decode(bad)
    assert decode("\ufeffhello".encode()) == "hello"


def test_detect_format():
    assert detect_format("a.json", "[]") is LogFormat.JSON
    assert detect_format("a.ndjson", "{}") is LogFormat.JSON
    assert detect_format("a.csv", "a,b") is LogFormat.CSV
    assert detect_format("auth.log", "Dec 1 ...") is LogFormat.TEXT
    assert detect_format("events.txt", '{"a":1}') is LogFormat.JSON
    with pytest.raises(FileValidationError):
        detect_format("malware.exe", "x")


def test_json_array_wrapper_and_lines():
    recs = list(read_records('[{"a": 1}, 5, {"b": 2}]', LogFormat.JSON))
    assert [r.number for r in recs] == [1, 2, 3] and recs[1].error
    recs = list(read_records('{"events": [{"a": 1}, {"a": 2}]}', LogFormat.JSON))
    assert len(recs) == 2 and all(r.error is None for r in recs)
    recs = list(read_records('{"a": 1}\n{broken\n\n{"a": 3}\n', LogFormat.JSON))
    assert [(r.number, r.error is None) for r in recs] == [(1, True), (2, False), (4, True)]
    assert recs[0].raw == '{"a": 1}'  # raw line preserved verbatim
    with pytest.raises(FileValidationError):
        list(read_records('[{"a": 1}', LogFormat.JSON))


def test_csv_reader():
    text = 'ts,src,msg\n2026-12-11T00:00:00Z,10.0.0.1,"hello, world"\nonly,two\n'
    recs = list(read_records(text, LogFormat.CSV))
    assert recs[0].data == {"ts": "2026-12-11T00:00:00Z", "src": "10.0.0.1", "msg": "hello, world"}
    assert recs[0].raw == '2026-12-11T00:00:00Z,10.0.0.1,"hello, world"' and recs[0].number == 2
    assert recs[1].error == "expected 3 columns, found 2"
    with pytest.raises(FileValidationError):
        list(read_records("single\nvalue\n", LogFormat.CSV))


def test_text_reader_skips_blank_and_comment_lines():
    recs = list(read_records("# header\n\nline one\nline two\n", LogFormat.TEXT))
    assert [(r.number, r.data) for r in recs] == [(3, "line one"), (4, "line two")]


# ---------------------------------------------------------------- normalizers

def test_windows_failed_logon():
    v = normalize_windows({"EventID": 4625, "TimeCreated": "2026-12-11T08:00:00Z", "Computer": "SRV-DC01",
                           "TargetUserName": "j.smith", "IpAddress": "10.20.1.15", "LogonType": "3",
                           "Keywords": "Audit Failure", "Level": "0"}, CTX)
    assert (v["event_type"], v["action"], v["status"], v["severity"], v["event_code"]) == \
        ("authentication", "logon", "failure", "low", "4625")
    assert v["username"] == "j.smith" and v["source_ip"] == "10.20.1.15" and v["hostname"] == "SRV-DC01"
    assert "Network" in v["message"] and v["data_source"] == "WinEventLog:Security"


def test_windows_group_membership_uses_subject_as_actor():
    v = normalize_windows({"EventID": 4732, "TimeCreated": "2026-12-11T08:00:00Z", "TargetUserName": "Administrators",
                           "SubjectUserName": "it.admin", "MemberName": "CN=temp"}, CTX)
    assert v["username"] == "it.admin" and v["extra"]["GroupName"] == "Administrators"


@pytest.mark.parametrize("order", ["subject_first", "target_first"])
def test_displaced_alias_is_kept_in_extra(order):
    """Regression: when two aliases map to one field, the lower-priority value must not be lost."""
    pairs = [("SubjectUserName", "it.admin"), ("TargetUserName", "temp.contractor")]
    if order == "target_first":
        pairs.reverse()
    record = {"EventID": 4720, "TimeCreated": "2026-12-11T08:00:00Z", **dict(pairs)}
    v = normalize_windows(record, CTX)
    assert v["username"] == "temp.contractor"
    assert v["extra"]["SubjectUserName"] == "it.admin" and "TargetUserName" not in v["extra"]
    # group events still resolve the actor whichever order the keys arrive in
    g = normalize_windows({**record, "EventID": 4732}, CTX)
    assert g["username"] == "it.admin" and g["extra"]["GroupName"] == "temp.contractor"


def test_windows_text_kv_and_missing_fields():
    v = normalize_windows('TimeCreated=2026-12-11T08:00:00Z EventID=4688 Computer=WS-014 SubjectUserName=a.k '
                          'NewProcessName=C:\\Windows\\System32\\cmd.exe CommandLine="cmd.exe /c whoami"', CTX)
    assert v["command_line"] == "cmd.exe /c whoami" and v["event_type"] == "process_execution"
    assert v["source_ip"] is None  # missing optional field handled
    with pytest.raises(RecordRejected, match="EventID"):
        normalize_windows({"TimeCreated": "2026-12-11T08:00:00Z"}, CTX)
    unknown = normalize_windows({"EventID": 9999, "TimeCreated": "2026-12-11T08:00:00Z"}, CTX)
    assert unknown["event_type"] == "windows_event" and unknown["status"] == "unknown"


def test_invalid_optional_field_becomes_warning_not_rejection():
    v = normalize_windows({"EventID": 4624, "TimeCreated": "2026-12-11T08:00:00Z", "IpAddress": "10.20.1.300",
                           "IpPort": "99999"}, CTX)
    assert v["source_ip"] is None and v["source_port"] is None
    assert any("source IP" in w for w in v["parse_warnings"]) and any("port" in w for w in v["parse_warnings"])


@pytest.mark.parametrize("line,action,status,user,ip", [
    ("Dec 11 03:14:07 bastion-01 sshd[22]: Failed password for invalid user admin from 203.0.113.45 port 52211 ssh2",
     "ssh_login", "failure", "admin", "203.0.113.45"),
    ("2026-12-11T09:00:00+00:00 web-01 sshd[22]: Accepted publickey for deploy from 10.20.2.5 port 40022 ssh2: ED25519 SHA256:x",
     "ssh_login", "success", "deploy", "10.20.2.5"),
    ("2026-12-11T09:01:02+00:00 web-01 sudo[33]:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/id",
     "sudo_command", "success", "deploy", None),
    ("2026-12-11T09:01:02+00:00 app-01 sudo[33]:   bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/bash",
     "sudo_auth_failure", "failure", "bob", None),
    ("2026-12-11T09:01:02+00:00 app-01 useradd[9]: new user: name=backdoor, UID=1050, GID=1050",
     "user_account_created", "success", "backdoor", None),
    ("2026-12-11T09:01:02+00:00 app-01 systemd-logind[1]: New session 5 of user x.",
     "other", "unknown", None, None),
])
def test_linux_auth_patterns(line, action, status, user, ip):
    v = normalize_linux_auth(line, CTX)
    assert (v["action"], v["status"], v["username"], v["source_ip"]) == (action, status, user, ip)


def test_linux_json_record_and_rejection():
    v = normalize_linux_auth({"timestamp": "2026-12-11T09:00:00Z", "host": "web-01", "program": "sshd",
                              "message": "Invalid user oracle from 203.0.113.7 port 4000"}, CTX)
    assert v["action"] == "ssh_invalid_user" and v["destination_port"] == 22
    with pytest.raises(RecordRejected):
        normalize_linux_auth("kernel: usb device", CTX)


def test_firewall_kv_csv_and_rejections():
    v = normalize_firewall("date=2026-12-11 time=10:00:01 devname=FW-EDGE01 action=deny srcip=198.51.100.7 srcport=4433 "
                           "dstip=10.20.0.10 dstport=3389 proto=tcp policyid=12", CTX)
    assert (v["action"], v["status"], v["severity"], v["hostname"], v["destination_port"]) == ("deny", "failure", "low", "FW-EDGE01", 3389)
    assert v["timestamp"] == datetime(2026, 12, 11, 10, 0, 1, tzinfo=UTC)
    v = normalize_firewall({"timestamp": "2026-12-11T10:00:00Z", "action": "ACCEPT", "src_ip": "10.20.1.5", "dst_ip": "192.0.2.80",
                            "sentbyte": "100", "rcvdbyte": "2000"}, CTX)
    assert v["action"] == "allow" and v["bytes_out"] == 100 and v["bytes_in"] == 2000
    with pytest.raises(RecordRejected, match="action"):
        normalize_firewall({"timestamp": "2026-12-11T10:00:00Z", "src_ip": "10.0.0.1"}, CTX)
    with pytest.raises(RecordRejected):
        normalize_firewall({"timestamp": "2026-12-11T10:00:00Z", "action": "deny"}, CTX)


def test_network_flow_and_dns():
    v = normalize_network({"ts": "1765440000.5", "src_ip": "10.20.1.15", "src_port": "51000", "dst_ip": "192.0.2.80",
                           "dst_port": "443", "proto": "tcp", "orig_bytes": "1200", "resp_bytes": "53000", "conn_state": "S0"}, CTX)
    assert v["status"] == "failure" and v["bytes_out"] == 1200 and v["bytes_in"] == 53000 and v["protocol"] == "tcp"
    v = normalize_network({"ts": "2026-12-11T00:00:00Z", "src_ip": "10.20.1.15", "dst_ip": "10.20.0.10", "query": "x.example.com",
                           "conn_state": "SF"}, CTX)
    assert v["event_type"] == "dns" and v["status"] == "success"
    with pytest.raises(RecordRejected):
        normalize_network({"ts": "2026-12-11T00:00:00Z", "src_ip": "999.1.1.1", "dst_ip": "10.0.0.1"}, CTX)


def test_web_combined_log():
    v = normalize_web('203.0.113.9 - alice [11/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 512 "-" "curl/8.0"', CTX)
    assert (v["http_method"], v["url"], v["http_status"], v["status"], v["username"], v["user_agent"], v["bytes_in"]) == \
        ("POST", "/login", 401, "failure", "alice", "curl/8.0", 512)
    v = normalize_web('203.0.113.9 - - [11/Dec/2026:10:00:00 +0000] "GET /api HTTP/1.1" 503 0', CTX)
    assert v["severity"] == "low"
    garbage = normalize_web('203.0.113.9 - - [11/Dec/2026:10:00:00 +0000] "\\x16\\x03" 400 0 "-" "-"', CTX)
    assert garbage["url"] is None and garbage["parse_warnings"]
    with pytest.raises(RecordRejected):
        normalize_web("not a web log", CTX)
    hosted = normalize_web('10.0.0.1 - - [11/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
                           Context(ZoneInfo("UTC"), "WEB-01", NOW))
    assert hosted["hostname"] == "WEB-01"


def test_application_logs():
    v = normalize_application("2026-12-11 10:00:00,123 ERROR [payments-api] Payment failed user=c.lee ip=10.20.1.40 status=failed", CTX)
    assert (v["severity"], v["status"], v["username"], v["source_ip"], v["data_source"]) == \
        ("medium", "failure", "c.lee", "10.20.1.40", "app:payments-api")
    v = normalize_application({"timestamp": "2026-12-11T10:00:00Z", "level": "CRITICAL", "service": "auth", "message": "x"}, CTX)
    assert v["severity"] == "critical"
    with pytest.raises(RecordRejected):
        normalize_application({"timestamp": "2026-12-11T10:00:00Z", "level": "INFO"}, CTX)
