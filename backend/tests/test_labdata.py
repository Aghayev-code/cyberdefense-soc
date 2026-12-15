"""The shared CDS Lab Corp story is synthetic, safe and internally consistent."""
import hashlib
import ipaddress
import re
from datetime import datetime

from app.training.labdata import cds_corp as cds

DOC_NETS = [ipaddress.ip_network(n) for n in ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24")]


def _all_text() -> str:
    return repr((cds.PEOPLE, cds.HOSTS, cds.STORY, cds.IOCS, cds.ATTACHMENT, cds.PAYLOAD, cds.CRON_LINE, cds.DOWNLOAD_URL))


def test_addresses_and_domains_are_private_or_documentation_only():
    for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", _all_text())):
        a = ipaddress.ip_address(ip)
        assert a.is_private or any(a in n for n in DOC_NETS), ip
    for h in cds.HOSTS:
        assert ipaddress.ip_address(h.ip) in ipaddress.ip_network("10.20.0.0/16"), h
    # every hostname-like token is a .example domain: none ends in a real public suffix
    real = ("com", "net", "org", "io", "ru", "az", "info", "xyz", "biz", "co", "me", "top", "cn", "de", "uk", "us")
    for dom in set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", _all_text().lower())):
        assert dom.rsplit(".", 1)[-1] not in real, dom
    for x in (cds.SENDER, cds.C2_DOMAIN, cds.LOOKALIKE_DOMAIN, cds.MAIL_DOMAIN, cds.DOWNLOAD_URL.split("/")[2]):
        assert x.endswith(".example"), x


def test_story_is_ordered_and_refers_to_known_hosts():
    times = [datetime.fromisoformat(e.time.replace("Z", "+00:00")) for e in cds.STORY]
    assert times == sorted(times)
    names = {h.name for h in cds.HOSTS} | {"SIEM"}
    assert all(e.host in names for e in cds.STORY)
    assert {e.track for e in cds.STORY} == {"phishing", "windows", "malware", "linux", "siem"}
    assert all(p.host in names for p in cds.PEOPLE)
    assert cds.host("WS-FIN-07").ip == cds.SSH_SOURCE_INTERNAL


def test_sample_hashes_are_from_harmless_markers_and_consistent():
    for item in (cds.ATTACHMENT, cds.PAYLOAD):
        assert len(item["md5"]) == 32 and len(item["sha1"]) == 40 and len(item["sha256"]) == 64
    assert cds.PAYLOAD["sha256"] == hashlib.sha256(cds._SAMPLE_MARKER).hexdigest()
    assert b"not a program" in cds._SAMPLE_MARKER
    assert ("sha256", cds.PAYLOAD["sha256"]) in cds.IOCS


def test_joint_cases_cover_the_five_tracks():
    assert [c[0] for c in cds.JOINT_CASES] == ["joint-a", "joint-b", "joint-c"]
    assert set(cds.JOINT_CASES[2][2]) == {"windows", "linux", "siem", "phishing", "malware"}
