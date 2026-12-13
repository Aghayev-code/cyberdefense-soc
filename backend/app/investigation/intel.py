"""Threat intelligence: a small fictional lab feed plus lookup with internal sightings.

All indicators use documentation address ranges (RFC 5737) and `.example` domains; hashes are
digests of harmless marker strings. Nothing here refers to real infrastructure or real malware.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.time import utcnow
from app.models import Event, ThreatIndicator


def _h(marker: str) -> str:
    return hashlib.sha256(marker.encode()).hexdigest()


# Fictional sample hashes used by training scenarios (digests of harmless marker strings).
SAMPLE_HASHES = {
    "invoice_dec2026.docm": _h("cds-lab-marker:invoice_dec2026.docm"),
    "update_helper.exe": _h("cds-lab-marker:update_helper.exe"),
    "7z2409-x64.exe": _h("cds-lab-marker:7z2409-x64.exe"),
}

SEED: tuple[dict[str, Any], ...] = (
    {"indicator_type": "ip", "value": "203.0.113.66", "verdict": "malicious", "confidence": "high", "source": "CDS Lab Threat Feed",
     "description": "Command-and-control server for a macro-based downloader campaign. Listens on TCP 8443.",
     "tags": ["c2", "macro-campaign"], "techniques": ["T1071", "T1571", "T1059.001"]},
    {"indicator_type": "ip", "value": "203.0.113.133", "verdict": "malicious", "confidence": "high", "source": "CDS Lab Threat Feed",
     "description": "Beaconing C2 endpoint observed on TCP 4444 with five-minute check-ins.", "tags": ["c2", "beacon"],
     "techniques": ["T1071", "T1571"]},
    {"indicator_type": "ip", "value": "198.51.100.200", "verdict": "suspicious", "confidence": "medium", "source": "CDS Lab Threat Feed",
     "description": "Rented virtual server offering anonymous file upload. No business relationship with CYBERDEFENSE.",
     "tags": ["file-sharing", "vps"], "techniques": ["T1041", "T1048"]},
    {"indicator_type": "ip", "value": "198.51.100.21", "verdict": "benign", "confidence": "high", "source": "CDS Vendor Register",
     "description": "offsite.backup-provider.example: contracted off-site backup provider (contract BK-2025-07). Receives the nightly OFFSITE-NIGHTLY replication from SRV-FILE01.",
     "tags": ["approved-vendor", "backup"], "techniques": []},
    {"indicator_type": "domain", "value": "offsite.backup-provider.example", "verdict": "benign", "confidence": "high", "source": "CDS Vendor Register",
     "description": "Contracted off-site backup provider (198.51.100.21).", "tags": ["approved-vendor", "backup"], "techniques": []},
    {"indicator_type": "ip", "value": "198.51.100.77", "verdict": "malicious", "confidence": "medium", "source": "CDS Lab Threat Feed",
     "description": "Remote access tool controller contacted by the fake 'update_helper.exe' updater over HTTPS.",
     "tags": ["rat", "c2"], "techniques": ["T1071", "T1204.002"]},
    {"indicator_type": "ip", "value": "198.51.100.53", "verdict": "benign", "confidence": "high", "source": "CDS Vendor Register",
     "description": "Upstream DNS resolver used by the organization.", "tags": ["infrastructure"], "techniques": []},
    {"indicator_type": "ip", "value": "203.0.113.91", "verdict": "suspicious", "confidence": "medium", "source": "CDS Lab Threat Feed",
     "description": "Automated web vulnerability scanner seen probing many organizations.", "tags": ["scanner", "web"],
     "techniques": ["T1595", "T1190"]},
    {"indicator_type": "ip", "value": "203.0.113.19", "verdict": "suspicious", "confidence": "medium", "source": "CDS Lab Threat Feed",
     "description": "Source of SSH password-guessing against internet-facing hosts.", "tags": ["ssh", "bruteforce"], "techniques": ["T1110"]},
    {"indicator_type": "ip", "value": "203.0.113.7", "verdict": "suspicious", "confidence": "low", "source": "CDS Lab Threat Feed",
     "description": "Internet-wide scanner (port and banner scanning).", "tags": ["scanner"], "techniques": ["T1595"]},
    {"indicator_type": "sha256", "value": SAMPLE_HASHES["invoice_dec2026.docm"], "verdict": "malicious", "confidence": "high",
     "source": "CDS Lab Threat Feed", "description": "Macro-enabled document 'invoice_dec2026.docm' delivered by phishing; drops a PowerShell downloader.",
     "tags": ["maldoc", "phishing"], "techniques": ["T1204.002", "T1059.001"]},
    {"indicator_type": "sha256", "value": SAMPLE_HASHES["update_helper.exe"], "verdict": "malicious", "confidence": "medium",
     "source": "CDS Lab Threat Feed", "description": "Fake software updater that installs a remote access tool.", "tags": ["rat", "masquerading"],
     "techniques": ["T1204.002"]},
    {"indicator_type": "sha256", "value": SAMPLE_HASHES["7z2409-x64.exe"], "verdict": "benign", "confidence": "high",
     "source": "CDS Software Allowlist", "description": "Approved archive utility installer (software catalogue entry SW-0112).",
     "tags": ["allowlisted"], "techniques": []},
)

TYPE_PATTERNS = {
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
    "domain": re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I),
    "url": re.compile(r"^https?://", re.I),
}


def detect_type(value: str) -> str | None:
    v = value.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    for t, rx in TYPE_PATTERNS.items():
        if rx.match(v):
            return t
    return None


def new_public_id() -> str:
    return f"TI-{uuid.uuid4().hex[:10].upper()}"


def sync_intel(db: Session) -> int:
    have = {(t, v.lower()) for t, v in db.execute(select(ThreatIndicator.indicator_type, ThreatIndicator.value))}
    added = 0
    for row in SEED:
        if (row["indicator_type"], row["value"].lower()) not in have:
            db.add(ThreatIndicator(public_id=new_public_id(), **row))
            added += 1
    if added:
        db.flush()
    return added


def lookup(db: Session, value: str, now: datetime | None = None) -> dict[str, Any]:
    """Match a value against the indicator store and count internal sightings in stored events."""
    sync_intel(db)
    v = value.strip()
    kind = detect_type(v)
    matches = list(db.scalars(select(ThreatIndicator).where(func.lower(ThreatIndicator.value) == v.lower(),
                                                            ThreatIndicator.active.is_(True))))
    sightings: dict[str, Any] = {"events": 0, "first_seen": None, "last_seen": None, "hosts": []}
    if kind == "ip":
        cond = or_(Event.source_ip == v, Event.destination_ip == v)
    elif kind in ("domain", "url"):
        cond = or_(func.lower(Event.message).contains(v.lower()), func.lower(func.coalesce(Event.url, "")).contains(v.lower()))
    else:
        cond = func.lower(Event.raw_message).contains(v.lower())
    row = db.execute(select(func.count(Event.id), func.min(Event.timestamp), func.max(Event.timestamp)).where(cond)).one()
    sightings.update(events=row[0], first_seen=row[1], last_seen=row[2])
    if row[0]:
        sightings["hosts"] = [h for (h,) in db.execute(select(Event.hostname).where(cond, Event.hostname.is_not(None))
                                                       .group_by(Event.hostname).order_by(func.count().desc()).limit(5))]
    return {"value": v, "type": kind, "matches": [serialize(m) for m in matches], "sightings": sightings,
            "looked_up_at": now or utcnow(),
            "summary": _summary(v, matches)}


def _summary(value: str, matches: list[ThreatIndicator]) -> str:
    if not matches:
        return f"No intelligence on {value}. Absence of intelligence is not evidence of safety."
    m = max(matches, key=lambda x: {"malicious": 3, "suspicious": 2, "benign": 1}.get(x.verdict, 0))
    return f"{value}: {m.verdict} ({m.confidence} confidence, {m.source}). {m.description}"


def serialize(m: ThreatIndicator) -> dict[str, Any]:
    return {"public_id": m.public_id, "indicator_type": m.indicator_type, "value": m.value, "verdict": m.verdict,
            "confidence": m.confidence, "source": m.source, "description": m.description, "tags": m.tags or [],
            "techniques": m.techniques or [], "first_seen": m.first_seen, "last_seen": m.last_seen,
            "created_at": m.created_at, "active": m.active}
