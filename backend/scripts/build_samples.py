"""Rebuild the curated synthetic sample datasets shipped with the platform.

    python -m scripts.build_samples

Deterministic (fixed seed and time anchor). Each file deliberately contains a
few malformed records so analysts can see how ingestion reports rejections.
"""
import json
import random
from datetime import datetime, timezone
from pathlib import Path

from app.core.enums import LogCategory, LogFormat
from app.ingestion.generator import _NET_COLUMNS, generate_records, serialize
from app.ingestion.samples import SAMPLES

OUT = Path(__file__).resolve().parents[1] / "app" / "ingestion" / "samples"
END = datetime(2026, 12, 9, 16, 0, tzinfo=timezone.utc)
START = datetime(2026, 12, 9, 6, 0, tzinfo=timezone.utc)
COUNTS = {
    LogCategory.WINDOWS: 400, LogCategory.LINUX_AUTH: 160, LogCategory.FIREWALL: 250,
    LogCategory.NETWORK: 300, LogCategory.WEB: 260, LogCategory.APPLICATION: 150,
}


def main() -> None:
    rng = random.Random(20261209)
    for sample in SAMPLES:
        cat = sample.category
        records = generate_records(cat, COUNTS[cat], START, END, rng)
        if cat is LogCategory.WINDOWS:
            records.insert(37, {"TimeCreated": "2026-12-09T08:14:02.511Z", "Channel": "Security", "Computer": "SRV-DC01.cyberdefense.lab",
                                "TargetUserName": "l.chen", "Keywords": "Audit Success"})  # missing EventID
            records.insert(120, {"TimeCreated": "09/12/2026 25:61", "Channel": "Security", "EventID": 4624,
                                 "Computer": "SRV-FILE01.cyberdefense.lab", "TargetUserName": "d.brown"})  # bad timestamp
            records.insert(200, {"TimeCreated": "2026-12-09T11:02:44.090Z", "Channel": "Security", "EventID": 4624,
                                 "Computer": "SRV-FILE01.cyberdefense.lab", "TargetUserName": "k.nowak", "LogonType": "3",
                                 "IpAddress": "10.20.1.300", "Keywords": "Audit Success"})  # invalid IP -> warning only
            text = serialize(records, LogFormat.JSON, json_array=True)
        elif cat is LogCategory.LINUX_AUTH:
            records.insert(50, "2026-12-09T10:21:13+00:00 app-01 sshd[")  # truncated line
            records.insert(90, "kernel: [12345.678] usb 1-1: new high-speed USB device")  # no syslog header
            text = serialize(records, LogFormat.TEXT)
        elif cat is LogCategory.FIREWALL:
            text = serialize(records, LogFormat.CSV)
            lines = text.splitlines()
            lines.insert(60, "2026-12-09,09:40:12,FW-EDGE01,accept,10.20.1.15")  # too few columns
            cols = lines[0].split(",")
            row = dict.fromkeys(cols, "")
            row.update(date="2026-12-09", time="12:03:55", devname="FW-EDGE01", srcip="10.20.1.18", dstip="192.0.2.80", dstport="443", proto="tcp")
            lines.insert(140, ",".join(str(row[c]) for c in cols))  # missing action
            text = "\n".join(lines) + "\n"
        elif cat is LogCategory.NETWORK:
            text = serialize(records, LogFormat.CSV, columns=_NET_COLUMNS)
            lines = text.splitlines()
            lines.insert(75, "1765274400.000000,Cbad000000001,10.20.1.22,51234,not-an-ip,443,tcp,ssl,1.2,1000,2000,SF,")
            text = "\n".join(lines) + "\n"
        elif cat is LogCategory.WEB:
            records.insert(30, '203.0.113.45 - - [09/Dec/2026:07:15:02 +0000] "\\x16\\x03\\x01\\x02\\x00\\x01" 400 157 "-" "-"')  # TLS on HTTP port: accepted with warning
            records.insert(100, '198.51.100.77 - - [09/Dec/2026:09:5')  # truncated
            text = serialize(records, LogFormat.TEXT)
        else:
            text = serialize(records, LogFormat.JSON)
            lines = text.splitlines()
            lines.insert(40, '{"timestamp": "2026-12-09T09:30:00Z", "level": "INFO", "service": "hr-portal", "message": "unterminated')
            text = "\n".join(lines) + "\n"
        (OUT / sample.filename).write_text(text, encoding="utf-8")
        print(f"{sample.filename}: {len(text.splitlines())} lines")


if __name__ == "__main__":
    main()
