"""Track certificates: eligibility from graded work, stored once earned, verifiable by id.

Rules:
* "networking" (the Networking track, unchanged): every available module completed.
* "full" (the SOC expansion tracks): every module of the track written and completed (lesson checks, lab, SOC scenario
  and, on the capstone, the incident report), and every required real-tool task marked done.
Opening or reading modules never counts. Once issued, a certificate is stored with the name and completion time it was
issued for, so its id stays the same and can be verified later.
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Certificate, TrackAttempt, User
from app.training.tracks import progress
from app.training.tracks.registry import Track


def _cert_id(track: Track, user: User, completed_at: datetime) -> str:
    # unchanged formula, so Networking certificates keep the id students have already seen
    digest = hashlib.sha256(f"{user.public_id}|{track.key}|{completed_at.isoformat()}".encode()).hexdigest()
    return f"{track.cert_prefix}{digest[:10].upper()}"


def status(db: Session, user: User, track: Track, attempts: list[TrackAttempt]) -> dict[str, Any]:
    modules = track.active if track.cert_rule == "networking" else list(track.modules)
    done, finished = 0, []
    ext_total = ext_done = 0
    report_total = report_passed = 0
    for m in modules:
        if m.status == "planned":
            continue
        st = progress.status(m, attempts, track.title)
        if st["completed"]:
            done += 1
            finished.append(max(x["when"] for x in st["xp"]))
        required = [e.id for e in m.ext if e.required]
        ext_total += len(required)
        ext_done += len(set(required) & set(st.get("ext_done", [])))
        if m.report:
            report_total += 1
            report_passed += int(st["report_passed"])
    out: dict[str, Any] = {"track": track.title, "track_key": track.key, "modules_total": len(modules),
                           "modules_completed": done}
    if track.cert_rule == "full":
        out["requirements"] = [
            {"key": "modules", "label": "Bütün modullar tamamlanıb", "done": done, "total": len(modules)},
            {"key": "ext", "label": "Real alət tapşırıqları qeyd olunub", "done": ext_done, "total": ext_total},
            {"key": "report", "label": "Capstone insident hesabatı keçilib", "done": report_passed, "total": report_total},
        ]
        earned = bool(modules) and done == len(modules) and ext_done == ext_total
        if earned and ext_total:
            ext_rows = [a.created_at for a in attempts if a.part == "ext" and a.passed]
            finished += ext_rows[-1:] if ext_rows else []
    else:
        earned = bool(modules) and done == len(modules)
    out["earned"] = earned

    stored = db.scalar(select(Certificate).where(Certificate.user_id == user.id, Certificate.track == track.key))
    if stored is None and earned:
        completed_at = max(finished)
        stored = Certificate(cert_id=_cert_id(track, user, completed_at), user_id=user.id, track=track.key,
                             full_name=user.full_name, completed_at=completed_at)
        db.add(stored)
        db.commit()
    if stored is not None:
        # a stored certificate stays valid even if the track gains modules later
        out.update(earned=True, certificate_id=stored.cert_id, full_name=stored.full_name, completed_at=stored.completed_at,
                   issued_at=stored.issued_at, xp=sum(progress.xp_possible(m) for m in modules if m.status != "planned"))
    return out


def verify(db: Session, cert_id: str, titles: dict[str, str]) -> dict[str, Any] | None:
    """Public verification: only what is printed on the certificate itself."""
    c = db.scalar(select(Certificate).where(Certificate.cert_id == cert_id.strip().upper()))
    if c is None:
        return None
    return {"valid": True, "certificate_id": c.cert_id, "full_name": c.full_name, "track": titles.get(c.track, c.track),
            "completed_at": c.completed_at, "issued_at": c.issued_at}
