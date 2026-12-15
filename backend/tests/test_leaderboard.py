"""Leaderboard (XP ledger, privacy-safe names) and the Networking track certificate."""
from datetime import timedelta

from app.core.time import utcnow
from app.models import TrackAttempt, User, XpEntry
from app.training import networking
from tests.conftest import NEW_PASSWORD, make_user

BASE = "/api/learning/tracks/networking"


def _named(db, username, full_name, active=True):
    u = make_user(db, username=username, password=NEW_PASSWORD, must_change=False)
    u.full_name, u.is_active = full_name, active
    db.commit()
    return u


def _xp(db, user, pts, minutes_ago=0, ref="x"):
    db.add(XpEntry(user_id=user.id, source_type="learning", source_ref=ref, points=pts, reason="test",
                   occurred_at=utcnow() - timedelta(minutes=minutes_ago)))


def test_leaderboard_ranks_by_xp_with_short_names(analyst_client, db):
    me = db.query(User).filter_by(username="j.analyst").one()
    a = _named(db, "a.one", "Leyla Hasanova")
    b = _named(db, "b.two", "Kamran Ismayilov")
    c = _named(db, "c.off", "Gone User", active=False)
    _named(db, "d.zero", "Zero Xp")
    _xp(db, a, 120, minutes_ago=10)
    _xp(db, b, 120, minutes_ago=5)   # same XP, reached later -> ranked after a
    _xp(db, c, 999)                  # inactive -> excluded
    db.commit()

    r = analyst_client.get("/api/performance/leaderboard")
    assert r.status_code == 200
    body = r.json()
    names = [e["name"] for e in body["entries"]]
    assert names == ["Leyla H.", "Kamran I."]
    assert body["entries"][0]["rank"] == 1 and body["entries"][0]["xp"] == 120 and body["entries"][0]["level"]
    assert body["total_ranked"] == 2 and body["me"] is None
    assert not any(e["is_you"] for e in body["entries"])
    raw = r.text
    assert "Hasanova" not in raw and "a.one" not in raw and "user_id" not in raw and "@" not in raw

    _xp(db, me, 300)
    db.commit()
    body = analyst_client.get("/api/performance/leaderboard").json()
    assert body["entries"][0]["is_you"] and body["me"]["rank"] == 1 and body["me"]["xp"] == 300


def test_leaderboard_requires_login(client):
    assert client.get("/api/performance/leaderboard").status_code == 401


def _complete_everything(db, user):
    when = utcnow()
    for m in networking.MODULES:
        for ls in m.lessons:
            if ls.questions:
                db.add(TrackAttempt(user_id=user.id, track=networking.TRACK, module=m.key, part="lesson", item=ls.key,
                                    answers={}, correct=1, total=1, passed=True, created_at=when))
        if m.lab:
            db.add(TrackAttempt(user_id=user.id, track=networking.TRACK, module=m.key, part="lab", item="",
                                answers={}, correct=1, total=1, passed=True, created_at=when))
        if m.soc:
            db.add(TrackAttempt(user_id=user.id, track=networking.TRACK, module=m.key, part="soc", item="",
                                answers={}, correct=1, total=1, passed=True, created_at=when))
    db.commit()


def test_certificate_only_after_every_module(analyst_client, db):
    r = analyst_client.get(f"{BASE}/certificate")
    assert r.status_code == 200, r.text   # not swallowed by the /{key} route
    c = r.json()
    assert c["earned"] is False and c["modules_total"] == 23 and c["modules_completed"] == 0
    assert "certificate_id" not in c

    me = db.query(User).filter_by(username="j.analyst").one()
    _complete_everything(db, me)
    c = analyst_client.get(f"{BASE}/certificate").json()
    assert c["earned"] is True and c["modules_completed"] == 23
    assert c["certificate_id"].startswith("CERT-NET-") and len(c["certificate_id"]) == 19
    assert c["full_name"] == "Test Analyst" and c["xp"] > 0 and c["completed_at"]
    # Stable: the same work gives the same certificate id.
    assert analyst_client.get(f"{BASE}/certificate").json()["certificate_id"] == c["certificate_id"]
