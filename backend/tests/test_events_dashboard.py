from datetime import timedelta

from sqlalchemy import select

from app.core.time import utcnow
from app.models import Alert, Event, Incident, Investigation, User
from tests.conftest import upload


def _ts(dt):
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _web_lines(now):
    return "\n".join([
        f'203.0.113.9 - alice [{_ts(now - timedelta(minutes=30))}] "GET /a HTTP/1.1" 200 10 "-" "x"',
        f'203.0.113.9 - - [{_ts(now - timedelta(minutes=20))}] "GET /100%25_off HTTP/1.1" 503 10 "-" "x"',
        f'198.51.100.4 - - [{_ts(now - timedelta(minutes=10))}] "POST /login HTTP/1.1" 401 10 "-" "x"',
        f'198.51.100.4 - - [{_ts(now - timedelta(days=3))}] "GET /old HTTP/1.1" 200 10 "-" "x"',
    ]) + "\n"


def _load(client, now):
    upload(client, _web_lines(now), "web.log", "web", default_hostname="WEB-01.cyberdefense.lab")
    fw = ("time,srcip,dstip,dstport,action\n"
          f"{(now - timedelta(minutes=5)).isoformat()},10.20.1.5,203.0.113.9,443,accept\n")
    upload(client, fw, "fw.csv", "firewall")


def test_event_listing_filters_and_pagination(analyst_client):
    now = utcnow()
    _load(analyst_client, now)
    page = analyst_client.get("/api/events?page_size=2").json()
    assert page["total"] == 5 and len(page["items"]) == 2
    ts = [i["timestamp"] for i in page["items"]]
    assert ts == sorted(ts, reverse=True)
    asc = analyst_client.get("/api/events?sort=asc&page_size=1").json()["items"][0]
    assert asc["message"].startswith("GET /old")

    def total(qs):
        r = analyst_client.get(f"/api/events?{qs}")
        assert r.status_code == 200, r.text
        return r.json()["total"]

    assert total("category=web") == 4
    assert total("category=web&category=firewall") == 5
    assert total("severity=low") == 1
    assert total("status=failure") == 2
    assert total("ip=203.0.113.9") == 3  # source or destination
    assert total("source_ip=203.0.113.9") == 2
    assert total("username=ALICE") == 1
    assert total("hostname=web-01") == 4  # short name matches FQDN
    assert total("q=100%25") == 1  # literal % in search
    assert total("q=_off") == 1
    assert total("q=login") == 1
    assert total("origin=generated") == 0
    start = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    assert total(f"start={start}") == 4
    assert analyst_client.get("/api/events?start=2026-12-01T00:00:00").status_code == 422
    assert analyst_client.get("/api/events?severity=urgent").status_code == 422
    assert analyst_client.get("/api/events?page_size=500").status_code == 422
    batch = analyst_client.get("/api/ingestion/batches").json()["items"][-1]["public_id"]
    assert total(f"batch={batch}") == 4
    assert total("batch=ING-UNKNOWN") == 0
    facets = analyst_client.get("/api/events/facets?category=web").json()
    assert {f["value"]: f["count"] for f in facets["status"]} == {"success": 2, "failure": 2}
    # a facet ignores its own selection, so the other categories stay visible with their counts
    cats = {f["value"]: f["count"] for f in facets["category"]}
    assert cats["web"] == 4 and cats["firewall"] == 1


def test_event_detail_and_related_alerts(analyst_client, db):
    _load(analyst_client, utcnow())
    ev = db.scalar(select(Event).where(Event.http_status == 401))
    db.add(Alert(title="Brute force", severity="high", events=[ev]))
    db.commit()
    d = analyst_client.get(f"/api/events/{ev.public_id}").json()
    assert d["raw_message"].startswith("198.51.100.4 - - [") and d["http_method"] == "POST"
    assert d["batch"]["filename"] == "web.log" and d["batch"]["origin"] == "imported"
    assert len(d["related_alert_ids"]) == 1 and d["related_alert_ids"][0].startswith("ALT-")
    assert analyst_client.get("/api/events/EVT-NOPE").status_code == 404


def test_dashboard_empty_state(analyst_client):
    d = analyst_client.get("/api/dashboard").json()
    m = d["metrics"]
    assert m["total_events"] == 0 and m["total_alerts"] == 0
    assert m["mttd_seconds"] is None and m["mttr_seconds"] is None and m["avg_eps"] is None
    assert d["event_trend"] == [] and d["recent_events"] == [] and d["data_coverage"]["first_event_at"] is None


def test_dashboard_metrics_are_computed_from_data(analyst_client, db):
    now = utcnow()
    _load(analyst_client, now)
    analyst = db.scalar(select(User).where(User.username == "j.analyst"))
    a1 = Alert(title="a1", severity="critical", created_at=now - timedelta(minutes=50), first_event_at=now - timedelta(minutes=60))
    a2 = Alert(title="a2", severity="high", created_at=now - timedelta(minutes=10), first_event_at=now - timedelta(minutes=40))
    a3 = Alert(title="old", severity="high", created_at=now - timedelta(days=10), first_event_at=now - timedelta(days=10, hours=1))
    db.add_all([a1, a2, a3])
    db.flush()
    db.add_all([
        Investigation(alert_id=a1.id, analyst_id=analyst.id, status="open"),
        Investigation(alert_id=a2.id, analyst_id=analyst.id, status="closed"),
        Incident(title="i1", severity="high", status="active", detected_at=now - timedelta(hours=2)),
        Incident(title="i2", severity="high", status="resolved", detected_at=now - timedelta(hours=5), resolved_at=now - timedelta(hours=1)),
        Incident(title="i3", severity="low", status="closed", detected_at=now - timedelta(hours=3), resolved_at=now - timedelta(hours=1)),
    ])
    db.commit()

    d = analyst_client.get("/api/dashboard?range=24h").json()
    m = d["metrics"]
    assert m["total_events"] == 4  # the 3-day-old event is outside the window
    assert (m["total_alerts"], m["critical_alerts"], m["high_alerts"]) == (2, 1, 1)
    assert abs(m["mttd_seconds"] - (600 + 1800) / 2) < 1  # (10 min + 30 min) / 2
    assert m["mttd_sample_size"] == 2
    assert m["open_investigations"] == 1 and m["active_incidents"] == 1 and m["resolved_incidents"] == 2
    assert abs(m["mttr_seconds"] - (4 * 3600 + 2 * 3600) / 2) < 1
    assert abs(m["avg_eps"] - 4 / 86400) < 1e-9 and m["peak_eps"] == 1
    assert d["bucket"] == "hour" and sum(b["count"] for b in d["event_trend"]) == 4
    assert sum(sum(v for k, v in b.items() if k != "bucket") for b in d["alert_trend"]) == 2
    assert {c["category"]: c["count"] for c in d["events_by_category"]} == {"web": 3, "firewall": 1}
    assert all(e["severity"] != "informational" for e in d["recent_events"])
    assert d["analyst_activity"][0]["action"] == "log.ingest" and d["analyst_activity"][0]["actor"] == "Test Analyst"

    all_time = analyst_client.get("/api/dashboard?range=all").json()
    assert all_time["metrics"]["total_events"] == 5 and all_time["metrics"]["total_alerts"] == 3
    assert analyst_client.get("/api/dashboard?range=1y").status_code == 422


def test_windows_event_reference(analyst_client):
    upload(analyst_client, '{"EventID": 4625, "TimeCreated": "2026-12-11T08:00:00Z"}\n{"EventID": 4625, "TimeCreated": "2026-12-11T08:00:01Z"}\n',
           "sec.jsonl", "windows")
    data = analyst_client.get("/api/reference/windows-events").json()
    ids = [e["event_id"] for e in data["events"]]
    assert ids == [4624, 4625, 4634, 4648, 4672, 4688, 4720, 4726, 4732, 4740]
    for e in data["events"]:
        assert e["name"] and e["meaning"] and e["why_care"] and e["investigation_context"] and e["az"]
    assert {e["event_id"]: e["observed_count"] for e in data["events"]}[4625] == 2
    assert "context" in data["disclaimer"]["en"] and data["disclaimer"]["az"]
    mitre = {e["event_id"]: [m["id"] for m in e["mitre"]] for e in data["events"]}
    assert "T1110" in mitre[4625] and "T1059" in mitre[4688] and "T1098" in mitre[4732]
