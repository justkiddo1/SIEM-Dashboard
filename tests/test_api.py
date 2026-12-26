import pytest
from fastapi.testclient import TestClient

from siem import db
from siem.api import create_app
from siem.correlate import run_rule
from siem.models import Event
from siem.rules import parse_rule

BRUTE = parse_rule({"id": "brute", "title": "Brute", "type": "threshold", "severity": 70,
                    "mitre": "T1110", "group_by": "src_ip", "window_seconds": 60, "threshold": 10,
                    "match": {"event_type": "ssh_failed_login"}})
BASE = 1_795_000_000.0       # một mốc thời gian cố định (cuối năm 2026)


def ev(id, ts, event_type="ssh_failed_login", src_ip="6.6.6.6", source="auth", host=None, severity=30):
    return Event(id=id, ts=BASE + ts, source=source, event_type=event_type, severity=severity,
                 message=id, src_ip=src_ip, host=host)


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "api.db"
    conn = db.connect(path)
    events = [ev(f"f{i}", i) for i in range(12)]                                   # tấn công từ 6.6.6.6
    events += [ev("ok", 20, "ssh_login_success", severity=10)]
    events += [ev("scan", -100, "port_scan_burst", source="netanal", severity=75)]
    events += [ev("dlp1", 5, "credit_card", src_ip=None, source="dlp", host="PC1", severity=100)]
    db.insert_events(conn, events)
    db.upsert_alerts(conn, run_rule(conn, BRUTE))
    conn.close()
    return TestClient(create_app(path))


def alert_id(client):
    return client.get("/api/alerts").json()["items"][0]["id"]


def test_health(client):
    assert client.get("/health").json() == {"status": "ok", "events": 15, "alerts": 1}


def test_stats_shape_and_values(client):
    d = client.get("/api/stats").json()
    assert d["events"] == 15 and d["alerts"] == 1
    assert {r["value"]: r["n"] for r in d["by_source"]} == {"auth": 13, "netanal": 1, "dlp": 1}
    assert d["top_src_ip"][0] == {"value": "6.6.6.6", "n": 14}
    assert d["top_host"] == [{"value": "PC1", "n": 1}]
    assert d["by_severity"][0]["value"] == "critical"            # credit_card = 100
    assert d["alerts_by_status"] == [{"value": "new", "n": 1}]
    assert d["time_range"]["from"] < d["time_range"]["to"]


def test_events_pagination_and_total(client):
    d = client.get("/api/events", params={"limit": 5, "offset": 0}).json()
    assert d["total"] == 15 and len(d["items"]) == 5
    assert d["items"][0]["time"] >= d["items"][-1]["time"]        # mới nhất trước
    page2 = client.get("/api/events", params={"limit": 5, "offset": 5}).json()["items"]
    assert not {e["id"] for e in d["items"]} & {e["id"] for e in page2}


def test_events_filters(client):
    d = client.get("/api/events", params={"source": "dlp"}).json()
    assert d["total"] == 1 and d["items"][0]["host"] == "PC1"
    assert client.get("/api/events", params={"src_ip": "6.6.6.6"}).json()["total"] == 14
    assert client.get("/api/events", params={"min_severity": 75}).json()["total"] == 2
    assert client.get("/api/events", params={"event_type": "nope"}).json()["total"] == 0


def test_events_time_filter_accepts_iso_with_z(client):
    d = client.get("/api/events", params={"since": "2026-01-01T00:00:00Z"}).json()
    assert d["total"] == 15
    assert client.get("/api/events", params={"until": "2026-01-01T00:00:00Z"}).json()["total"] == 0


def test_events_item_has_label_and_parsed_extra(client):
    item = client.get("/api/events", params={"source": "dlp"}).json()["items"][0]
    assert item["severity_label"] == "critical" and item["extra"] == {}


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 5000}, {"offset": -1}, {"min_severity": 101}])
def test_events_rejects_bad_parameters(client, params):
    assert client.get("/api/events", params=params).status_code == 422


def test_timeline_buckets(client):
    rows = client.get("/api/timeline", params={"bucket_seconds": 3600}).json()
    assert sum(r["n"] for r in rows) == 15
    assert all(rows[i]["time"] < rows[i + 1]["time"] for i in range(len(rows) - 1))


def test_alerts_list_filters_and_hides_evidence_ids(client):
    d = client.get("/api/alerts").json()
    assert d["total"] == 1
    a = d["items"][0]
    assert a["rule_id"] == "brute" and a["severity_label"] == "high" and a["status"] == "new"
    assert "event_ids" not in a and a["event_count"] == 12
    assert client.get("/api/alerts", params={"rule": "other"}).json()["total"] == 0
    assert client.get("/api/alerts", params={"status": "resolved"}).json()["total"] == 0


def test_alert_detail_includes_evidence(client):
    d = client.get(f"/api/alerts/{alert_id(client)}").json()
    assert len(d["events"]) == 12
    assert all(e["event_type"] == "ssh_failed_login" for e in d["events"])


def test_alert_detail_404(client):
    assert client.get("/api/alerts/khong-co").status_code == 404


def test_patch_alert_status_persists(client):
    aid = alert_id(client)
    r = client.patch(f"/api/alerts/{aid}", json={"status": "investigating"})
    assert r.status_code == 200 and r.json()["status"] == "investigating"
    assert client.get(f"/api/alerts/{aid}").json()["status"] == "investigating"
    assert client.get("/api/alerts", params={"status": "investigating"}).json()["total"] == 1
    assert client.get("/api/stats").json()["alerts_by_status"] == [{"value": "investigating", "n": 1}]


def test_patch_rejects_invalid_status_and_unknown_alert(client):
    aid = alert_id(client)
    assert client.patch(f"/api/alerts/{aid}", json={"status": "deleted"}).status_code == 422
    assert client.patch(f"/api/alerts/{aid}", json={}).status_code == 422
    assert client.patch("/api/alerts/khong-co", json={"status": "resolved"}).status_code == 404
    assert client.get(f"/api/alerts/{aid}").json()["status"] == "new"      # không bị đổi


def test_pivot_by_ip_spans_sources_and_alerts(client):
    d = client.get("/api/pivot", params={"field": "src_ip", "value": "6.6.6.6"}).json()
    assert d["events"]["total"] == 14
    assert {r["value"] for r in d["events"]["by_source"]} == {"auth", "netanal"}   # xuyên nguồn
    assert len(d["alerts"]) == 1 and d["alerts"][0]["entity"] == "6.6.6.6"
    assert d["events"]["time_range"]["from"] < d["events"]["time_range"]["to"]


def test_pivot_by_host_and_unknown_value(client):
    d = client.get("/api/pivot", params={"field": "host", "value": "PC1"}).json()
    assert d["events"]["total"] == 1 and d["alerts"] == []
    empty = client.get("/api/pivot", params={"field": "src_ip", "value": "9.9.9.9"}).json()
    assert empty["events"]["total"] == 0 and empty["events"]["time_range"] is None


def test_pivot_rejects_unknown_field(client):
    assert client.get("/api/pivot", params={"field": "message", "value": "x"}).status_code == 422


def test_missing_database_returns_503(tmp_path):
    c = TestClient(create_app(tmp_path / "khong_co.db"))
    r = c.get("/health")
    assert r.status_code == 503 and str(tmp_path) not in r.text      # không lộ đường dẫn


def test_cors_allows_frontend_origin_only(client):
    ok = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert ok.headers["access-control-allow-origin"] == "http://localhost:3000"
    other = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in other.headers