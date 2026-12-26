import pytest

from siem.db import (connect, count_events, counts_by, events_per_bucket,
                     insert_events, search_events, time_range)
from siem.models import Event


def ev(id, ts=1000.0, source="netanal", event_type="scan", severity=50,
       src_ip=None, host=None, extra=None):
    return Event(id=id, ts=ts, source=source, event_type=event_type, severity=severity,
                 message=f"msg {id}", src_ip=src_ip, host=host, extra=extra or {})


@pytest.fixture
def conn():
    c = connect(":memory:")
    yield c
    c.close()


def test_insert_and_count(conn):
    assert insert_events(conn, [ev("a"), ev("b")]) == 2
    assert count_events(conn) == 2


def test_insert_is_idempotent(conn):
    events = [ev("a"), ev("b")]
    insert_events(conn, events)
    assert insert_events(conn, events) == 0          # nạp lại: không có event mới
    assert count_events(conn) == 2                   # và DB không phình ra


def test_insert_returns_only_new_ones(conn):
    insert_events(conn, [ev("a")])
    assert insert_events(conn, [ev("a"), ev("b"), ev("c")]) == 2


def test_extra_roundtrips_as_dict(conn):
    insert_events(conn, [ev("a", extra={"line": 7, "path": "x/ý.csv"})])
    assert search_events(conn)[0]["extra"] == {"line": 7, "path": "x/ý.csv"}


def test_counts_by_orders_desc_and_skips_null(conn):
    insert_events(conn, [
        ev("1", src_ip="1.1.1.1"), ev("2", src_ip="1.1.1.1"),
        ev("3", src_ip="2.2.2.2"), ev("4", src_ip=None),
    ])
    assert counts_by(conn, "src_ip") == [
        {"value": "1.1.1.1", "n": 2}, {"value": "2.2.2.2", "n": 1}]


def test_counts_by_respects_limit_and_filters(conn):
    insert_events(conn, [ev("1", source="dlp", host="a"), ev("2", source="dlp", host="b"),
                         ev("3", source="netanal", host="c")])
    assert len(counts_by(conn, "host", limit=1)) == 1
    assert {r["value"] for r in counts_by(conn, "host", source="dlp")} == {"a", "b"}


def test_counts_by_rejects_unknown_column(conn):
    with pytest.raises(ValueError):
        counts_by(conn, "id; DROP TABLE events")


def test_events_per_bucket(conn):
    insert_events(conn, [ev("1", ts=100), ev("2", ts=200), ev("3", ts=3700)])
    assert events_per_bucket(conn, bucket_seconds=3600) == [
        {"bucket": 0, "n": 2}, {"bucket": 3600, "n": 1}]


def test_search_filters_and_order(conn):
    insert_events(conn, [
        ev("1", ts=10, severity=25, source="dlp", host="h1"),
        ev("2", ts=20, severity=80, source="dlp", host="h1"),
        ev("3", ts=30, severity=90, source="netanal", src_ip="9.9.9.9"),
    ])
    assert [r["id"] for r in search_events(conn)] == ["3", "2", "1"]          # mới nhất trước
    assert [r["id"] for r in search_events(conn, source="dlp")] == ["2", "1"]
    assert [r["id"] for r in search_events(conn, min_severity=80)] == ["3", "2"]
    assert [r["id"] for r in search_events(conn, host="h1", since=15)] == ["2"]
    assert [r["id"] for r in search_events(conn, until=20)] == ["1"]          # until không gồm mốc cuối


def test_search_pagination(conn):
    insert_events(conn, [ev(str(i), ts=i) for i in range(5)])
    assert [r["id"] for r in search_events(conn, limit=2)] == ["4", "3"]
    assert [r["id"] for r in search_events(conn, limit=2, offset=2)] == ["2", "1"]


def test_time_range(conn):
    assert time_range(conn) is None
    insert_events(conn, [ev("1", ts=5), ev("2", ts=9)])
    assert time_range(conn) == (5, 9)

# ----------------------------------------------------- bước 6: hàm hỗ trợ cho API
def test_time_range_with_filters(conn):
    insert_events(conn, [ev("1", ts=5, source="a"), ev("2", ts=9, source="a"), ev("3", ts=50, source="b")])
    assert time_range(conn, source="a") == (5, 9)
    assert time_range(conn, source="zzz") is None


def test_filter_by_user(conn):
    insert_events(conn, [Event(id="u", ts=1.0, source="auth", event_type="t", severity=1,
                               message="m", user="alice"), ev("x", ts=2)])
    assert count_events(conn, user="alice") == 1


def test_severity_breakdown_orders_labels(conn):
    insert_events(conn, [ev("1", severity=25), ev("2", severity=100), ev("3", severity=100),
                         ev("4", severity=75)])
    from siem.db import severity_breakdown
    assert severity_breakdown(conn) == [{"value": "critical", "n": 2}, {"value": "high", "n": 1},
                                        {"value": "low", "n": 1}]


def test_get_events_by_ids_returns_time_order_and_parsed_extra(conn):
    insert_events(conn, [ev("a", ts=30, extra={"k": 1}), ev("b", ts=10), ev("c", ts=20)])
    from siem.db import get_events_by_ids
    rows = get_events_by_ids(conn, ["a", "b", "c", "khong-co"])
    assert [r["id"] for r in rows] == ["b", "c", "a"] and rows[2]["extra"] == {"k": 1}


def test_set_alert_status_and_counts(conn):
    from siem.db import alert_counts_by, get_alert, set_alert_status, upsert_alerts
    from siem.models import Alert
    upsert_alerts(conn, [Alert(id="al1", rule_id="r", title="t", severity=70, entity="1.1.1.1",
                               first_ts=0.0, last_ts=1.0, event_ids=("a",))])
    assert set_alert_status(conn, "al1", "resolved") is True
    assert set_alert_status(conn, "nope", "resolved") is False
    with pytest.raises(ValueError):
        set_alert_status(conn, "al1", "banana")
    assert get_alert(conn, "al1")["status"] == "resolved"
    assert alert_counts_by(conn, "status") == [{"value": "resolved", "n": 1}]
    with pytest.raises(ValueError):
        alert_counts_by(conn, "id; DROP TABLE alerts")