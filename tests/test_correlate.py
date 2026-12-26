import pytest

from siem import db
from siem.correlate import find_bursts, find_sequences, matches, run_rule
from siem.models import Event
from siem.rules import Step, parse_rule


def ev(id, ts, event_type="ssh_failed_login", src_ip="1.1.1.1", source="auth", user=None):
    return Event(id=id, ts=float(ts), source=source, event_type=event_type, severity=30,
                 message=id, src_ip=src_ip, user=user)


# ------------------------------------------------------------------ threshold
def test_burst_fires_at_threshold():
    events = [ev(str(i), i) for i in range(10)]            # 10 event trong 9 giây
    bursts = find_bursts(events, threshold=10, window=60)
    assert len(bursts) == 1 and len(bursts[0]) == 10


def test_burst_does_not_fire_below_threshold():
    assert find_bursts([ev(str(i), i) for i in range(9)], threshold=10, window=60) == []


def test_burst_does_not_fire_when_events_are_spread_out():
    events = [ev(str(i), i * 10) for i in range(10)]        # 10 event nhưng trải ra 90 giây
    assert find_bursts(events, threshold=10, window=60) == []


def test_long_attack_is_merged_into_one_alert():
    events = [ev(str(i), i * 2) for i in range(100)]        # 100 event, cách nhau 2 giây
    bursts = find_bursts(events, threshold=10, window=60)
    assert len(bursts) == 1 and len(bursts[0]) == 100       # KHÔNG phải 91 alert chồng nhau


def test_two_separate_attacks_give_two_alerts():
    first = [ev(f"a{i}", i) for i in range(10)]
    second = [ev(f"b{i}", 1000 + i) for i in range(10)]     # cách nhau rất xa
    assert len(find_bursts(first + second, threshold=10, window=60)) == 2


def test_burst_window_boundary_is_inclusive():
    events = [ev("a", 0)] + [ev(str(i), i) for i in range(1, 9)] + [ev("z", 60)]
    assert len(find_bursts(events, threshold=10, window=60)) == 1     # đúng 60 giây vẫn tính
    events[-1] = ev("z", 61)
    assert find_bursts(events, threshold=10, window=60) == []         # 61 giây thì không


# ------------------------------------------------------------------- sequence
FAIL_THEN_OK = (Step({"event_type": "ssh_failed_login"}, 3), Step({"event_type": "ssh_login_success"}, 1))


def test_sequence_matches_in_order():
    events = [ev("f1", 0), ev("f2", 1), ev("f3", 2), ev("ok", 10, "ssh_login_success")]
    found = find_sequences(events, FAIL_THEN_OK, window=300)
    assert len(found) == 1 and [e.id for e in found[0]] == ["f1", "f2", "f3", "ok"]


def test_sequence_wrong_order_does_not_match():
    events = [ev("ok", 0, "ssh_login_success"), ev("f1", 1), ev("f2", 2), ev("f3", 3)]
    assert find_sequences(events, FAIL_THEN_OK, window=300) == []


def test_sequence_outside_window_does_not_match():
    events = [ev("f1", 0), ev("f2", 1), ev("f3", 2), ev("ok", 1000, "ssh_login_success")]
    assert find_sequences(events, FAIL_THEN_OK, window=300) == []


def test_sequence_needs_enough_events_in_each_step():
    events = [ev("f1", 0), ev("f2", 1), ev("ok", 5, "ssh_login_success")]     # mới 2 lần thất bại
    assert find_sequences(events, FAIL_THEN_OK, window=300) == []


def test_sequence_ignores_unrelated_events_in_between():
    events = [ev("f1", 0), ev("x", 1, "something_else"), ev("f2", 2), ev("f3", 3),
              ev("f4", 4), ev("ok", 9, "ssh_login_success")]
    found = find_sequences(events, FAIL_THEN_OK, window=300)
    assert len(found) == 1 and [e.id for e in found[0]] == ["f1", "f2", "f3", "ok"]


def test_matches_supports_list_values():
    e = ev("a", 0, "ssh_failed_login")
    assert matches(e, {"event_type": ["ssh_failed_login", "other"]})
    assert not matches(e, {"event_type": ["other"]})
    assert not matches(e, {"event_type": "ssh_failed_login", "source": "dlp"})


# ------------------------------------------------------------- run_rule + DB
@pytest.fixture
def conn():
    c = db.connect(":memory:")
    yield c
    c.close()


BRUTE = parse_rule({"id": "brute", "title": "Brute", "type": "threshold", "severity": 70,
                    "mitre": "T1110", "group_by": "src_ip", "window_seconds": 60, "threshold": 10,
                    "match": {"event_type": "ssh_failed_login"}})
CROSS = parse_rule({"id": "cross", "title": "Scan then brute", "type": "sequence", "severity": 85,
                    "group_by": "src_ip", "window_seconds": 86400,
                    "steps": [{"match": {"source": "netanal", "event_type": "port_scan_burst"}},
                              {"match": {"event_type": "ssh_failed_login"}, "count": 10}]})


def test_run_rule_groups_by_entity(conn):
    events = [ev(f"a{i}", i, src_ip="1.1.1.1") for i in range(10)]
    events += [ev(f"b{i}", i, src_ip="2.2.2.2") for i in range(5)]       # IP này chưa đủ ngưỡng
    db.insert_events(conn, events)
    alerts = run_rule(conn, BRUTE)
    assert [a.entity for a in alerts] == ["1.1.1.1"]
    assert alerts[0].rule_id == "brute" and alerts[0].mitre == "T1110"
    assert alerts[0].event_count == 10


def test_run_rule_ignores_events_without_group_key(conn):
    db.insert_events(conn, [ev(str(i), i, src_ip=None) for i in range(20)])
    assert run_rule(conn, BRUTE) == []


def test_internal_users_with_few_failures_are_not_flagged(conn):
    # nhiều lần gõ nhầm nhưng rải rác trong nhiều ngày: tổng nhiều, cửa sổ ngắn thì không đủ
    db.insert_events(conn, [ev(str(i), i * 86400, src_ip="10.0.0.12") for i in range(30)])
    assert run_rule(conn, BRUTE) == []


def test_cross_source_sequence(conn):
    scan = ev("scan", 100, "port_scan_burst", src_ip="9.9.9.9", source="netanal")
    fails = [ev(f"f{i}", 5000 + i, src_ip="9.9.9.9") for i in range(12)]
    other = [ev(f"o{i}", 5000 + i, src_ip="8.8.8.8") for i in range(12)]   # có brute force nhưng không quét
    db.insert_events(conn, [scan, *fails, *other])
    alerts = run_rule(conn, CROSS)
    assert [a.entity for a in alerts] == ["9.9.9.9"]
    assert alerts[0].event_ids[0] == "scan"


def test_alert_id_is_stable(conn):
    db.insert_events(conn, [ev(str(i), i) for i in range(10)])
    assert run_rule(conn, BRUTE)[0].id == run_rule(conn, BRUTE)[0].id


def test_rerunning_does_not_duplicate_alerts(conn):
    db.insert_events(conn, [ev(str(i), i) for i in range(10)])
    assert db.upsert_alerts(conn, run_rule(conn, BRUTE)) == 1
    assert db.upsert_alerts(conn, run_rule(conn, BRUTE)) == 0
    assert db.count_alerts(conn) == 1


def test_alert_grows_but_keeps_status_when_more_events_arrive(conn):
    db.insert_events(conn, [ev(str(i), i) for i in range(10)])
    db.upsert_alerts(conn, run_rule(conn, BRUTE))
    conn.execute("UPDATE alerts SET status = 'investigating'")
    conn.commit()
    db.insert_events(conn, [ev(f"more{i}", 10 + i) for i in range(5)])    # tấn công vẫn tiếp diễn
    assert db.upsert_alerts(conn, run_rule(conn, BRUTE)) == 0             # vẫn là alert cũ
    [a] = db.list_alerts(conn)
    assert a["event_count"] == 15 and a["status"] == "investigating"


def test_list_alerts_orders_by_severity_and_filters(conn):
    db.insert_events(conn, [ev(str(i), i) for i in range(10)])
    scan = ev("scan", -5, "port_scan_burst", source="netanal")   # quét trước khi brute force
    db.insert_events(conn, [scan])
    db.upsert_alerts(conn, [*run_rule(conn, BRUTE), *run_rule(conn, CROSS)])
    assert [a["rule_id"] for a in db.list_alerts(conn)] == ["cross", "brute"]   # 85 trước 70
    assert [a["rule_id"] for a in db.list_alerts(conn, rule_id="brute")] == ["brute"]