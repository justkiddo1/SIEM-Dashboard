import json

import pytest

from siem.parsers import iso_to_epoch, load_ndjson, parse_dlp, parse_netanal

NETANAL = {
    "rule_id": "port_scan_burst",
    "severity": "high",
    "src_ip": "45.151.183.179",
    "first_seen": "2026-11-25T10:00:00+00:00",
    "last_seen": "2026-11-25T10:05:00+00:00",
    "duration_seconds": 300.0,
    "distinct_targets": 17712,
    "syn_count": 20000,
    "mitre_technique": "T1595",
    "source_file": "web.pcap",
}

DLP = {
    "@timestamp": "2026-11-30T08:00:00Z",
    "ecs": {"version": "8.11.0"},
    "event": {"id": "abc123", "severity": 80, "module": "dlp"},
    "rule": {"id": "credit_card", "name": "Credit card"},
    "file": {"path": "data/a.csv", "name": "a.csv", "extension": "csv"},
    "host": {"name": "lab-pc"},
    "dlp": {"line": 7, "column": 3, "confidence": 1.0, "value": "41**11",
            "redaction": "partial", "fingerprint": "f00d"},
}


def write_lines(tmp_path, lines):
    p = tmp_path / "in.ndjson"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def test_iso_to_epoch_accepts_z_and_offset():
    assert iso_to_epoch("2026-11-25T10:00:00Z") == iso_to_epoch("2026-11-25T10:00:00+00:00")


def test_parse_netanal_maps_fields():
    e = parse_netanal(NETANAL)
    assert e.source == "netanal"
    assert e.event_type == "port_scan_burst"
    assert e.severity == 75                       # "high" -> 75
    assert e.src_ip == "45.151.183.179"
    assert e.host is None
    assert e.mitre == "T1595"
    assert e.ts == iso_to_epoch("2026-11-25T10:00:00+00:00")
    assert e.extra["distinct_targets"] == 17712


def test_netanal_id_is_stable_and_depends_on_content():
    assert parse_netanal(NETANAL).id == parse_netanal(dict(NETANAL)).id
    other = {**NETANAL, "first_seen": "2026-11-25T11:00:00+00:00"}
    assert parse_netanal(other).id != parse_netanal(NETANAL).id


def test_parse_netanal_missing_required_field_raises():
    bad = {k: v for k, v in NETANAL.items() if k != "src_ip"}
    with pytest.raises(KeyError):
        parse_netanal(bad)


def test_parse_dlp_maps_fields():
    e = parse_dlp(DLP)
    assert e.source == "dlp"
    assert e.id == "abc123"                       # giữ nguyên event.id của DLP
    assert e.event_type == "credit_card"
    assert e.severity == 80
    assert e.host == "lab-pc"
    assert e.src_ip is None
    assert "data/a.csv:7" in e.message
    assert e.extra["fingerprint"] == "f00d"


def test_dlp_event_does_not_carry_raw_value():
    # extra không chứa trường 'value' của DLP (chỉ giữ metadata)
    assert "value" not in parse_dlp(DLP).extra


def test_load_ndjson_isolates_bad_lines(tmp_path):
    p = write_lines(tmp_path, [
        json.dumps(NETANAL),
        "{ this is not json",
        "",                                       # dòng trống: bỏ qua, không phải lỗi
        json.dumps([1, 2, 3]),                    # JSON hợp lệ nhưng không phải object
        json.dumps({**NETANAL, "src_ip": "1.2.3.4"}),
    ])
    res = load_ndjson(p, "netanal")
    assert len(res.events) == 2
    assert res.error_count == 2
    assert res.lines_read == 4
    assert [n for n, _ in res.error_samples] == [2, 4]


def test_load_ndjson_dlp(tmp_path):
    res = load_ndjson(write_lines(tmp_path, [json.dumps(DLP)]), "dlp")
    assert len(res.events) == 1 and res.error_count == 0


def test_load_ndjson_unknown_source(tmp_path):
    with pytest.raises(ValueError):
        load_ndjson(write_lines(tmp_path, ["{}"]), "nope")