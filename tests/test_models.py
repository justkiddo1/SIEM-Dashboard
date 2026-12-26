from siem.models import DEFAULT_SEVERITY, Event, severity_label, severity_to_int


def test_severity_from_name():
    assert severity_to_int("high") == 75
    assert severity_to_int("MEDIUM") == 50      # không phân biệt hoa thường
    assert severity_to_int(" low ") == 25       # bỏ khoảng trắng thừa


def test_severity_from_number_is_clamped():
    assert severity_to_int(80) == 80
    assert severity_to_int(250) == 100
    assert severity_to_int(-5) == 0


def test_severity_unknown_gets_default():
    assert severity_to_int("weird") == DEFAULT_SEVERITY
    assert severity_to_int(None) == DEFAULT_SEVERITY
    assert severity_to_int(True) == DEFAULT_SEVERITY


def test_severity_label_thresholds():
    assert severity_label(100) == "critical"
    assert severity_label(75) == "high"
    assert severity_label(50) == "medium"
    assert severity_label(25) == "low"


def test_event_optional_fields_default_to_none():
    e = Event(id="x", ts=1.0, source="s", event_type="t", severity=50, message="m")
    assert e.src_ip is None and e.host is None and e.extra == {}