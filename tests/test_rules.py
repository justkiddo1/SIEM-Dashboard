import pytest

from siem.rules import RuleError, load_rules, parse_rule

THRESHOLD = {
    "id": "brute", "title": "Brute force", "type": "threshold", "severity": 70, "mitre": "T1110",
    "group_by": "src_ip", "window_seconds": 60, "threshold": 10,
    "match": {"event_type": "ssh_failed_login"},
}
SEQUENCE = {
    "id": "seq", "title": "Fail then success", "type": "sequence", "severity": "high",
    "group_by": "src_ip", "window_seconds": 300,
    "steps": [{"match": {"event_type": "ssh_failed_login"}, "count": 5},
              {"match": {"event_type": "ssh_login_success"}}],
}


def test_parse_threshold_rule():
    r = parse_rule(THRESHOLD)
    assert r.type == "threshold" and r.window_seconds == 60
    assert len(r.steps) == 1 and r.steps[0].count == 10     # ngưỡng được lưu thành count của bước duy nhất
    assert r.mitre == "T1110"


def test_parse_sequence_rule_defaults_count_to_one_and_accepts_severity_word():
    r = parse_rule(SEQUENCE)
    assert [s.count for s in r.steps] == [5, 1]
    assert r.severity == 75                                  # "high" -> 75


@pytest.mark.parametrize("change, expected", [
    ({"type": "magic"}, "type must be"),
    ({"windows_seconds": 5}, "unknown key"),                 # gõ sai tên khóa phải bị bắt
    ({"window_seconds": 0}, "positive integer"),
    ({"window_seconds": "60"}, "positive integer"),
    ({"group_by": "severity"}, "group_by"),
    ({"threshold": 0}, "positive integer"),
    ({"match": {"message": "x"}}, "cannot match on"),
    ({"match": {}}, "non-empty"),
])
def test_invalid_threshold_rules(change, expected):
    with pytest.raises(RuleError, match=expected):
        parse_rule({**THRESHOLD, **change}, "t.yaml")


def test_missing_required_key():
    bad = {k: v for k, v in THRESHOLD.items() if k != "group_by"}
    with pytest.raises(RuleError, match="missing required key 'group_by'"):
        parse_rule(bad)


def test_sequence_needs_two_steps():
    with pytest.raises(RuleError, match="at least 2 steps"):
        parse_rule({**SEQUENCE, "steps": SEQUENCE["steps"][:1]})


def test_error_message_names_the_file():
    with pytest.raises(RuleError, match="my_rule.yaml"):
        parse_rule({**THRESHOLD, "type": "magic"}, "my_rule.yaml")


def test_load_rules_from_directory(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "id: a\ntitle: A\ntype: threshold\ngroup_by: src_ip\nwindow_seconds: 60\n"
        "threshold: 3\nmatch: {event_type: x}\n", encoding="utf-8")
    (tmp_path / "ghi_chu.txt").write_text("không phải luật", encoding="utf-8")
    assert [r.id for r in load_rules(tmp_path)] == ["a"]


def test_load_rules_rejects_duplicate_ids(tmp_path):
    body = ("id: same\ntitle: A\ntype: threshold\ngroup_by: src_ip\nwindow_seconds: 60\n"
            "threshold: 3\nmatch: {event_type: x}\n")
    (tmp_path / "a.yaml").write_text(body, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules(tmp_path)


def test_load_rules_invalid_yaml(tmp_path):
    (tmp_path / "a.yaml").write_text("id: [chưa đóng ngoặc", encoding="utf-8")
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rules(tmp_path)


def test_load_rules_missing_directory(tmp_path):
    with pytest.raises(RuleError, match="not found"):
        load_rules(tmp_path / "khong_co")