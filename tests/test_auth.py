from datetime import datetime, timezone

import pytest

from siem.parsers import load_source, parse_auth_line, source_names

FAILED = "Nov 19 10:05:12 web01 sshd[1234]: Failed password for root from 45.151.183.179 port 52114 ssh2"
INVALID = ("Nov 19 10:05:14 web01 sshd[1235]: "
           "Failed password for invalid user admin from 45.151.183.179 port 52120 ssh2")
ACCEPTED = ("Nov 19 10:09:30 web01 sshd[1300]: "
            "Accepted publickey for alice from 10.0.0.11 port 40022 ssh2: ED25519 SHA256:abc")
CRON = "Nov 19 10:10:01 web01 CRON[77]: pam_unix(cron:session): session opened for user root(uid=0)"
CLOSED = "Nov 19 10:10:05 web01 sshd[1400]: Connection closed by 10.0.0.11 port 40022 [preauth]"


def epoch(*args):
    return datetime(*args, tzinfo=timezone.utc).timestamp()


def test_failed_login_fields():
    e = parse_auth_line(FAILED, 2026)
    assert e.source == "auth" and e.event_type == "ssh_failed_login"
    assert e.src_ip == "45.151.183.179" and e.user == "root" and e.host == "web01"
    assert e.ts == epoch(2026, 11, 19, 10, 5, 12)
    assert e.extra == {"method": "password", "port": 52114, "pid": 1234, "invalid_user": False}


def test_invalid_user_is_flagged_and_user_name_is_clean():
    e = parse_auth_line(INVALID, 2026)
    assert e.user == "admin"                      # không dính chữ "invalid user"
    assert e.extra["invalid_user"] is True


def test_accepted_login():
    e = parse_auth_line(ACCEPTED, 2026)
    assert e.event_type == "ssh_login_success"
    assert e.user == "alice" and e.src_ip == "10.0.0.11"
    assert e.severity < parse_auth_line(FAILED, 2026).severity


def test_year_is_applied():
    assert parse_auth_line(FAILED, 2025).ts == epoch(2025, 11, 19, 10, 5, 12)


def test_single_digit_day_is_padded_with_spaces():
    line = "Nov  5 01:02:03 web01 sshd[9]: Failed password for root from 1.2.3.4 port 22 ssh2"
    assert parse_auth_line(line, 2026).ts == epoch(2026, 11, 5, 1, 2, 3)


def test_non_login_lines_are_ignored():
    assert parse_auth_line(CRON, 2026) is None
    assert parse_auth_line(CLOSED, 2026) is None
    assert parse_auth_line("hoàn toàn không phải syslog", 2026) is None


def test_impossible_date_raises():
    line = "Feb 30 10:00:00 web01 sshd[9]: Failed password for root from 1.2.3.4 port 22 ssh2"
    with pytest.raises(ValueError):
        parse_auth_line(line, 2026)


def test_id_is_stable_and_depends_on_year():
    assert parse_auth_line(FAILED, 2026).id == parse_auth_line(FAILED, 2026).id
    assert parse_auth_line(FAILED, 2026).id != parse_auth_line(FAILED, 2025).id


def test_load_source_auth_counts_events_skipped_and_errors(tmp_path):
    bad = "Feb 30 10:00:00 web01 sshd[9]: Failed password for root from 1.2.3.4 port 22 ssh2"
    p = tmp_path / "auth.log"
    p.write_text("\n".join([FAILED, CRON, ACCEPTED, "", CLOSED, bad]) + "\n", encoding="utf-8")
    res = load_source(p, "auth", 2026)
    assert len(res.events) == 2
    assert res.lines_skipped == 2
    assert res.error_count == 1
    assert res.error_samples[0][0] == 6          # dòng số 6 là dòng hỏng


def test_auth_is_a_registered_source():
    assert "auth" in source_names()