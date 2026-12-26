import json

from siem.cli import main
from tests.test_parsers import DLP, NETANAL


def make(tmp_path, name, lines):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(p)


def test_summary_ok_returns_0(tmp_path, capsys):
    n = make(tmp_path, "n.ndjson", [json.dumps(NETANAL)])
    d = make(tmp_path, "d.jsonl", [json.dumps(DLP)])
    assert main(["summary", "-i", "netanal", n, "-i", "dlp", d]) == 0
    out = capsys.readouterr().out
    assert "[netanal]" in out and "1 events, 0 errors" in out
    assert "[dlp]" in out


def test_summary_with_bad_line_returns_3(tmp_path, capsys):
    n = make(tmp_path, "n.ndjson", [json.dumps(NETANAL), "garbage"])
    assert main(["summary", "-i", "netanal", n]) == 3
    assert "line 2" in capsys.readouterr().err


def test_summary_missing_path_returns_2(tmp_path, capsys):
    missing = tmp_path / "nope"
    assert main(["summary", "-i", "netanal", str(missing)]) == 2
    assert str(missing) in capsys.readouterr().err


def test_summary_unknown_source_returns_2(tmp_path, capsys):
    n = make(tmp_path, "n.ndjson", [json.dumps(NETANAL)])
    assert main(["summary", "-i", "bogus", n]) == 2
    assert "unknown source" in capsys.readouterr().err

def test_load_twice_does_not_duplicate(tmp_path, capsys):
    n = make(tmp_path, "n.ndjson", [json.dumps(NETANAL)])
    dbfile = str(tmp_path / "t.db")
    assert main(["load", "--db", dbfile, "-i", "netanal", n]) == 0
    assert "1 new" in capsys.readouterr().out
    assert main(["load", "--db", dbfile, "-i", "netanal", n]) == 0
    out = capsys.readouterr().out
    assert "0 new" in out and "1 duplicate(s) ignored" in out
    assert "1 events in" in out


def test_load_bad_line_returns_3_but_keeps_good_lines(tmp_path, capsys):
    n = make(tmp_path, "n.ndjson", [json.dumps(NETANAL), "garbage"])
    dbfile = str(tmp_path / "t.db")
    assert main(["load", "--db", dbfile, "-i", "netanal", n]) == 3
    assert "1 new" in capsys.readouterr().out


def test_load_missing_input_creates_no_db(tmp_path):
    dbfile = tmp_path / "t.db"
    assert main(["load", "--db", str(dbfile), "-i", "netanal", str(tmp_path / "nope")]) == 2
    assert not dbfile.exists()


def test_stats_shows_counts(tmp_path, capsys):
    n = make(tmp_path, "n.ndjson", [json.dumps(NETANAL)])
    dbfile = str(tmp_path / "t.db")
    main(["load", "--db", dbfile, "-i", "netanal", n])
    capsys.readouterr()
    assert main(["stats", "--db", dbfile]) == 0
    out = capsys.readouterr().out
    assert "1 events" in out and "netanal=1" in out and "45.151.183.179=1" in out


def test_stats_missing_db_returns_2(tmp_path, capsys):
    missing = tmp_path / "nope.db"
    assert main(["stats", "--db", str(missing)]) == 2
    assert str(missing) in capsys.readouterr().err
    assert not missing.exists()

RULE_YAML = ("id: brute\ntitle: Brute\ntype: threshold\nseverity: 70\nmitre: T1110\n"
             "group_by: src_ip\nwindow_seconds: 60\nthreshold: 3\n"
             "match: {event_type: ssh_failed_login}\n")


def _auth_db(tmp_path):
    lines = [f"Nov 19 10:00:0{i} web01 sshd[{i}]: Failed password for root from 6.6.6.6 port 22 ssh2"
             for i in range(4)]
    log = tmp_path / "auth.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    dbfile = str(tmp_path / "t.db")
    assert main(["load", "--db", dbfile, "--year", "2026", "-i", "auth", str(log)]) == 0
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "brute.yaml").write_text(RULE_YAML, encoding="utf-8")
    return dbfile, str(rules)


def test_detect_and_alerts(tmp_path, capsys):
    dbfile, rules = _auth_db(tmp_path)
    capsys.readouterr()
    assert main(["detect", "--db", dbfile, "--rules", rules]) == 0
    assert "[brute] 1 alert(s), 1 new" in capsys.readouterr().out
    assert main(["detect", "--db", dbfile, "--rules", rules]) == 0          # chạy lại không nhân đôi
    assert "[brute] 1 alert(s), 0 new" in capsys.readouterr().out
    assert main(["alerts", "--db", dbfile]) == 0
    out = capsys.readouterr().out
    assert "1 alerts" in out and "6.6.6.6" in out and "T1110" in out


def test_detect_bad_rule_returns_2(tmp_path, capsys):
    dbfile, rules = _auth_db(tmp_path)
    (tmp_path / "rules" / "bad.yaml").write_text("id: x\ntype: magic\n", encoding="utf-8")
    assert main(["detect", "--db", dbfile, "--rules", rules]) == 2
    assert "bad.yaml" in capsys.readouterr().err


def test_detect_missing_db_returns_2(tmp_path, capsys):
    assert main(["detect", "--db", str(tmp_path / "nope.db"), "--rules", str(tmp_path)]) == 2
    assert "does not exist" in capsys.readouterr().err

def test_load_auth_with_year(tmp_path, capsys):
    from tests.test_auth import ACCEPTED, CRON, FAILED
    p = tmp_path / "auth.log"
    p.write_text("\n".join([FAILED, ACCEPTED, CRON]) + "\n", encoding="utf-8")
    dbfile = str(tmp_path / "t.db")
    assert main(["load", "--db", dbfile, "--year", "2026", "-i", "auth", str(p)]) == 0
    out = capsys.readouterr().out
    assert "2 read, 2 new" in out and "1 skipped" in out