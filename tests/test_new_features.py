from pathlib import Path

from siem import db
from siem.cli import main
from siem.correlate import run_rule
from siem.rules import load_rules

ROOT = Path(__file__).parent.parent


def test_full_chain_triggers_every_rule(tmp_path):
    path = str(tmp_path / "demo.db")
    assert main(["simulate", str(ROOT / "scenarios/full_chain.yaml"), "--db", path]) == 0
    conn = db.connect(path)
    for rule in load_rules(ROOT / "rules"):
        assert len(run_rule(conn, rule)) == 1, rule.id


def test_status_and_note_survive_redetect(tmp_path):
    path = str(tmp_path / "demo.db")
    main(["simulate", str(ROOT / "scenarios/full_chain.yaml"), "--db", path])
    main(["detect", "--db", path, "--rules", str(ROOT / "rules")])
    conn = db.connect(path)
    aid = db.list_alerts(conn)[0]["id"]
    db.set_alert_status(conn, aid, "acknowledged", "đã xem")
    main(["detect", "--db", path, "--rules", str(ROOT / "rules")])
    a = db.get_alert(conn, aid)
    assert (a["status"], a["note"]) == ("acknowledged", "đã xem")
