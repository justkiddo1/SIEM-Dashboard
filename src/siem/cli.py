import argparse
from datetime import datetime, timezone
import sys
from collections import Counter
from pathlib import Path

from siem import db
from siem.models import severity_label
from siem.parsers import load_source, source_names
from siem.correlate import run_rule
from siem.rules import RuleError, load_rules
from siem.simulate import load_scenario

DEFAULT_DB = "siem.db"
DEFAULT_RULES = "rules"

def _add_inputs(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "-i","--input",nargs=2, action="append", required=True,
        metavar=("SOURCE", "PATH"),
        help=f"nguồn và đường dẫn file, có thể lặp lại. SOURCE: {', '.join(sorted(source_names()))}",
    )
    p.add_argument("--year", type=int, default=None,
                   help="năm của log syslog (log không ghi năm); mặc định là năm hiện tại")

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="siem", description="Mini SIEM")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("summary", help="đọc file log, in thống kê (không lưu vào DB)")
    _add_inputs(p)

    p = sub.add_parser("load", help="đọc file log và lưu vào database")
    _add_inputs(p)
    p.add_argument("--db", default=DEFAULT_DB, help=f"đường dẫn database (mặc định {DEFAULT_DB})")

    p = sub.add_parser("stats", help="thống kê những gì đang có trong database")
    p.add_argument("--db", default=DEFAULT_DB, help=f"đường dẫn database (mặc định {DEFAULT_DB})")

    p = sub.add_parser("detect", help="chạy các luật correlation lên database và lưu alert")
    p.add_argument("--db", default=DEFAULT_DB, help=f"đường dẫn database (mặc định {DEFAULT_DB})")
    p.add_argument("--rules", default=DEFAULT_RULES,
                   help=f"thư mục chứa luật YAML (mặc định {DEFAULT_RULES})")

    p = sub.add_parser("simulate", help="nạp một kịch bản tấn công giả lập (sau đó chạy detect)")
    p.add_argument("scenario", help="file YAML, vd scenarios/full_chain.yaml")
    p.add_argument("--db", default="demo.db", help="database (mặc định demo.db, tách khỏi dữ liệu thật)")

    p = sub.add_parser("serve", help="chạy API cho dashboard")
    p.add_argument("--db", default=DEFAULT_DB, help=f"đường dẫn database (mặc định {DEFAULT_DB})")
    p.add_argument("--host", default="127.0.0.1",
                   help="địa chỉ lắng nghe (mặc định 127.0.0.1: chỉ máy này truy cập được)")
    p.add_argument("--port", type=int, default=8000, help="cổng (mặc định 8000)")

    p = sub.add_parser("alerts", help="xem các alert đã phát hiện")
    p.add_argument("--db", default=DEFAULT_DB, help=f"đường dẫn database (mặc định {DEFAULT_DB})")
    p.add_argument("--rule", help="chỉ xem alert của một luật (theo id)")
    p.add_argument("--limit", type=int, default=20, help="số alert tối đa (mặc định 20)")
    return parser

def _check_inputs(inputs: list[list[str]]) -> list[tuple[str, Path]] | None:
    """Kiểm tra hết nguồn và đường dẫn TRƯỚC khi làm gì. Sai chỗ nào thì in lỗi, trả None."""
    checked = []
    for source, path_str in inputs:
        path = Path(path_str)
        if source not in source_names():
            print(f"Error: unknown source {source!r} (available: {', '.join(sorted(source_names()))})",
                  file=sys.stderr)
            return None
        if not path.exists():
            print(f"Error: path does not exist: {path}", file=sys.stderr)
            return None
        checked.append((source, path))
    return checked

def _skipped(res) -> str:
    return f", {res.lines_skipped} skipped" if res.lines_skipped else ""

def _print_errors(res) -> None:
    for line_no, reason in res.error_samples:
        print(f" line {line_no}: {reason}", file=sys.stderr)

def cmd_summary(args) -> int:
    checked = _check_inputs(args.input)
    if checked is None:
        return 2
    total_errors = 0
    for source, path in checked:
        res = load_source(path, source,args.year)
        total_errors += res.error_count
        print(f"[{source}] {path}: {len(res.events)} events, {res.error_count} errors" + _skipped(res))
        by_sev = Counter(severity_label(e.severity) for e in res.events)
        by_type = Counter(e.event_type for e in res.events)
        if by_sev:
            print(" severity : " + ", ".join(f"{k}={v}" for k,v in by_sev.most_common()))
            print(" top types: " + ", ".join(f"{k}={v}" for k,v in by_type.most_common()))
        _print_errors(res)
    # giống DLP_Lab: có dòng lỗi thì trả 3 để script/CI nhận biết
    return 3 if total_errors else 0

def cmd_load(args) -> int:
    checked = _check_inputs(args.input)
    if checked is None:
        return 2
    conn = db.connect(args.db)
    total_erroes = 0
    try:
        for source, path in checked:
            res = load_source(path, source,args.year)
            total_erroes += res.error_count
            new = db.insert_events(conn, res.events)
            dup = len(res.events) - new
            print(f"[{source}] {path}: {len(res.events)} read, {new} new, "
                  f"{dup} duplicate(s) ignored, {res.error_count} errors" + _skipped(res))
            _print_errors(res)
        print(f"siem: {db.count_events(conn)} events in {args.db}")
    finally:
        conn.close()
    return 3 if total_erroes else 0

def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")

def cmd_stats(args) -> int:
    path = Path(args.db)
    if not path.exists(): # connect() sẽ âm thầm tạo DB rỗng, nên kiểm tra trước
        print(f"Error: database does not exist: {path}", file=sys.stderr)
        return 2
    conn = db.connect(path)
    try:
        print(f"{db.count_events(conn)} events in {path}")
        span = db.time_range(conn)
        if span is None:
            return 0
        print(f"time range: {_fmt_ts(span[0])} -> {_fmt_ts(span[1])}")

        def line(title: str, rows: list[dict]) -> None:
            print(f" {title:<11}: " + ", ".join(f"{r['value']}={r['n']}" for r in rows))

        line("by source", db.counts_by(conn, "source"))
        labels: Counter = Counter()
        for r in db.counts_by(conn, "severity", limit=101):  # severity có tối đa 101 giá trị 0-100
            labels[severity_label(r["value"])] += r["n"]
        line("by severity", [{"value": k, "n": v} for k,v in labels.most_common()])
        line("top_types", db.counts_by(conn, "event_type", limit=5))
        line("top src_ip", db.counts_by(conn, "src_ip", limit=5))
        line("top host", db.counts_by(conn, "host", limit=5))
    finally:
        conn.close()
    return 0

def cmd_detect(args) -> int:
    path = Path(args.db)
    if not path.exists():
        print(f"Error: database does not exist: {path}", file=sys.stderr)
        return 2
    try:
        rules = load_rules(args.rules)
    except RuleError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not rules:
        print(f"Error: no rule files (*.yaml) found in {args.rules}", file=sys.stderr)
        return 2
    conn = db.connect(path)
    try:
        total_new = 0
        for rule in rules:
            alerts = run_rule(conn, rule)
            new = db.upsert_alerts(conn, alerts)
            total_new += new
            print(f"[{rule.id}] {len(alerts)} alert(s), {new} new")
        print(f"siem: {db.count_alerts(conn)} alerts in {path} ({total_new} new)")
    finally:
        conn.close()
    return 0


def cmd_alerts(args) -> int:
    path = Path(args.db)
    if not path.exists():
        print(f"Error: database does not exist: {path}", file=sys.stderr)
        return 2
    conn = db.connect(path)
    try:
        print(f"{db.count_alerts(conn)} alerts in {path}")
        for a in db.list_alerts(conn, rule_id=args.rule, limit=args.limit):
            print(f"{severity_label(a['severity']):<8} {a['rule_id']:<24} {a['entity']:<16} "
                  f"{_fmt_ts(a['first_ts'])} -> {_fmt_ts(a['last_ts'])}  "
                  f"events={a['event_count']}  {a['mitre'] or '-'}  [{a['status']}]")
    finally:
        conn.close()
    return 0

def cmd_simulate(args) -> int:
    path = Path(args.scenario)
    if not path.exists():
        print(f"Error: path does not exist: {path}", file=sys.stderr)
        return 2
    events = load_scenario(path, datetime.now(timezone.utc).timestamp() - 3600)
    conn = db.connect(args.db)
    try:
        print(f"siem: {db.insert_events(conn, events)} simulated events -> {args.db}")
    finally:
        conn.close()
    return 0

def cmd_serve(args) -> int:
    path = Path(args.db)
    if not path.exists():
        print(f"Error: database does not exist: {path}", file=sys.stderr)
        return 2
    import uvicorn
    from siem.api import create_app
    uvicorn.run(create_app(path), host=args.host, port=args.port)
    return 0

COMMANDS = {"summary": cmd_summary, "load": cmd_load, "stats": cmd_stats,
            "detect": cmd_detect, "alerts": cmd_alerts, "simulate": cmd_simulate, "serve": cmd_serve}

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return COMMANDS[args.command](args)