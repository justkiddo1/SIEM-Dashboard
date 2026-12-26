"""Lưu Event vào SQLite và các truy vấn thống kê cho dashboard."""
import json
import sqlite3
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from siem.models import Event,Alert,ALERT_STATUSES, severity_label

SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
        id         TEXT PRIMARY KEY,
        ts         REAL NOT NULL,
        source     TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity   INTEGER NOT NULL,
        message    TEXT NOT NULL,
        src_ip     TEXT,
        host       TEXT,
        user       TEXT,
        mitre      TEXT,
        extra      TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
    CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
    CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
    CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);
    
    CREATE TABLE IF NOT EXISTS alerts(
        id TEXT PRIMARY KEY,
        rule_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity INTEGER NOT NULL,
        mitre TEXT,
        entity TEXT NOT NULL,
        first_ts REAL NOT NULL,
        last_ts REAL NOT NULL,
        event_count INTEGER NOT NULL,
        event_ids TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'new',
        note TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
    CREATE INDEX IF NOT EXISTS idx_alerts_entity ON alerts(entity);
    CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(first_ts);
"""

# Tên cột KHÔNG thể truyền bằng dấu ? như giá trị, nên chỉ cho phép các cột trong danh sách này.
GROUPABLE = {"source", "event_type", "src_ip", "host", "severity"}
# Các cột mà luật được phép dùng để lọc event (cũng là tên cột nên phải có danh sách trắng).
MATCHABLE = {"source","event_type","src_ip","host","user"}

def connect(path: str | Path) -> sqlite3.Connection:
    """Mở (hoặc tạo) database và đảm bảo bảng/index đã có."""
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row # truy cập cột theo tên: row["ts"]
    conn.execute("PRAGMA journal_mode=WAL") # đọc và ghi không chặn nhau (API đọc khi đang nạp)
    conn.executescript(SCHEMA)
    # database tạo từ bản cũ chưa có cột note -> thêm vào, không mất dữ liệu
    if "note" not in {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}:
        conn.execute("ALTER TABLE alerts ADD COLUMN note TEXT NOT NULL DEFAULT ''")
    return conn

def insert_events(conn: sqlite3.Connection, events: Iterable[Event]) -> int:
    """Lưu event, bỏ qua event đã có (trùng id). Trả về số event MỚI thật sự được thêm."""
    rows = (
        (e.id, e.ts, e.source, e.event_type, e.severity, e.message,
        e.src_ip, e.host, e.user, e.mitre, json.dumps(e.extra, ensure_ascii=False))
        for e in events
    )
    before = conn.total_changes
    with conn: # một transaction: hoặc lưu hết, hoặc không lưu gì nếu giữa chừng có lỗi
        conn.executemany(
            "INSERT OR IGNORE INTO events"
            "(id, ts, source, event_type, severity, message, src_ip, host, user, mitre, extra)"
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows
        )
    return conn.total_changes - before

# ---------------------------------------------------------------- truy vấn
def _filters(*, source=None, event_type=None, src_ip=None, host=None, user=None,
            min_severity=None, since=None, until=None) -> tuple[list[str], list[Any]]:
    """Gom các điều kiện lọc thành (danh sách mệnh đề, danh sách giá trị)."""
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (("source", source), ("event_type",event_type),
                          ("src_ip", src_ip), ("host", host), ("user", user)):
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(value)
    if min_severity is not None:
        clauses.append("severity >= ?")
        params.append(min_severity)
    if since is not None:
        clauses.append("ts >= ?")
        params.append(since)
    if until is not None:
        clauses.append("ts < ?") # < chứ không <= để các khoảng thời gian liền nhau không trùng
        params.append(until)
    return clauses, params

def _where(clauses: list[str]) -> str:
    return (" WHERE " + " AND ".join(clauses)) if clauses else ""

def count_events(conn: sqlite3.Connection, **filters) -> int:
    clauses, params = _filters(**filters)
    sql = "SELECT COUNT(*) FROM events" + _where(clauses)
    return conn.execute(sql, params).fetchone()[0]

def time_range(conn: sqlite3.Connection, **filters) -> tuple[float, float] | None:
    """(ts nhỏ nhất, ts lớn nhất) của các event khớp bộ lọc, hoặc None nếu không có event nào."""
    clauses, params = _filters(**filters)
    sql = "SELECT MIN(ts), MAX(ts) FROM events" + _where(clauses)
    lo, hi = conn.execute(sql, params).fetchone()
    return None if lo is None else (lo,hi)

def counts_by(conn: sqlite3.Connection, column: str, limit: int=10, **filters) -> list[dict]:
    """Đếm event theo một cột, nhiều nhất trước. Bỏ qua giá trị rỗng (NULL)."""
    if column not in GROUPABLE:
        raise ValueError(f"cannot group by {column!r}: allowed: {sorted(GROUPABLE)}")
    clauses, params = _filters(**filters)
    clauses.append(f"{column} IS NOT NULL")
    sql = (f"SELECT {column} AS value, COUNT(*) AS n FROM events{_where(clauses)} "
           f"GROUP BY {column} ORDER BY n DESC, value LIMIT ?")
    return [dict(r) for r in conn.execute(sql, [*params, limit])]

def severity_breakdown(conn: sqlite3.Connection, **filters) -> list[dict]:
    """Số event theo nhãn mức độ (critical > high > medium > low), bỏ nhãn không có event."""
    labels: Counter = Counter()
    for r in counts_by(conn, "severity", limit=101, **filters):  # severity có tối đa 101 giá trị
        labels[severity_label(r["value"])] += r["n"]
    return [{"value": k, "n": labels[k]} for k in ("critical","high","medium","low") if labels[k]]

def events_per_bucket(conn: sqlite3.Connection, bucket_seconds: int = 3600,
                      **filters) -> list[dict]:
    """Số event theo từng khung thời gian (mặc định 1 giờ), cho biểu đồ timeline."""
    clauses, params = _filters(**filters)
    sql = ("SELECT CAST(ts / ? AS INTEGER) * ? AS bucket, COUNT(*) AS n "
           f"FROM events{_where(clauses)} GROUP BY bucket ORDER BY bucket")
    return [dict(r) for r in conn.execute(sql, [bucket_seconds, bucket_seconds, *params])]

def search_events(conn: sqlite3.Connection, limit: int = 100, offset: int = 0,
                  **filters) -> list[dict]:
    """Danh sách event (mới nhất trước), có lọc và phân trang."""
    clauses, params = _filters(**filters)
    sql = (f"SELECT * FROM events{_where(clauses)} "
           "ORDER BY ts DESC, id LIMIT ? OFFSET ?")
    out = []
    for r in conn.execute(sql, [*params, limit, offset]):
        d = dict(r)
        d["extra"] = json.loads(d["extra"]) # đã lưu dạng chuỗi JSON, trả lại dict
        out.append(d)
    return out

# ------------------------------------------------------- event cho engine luật
def _row_to_event(r: sqlite3.Row) -> Event:
    return Event(id=r["id"], ts=r["ts"], source=r["source"], event_type=r["event_type"],
                 severity=r["severity"], message=r["message"], src_ip=r["src_ip"],
                 host=r["host"], user=r["user"], mitre=r["mitre"], extra=json.loads(r["extra"]))

def fetch_events(conn: sqlite3.Connection, matches: list[dict]) -> list[Event]:
    """Event khớp BẤT KỲ điều kiện nào trong `matches`, sắp xếp theo thời gian.

    Mỗi điều kiện là dict {cột: giá trị hoặc [danh sách giá trị]}; các cột trong một
    điều kiện phải khớp đồng thời (AND), các điều kiện với nhau là OR.
    """
    found: dict[str, Event] = {}
    for match in matches:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in match.items():
            if column not in MATCHABLE:
                raise ValueError(f"cannot match on {column!r}; allowed: {sorted(MATCHABLE)}")
            values = value if isinstance(value, list) else [value]
            clauses.append(f"{column} IN ({', '.join('?' * len(values))})")
            params.extend(values)
        sql = f"SELECT * FROM events{_where(clauses)} ORDER BY ts, id"
        for r in conn.execute(sql, params):
            found[r["id"]] = _row_to_event(r)
    return sorted(found.values(), key=lambda e: (e.ts, e.id))

# ------------------------------------------------------------------- alerts
def _alert_filters(rule_id=None, entity=None, status=None) -> tuple[list[str], list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (("rule_id", rule_id), ("entity", entity), ("status", status)):
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(value)
    return clauses, params

def count_alerts(conn: sqlite3.Connection, **filters) -> int:
    clauses, params = _alert_filters(**filters)
    sql = "SELECT COUNT(*) FROM alerts" + _where(clauses)
    return conn.execute(sql, params).fetchone()[0]


def upsert_alerts(conn: sqlite3.Connection, alerts: Iterable[Alert]) -> int:
    """Lưu alert. Alert đã có (cùng id) thì cập nhật bằng chứng nhưng GIỮ NGUYÊN status.

    Trả về số alert MỚI.
    """
    rows = [(a.id, a.rule_id, a.title, a.severity, a.mitre, a.entity, a.first_ts, a.last_ts,
             a.event_count, json.dumps(list(a.event_ids))) for a in alerts]
    before = count_alerts(conn)
    with conn:
        conn.executemany(
            "INSERT INTO alerts "
            "(id, rule_id, title, severity, mitre, entity, first_ts, last_ts, event_count, event_ids) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET title = excluded.title, severity = excluded.severity, "
            "last_ts = excluded.last_ts, event_count = excluded.event_count, "
            "event_ids = excluded.event_ids",
            rows,
        )
    return count_alerts(conn) - before

def list_alerts(conn: sqlite3.Connection, rule_id: str | None = None, entity: str | None = None,
                status: str | None = None, limit: int = 100, offset: int=0) -> list[dict]:
    """Alert nghiêm trọng nhất trước, rồi theo thời gian."""
    clauses, params = _alert_filters(rule_id, entity, status)
    sql = (f"SELECT * FROM alerts{_where(clauses)} "
           "ORDER BY severity DESC, first_ts, id LIMIT ? OFFSET ?")
    return [_alert_row(r) for r in conn.execute(sql, [*params, limit, offset])]

def _alert_row(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["event_ids"] = json.loads(d["event_ids"])
    return d

ALERT_GROUPABLE = {"rule_id", "status"}


def alert_counts_by(conn: sqlite3.Connection, column: str) -> list[dict]:
    """Đếm alert theo luật hoặc theo trạng thái."""
    if column not in ALERT_GROUPABLE:
        raise ValueError(f"cannot group alerts by {column!r}; allowed: {sorted(ALERT_GROUPABLE)}")
    sql = f"SELECT {column} AS value, COUNT(*) AS n FROM alerts GROUP BY {column} ORDER BY n DESC, value"
    return [dict(r) for r in conn.execute(sql)]


def get_alert(conn: sqlite3.Connection, alert_id: str) -> dict | None:
    r = conn.execute("SELECT * FROM alerts WHERE id = ?", [alert_id]).fetchone()
    return None if r is None else _alert_row(r)


def set_alert_status(conn: sqlite3.Connection, alert_id: str, status: str,
                     note: str | None = None) -> bool:
    """Đổi trạng thái (và ghi chú, nếu có) của alert. Trả False nếu không có alert đó."""
    if status not in ALERT_STATUSES:
        raise ValueError(f"invalid status {status!r}; allowed: {list(ALERT_STATUSES)}")
    with conn:
        cur = conn.execute("UPDATE alerts SET status = ?, note = COALESCE(?, note) WHERE id = ?",
                           [status, note, alert_id])
    return cur.rowcount > 0


def get_events_by_ids(conn: sqlite3.Connection, ids: list[str]) -> list[dict]:
    """Các event theo danh sách id (bằng chứng của alert), theo thứ tự thời gian."""
    out: list[dict] = []
    for i in range(0, len(ids), 500):                     # SQLite giới hạn số dấu ? mỗi câu lệnh
        chunk = ids[i:i + 500]
        sql = f"SELECT * FROM events WHERE id IN ({', '.join('?' * len(chunk))})"
        for r in conn.execute(sql, chunk):
            d = dict(r)
            d["extra"] = json.loads(d["extra"])
            out.append(d)
    out.sort(key=lambda d: (d["ts"], d["id"]))
    return out



    