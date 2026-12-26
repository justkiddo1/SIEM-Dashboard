"""REST API cho dashboard (FastAPI). Chỉ đọc dữ liệu, ngoại trừ việc đổi trạng thái alert."""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from siem import db
from siem.models import ALERT_STATUSES, severity_label

# Địa chỉ dev server của frontend (Next.js) được phép gọi API từ trình duyệt
DEFAULT_ORIGINS = ["http://localhost:3000", "http://127.0.0.1:3000"]

def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")

def _to_epoch(dt: datetime | None) -> float | None:
    if dt is None:
        return None
    if dt.tzinfo is None: # không ghi múi giờ -> coi như UTC
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def _event_out(e: dict) -> dict:
    return {**e, "time": _iso(e["ts"]), "severity_label": severity_label(e["severity"])}

def _alert_out(a:dict, with_ids: bool = False) -> dict:
    out = {**a, "first_time": _iso(a["first_ts"]), "last_time": _iso(a["last_ts"]),
           "severity_label": severity_label(a["severity"])}
    if not with_ids:
        del out["event_ids"]
    return out

def event_filters(
    source: str | None = None,
    event_type: str | None = None,
    src_ip: str | None= None,
    host: str | None = None,
    user: str | None = None,
    min_severity: int | None = Query(None, ge=0, le=100),
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict:
    """Các tham số lọc dùng chung cho /api/events và /api/timeline."""
    raw = {"source": source, "event_type": event_type, "src_ip": src_ip, "host": host,
           "user": user, "min_severity": min_severity,
           "since": _to_epoch(since), "until": _to_epoch(until)}
    return {k: v for k,v in raw.items() if v is not None}

class AlertStatusUpdate(BaseModel):
    status: str
    note: str | None = Field(None, max_length=2000)

def create_app(db_path: str | Path = "siem.db", origins: list[str] | None = None) -> FastAPI:
    path=Path(db_path)
    app = FastAPI(title="Mini SIEM API", version="0.1.0")
    app.add_middleware(CORSMiddleware, allow_origins=origins or DEFAULT_ORIGINS,
                       allow_methods=["GET", "PATCH"], allow_headers=["*"])

    @contextmanager
    def open_db():
        """Mỗi request mở kết nối riêng và đóng lại (sqlite3 không dùng chung giữa các luồng)."""
        if not path.exists():
            raise HTTPException(status_code=503, detail="database not available")
        conn = db.connect(path)
        try:
            yield conn
        finally:
            conn.close()

    @app.get("/health")
    def health():
        with open_db() as conn:
            return {"status": "ok", "events": db.count_events(conn), "alerts": db.count_alerts(conn)}

    @app.get("/api/stats")
    def stats():
        with open_db() as conn:
            span = db.time_range(conn)
            return {
                "events": db.count_events(conn),
                "alerts": db.count_alerts(conn),
                "time_range": None if span is None else {"from": _iso(span[0]), "to": _iso(span[1])},
                "by_source": db.counts_by(conn, "source"),
                "by_severity": db.severity_breakdown(conn),
                "top_event_types": db.counts_by(conn, "event_type", limit=5),
                "top_src_ip": db.counts_by(conn, "src_ip", limit=5),
                "top_host": db.counts_by(conn, "host", limit=5),
                "alerts_by_rule": db.alert_counts_by(conn, "rule_id"),
                "alerts_by_status": db.alert_counts_by(conn, "status"), 
            }

    @app.get("/api/events")
    def list_events(filters: dict = Depends(event_filters),
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        with open_db() as conn:
            rows = db.search_events(conn, limit=limit, offset=offset, **filters)
            return {"total": db.count_events(conn, **filters), "limit": limit, "offset": offset,
                    "items": [_event_out(e) for e in rows]}

    @app.get("/api/timeline")
    def timeline(filters: dict = Depends(event_filters),
                 bucket_seconds: int = Query(3600, ge=60, le=604800)):
        with open_db() as conn:
            rows = db.events_per_bucket(conn, bucket_seconds, **filters)
            return [{"time": _iso(r["bucket"]), "n": r["n"]} for r in rows]

    @app.get("/api/alerts")
    def list_alerts(rule: str | None = None, entity: str | None = None, status: str | None = None,
                    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
        with open_db() as conn:
            rows = db.list_alerts(conn, rule_id=rule, entity=entity, status=status,
                                  limit=limit, offset=offset)
            total = db.count_alerts(conn, rule_id=rule, entity=entity, status=status)
            return {"total": total, "limit": limit, "offset": offset,
                    "items": [_alert_out(a) for a in rows]}

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: str):
        with open_db() as conn:
            alert = db.get_alert(conn, alert_id)
            if alert is None:
                raise HTTPException(status_code=404, detail="alert not found")
            out = _alert_out(alert)
            out["events"] = [_event_out(e) for e in db.get_events_by_ids(conn, alert["event_ids"])]
            return out

    @app.patch("/api/alerts/{alert_id}")
    def update_alert(alert_id: str, body: AlertStatusUpdate):
        if body.status not in ALERT_STATUSES:
            raise HTTPException(status_code=422,
                                detail=f"status must be one of {list(ALERT_STATUSES)}")
        with open_db() as conn:
            if not db.set_alert_status(conn, alert_id, body.status, body.note):
                raise HTTPException(status_code=404, detail="alert not found")
            return _alert_out(db.get_alert(conn, alert_id))

    @app.get("/api/pivot")
    def pivot(field: Literal["src_ip", "host", "user"], value: str,
              recent: int = Query(50, ge=1, le=500)):
        """Mọi thứ liên quan đến MỘT IP / host / user, xuyên mọi nguồn log."""
        filters = {field: value}
        with open_db() as conn:
            span = db.time_range(conn, **filters)
            return {
                "field": field, "value": value,
                "events": {
                    "total": db.count_events(conn, **filters),
                    "time_range": None if span is None else {"from": _iso(span[0]), "to": _iso(span[1])},
                    "by_source": db.counts_by(conn, "source", **filters),
                    "by_type": db.counts_by(conn, "event_type", limit=10, **filters),
                    "recent": [_event_out(e) for e in db.search_events(conn, limit=recent, **filters)],
                },
                "alerts": [_alert_out(a) for a in db.list_alerts(conn, entity=value, limit=100)],
            }

    return app