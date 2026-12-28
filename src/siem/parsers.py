"""Adapter: chuyển một dòng log của từng nguồn thành Event chuẩn hóa.

Mỗi nguồn một hàm parse_xxx(obj: dict) -> Event. Thêm nguồn mới chỉ cần
viết thêm một hàm và đăng ký vào PARSERS, không phải sửa chỗ khác.
"""

import hashlib
import json
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from siem.models import Event, severity_to_int

def iso_to_epoch(value:str) -> float:
    """'2026-11-25T10:00:00+00:00' hoặc '...Z' -> epoch giây UTC."""
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def make_id(*parts: Any) -> str:
    """ID tất định: cùng đầu vào luôn ra cùng ID (băm sha256, lấy 16 ký tự)."""
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

def _pick(obj: dict, keys: tuple[str, ...]) -> dict[str, Any]:
    """Lấy các khóa có trong obj (bỏ khóa thiếu/None) để nhét vào extra."""
    return {k: obj[k] for k in keys if obj.get(k) is not None}

# ------------------------------------------------------------------ netanal
def parse_netanal(obj: dict) -> Event:
    """Một dòng NDJSON của netanal (dict phẳng) -> Event."""
    rule_id = obj["rule_id"] # thiếu 3 trường này -> KeyError -> tính là dòng lỗi
    src_ip = obj["src_ip"]
    first_seen = obj["first_seen"]
    return Event(
        # netanal không có id sẵn: tự băm từ các trường bất biến của cảnh báo
        id = make_id("netanal", rule_id, src_ip, first_seen, obj.get("source_file","")),
        ts = iso_to_epoch(first_seen),
        source="netanal",
        event_type = rule_id,
        severity= severity_to_int(obj.get("severity")),
        message=(f"{rule_id} from {src_ip}: {obj.get('distinct_targets', '?')} targets, "
                 f"{obj.get('syn_count', '?')} SYN"),
        src_ip = src_ip,
        mitre=obj.get("mitre_technique"),
        extra=_pick(obj, ("last_seen", "duration_seconds", "distinct_targets",
                          "syn_count", "source_file")),
    )

# ---------------------------------------------------------------------- dlp
def parse_dlp(obj: dict) -> Event:
    """Một dòng JSONL ECS của DLP_Lab (dict lồng nhau) -> Event."""
    event, rule = obj["event"], obj["rule"]
    file_, dlp = obj.get("file", {}), obj.get("dlp", {})
    name = rule.get("name", rule["id"])
    return Event(
        id=event["id"],
        ts= iso_to_epoch(obj["@timestamp"]),
        source="dlp",
        event_type=rule["id"],
        severity=severity_to_int(event.get("severity")),
        message=f"{name} in {file_.get('path', '?')}:{dlp.get('line', '?')}",
        host=obj.get("host", {}).get("name"),
        extra=_pick({"file_path": file_.get("path"), **dlp},
                    ("file_path", "line", "column", "confidence", "fingerprint")),
    )

# --------------------------------------------------------------------- auth
# Log syslog KHÔNG ghi năm và múi giờ -> phải được cung cấp từ ngoài (year), coi như UTC.
MONTHS = {m: i for i,m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], start=1
)}

# Nov  5 10:01:02 web01 sshd[1234]: <msg>
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

def parse_auth_line(line: str, year: int) -> Event | None:
    """Một dòng auth.log (sshd) -> Event; trả None nếu không phải dòng đăng nhập."""
    m = SYSLOG_RE.match(line)
    if m is None:
        return None
    msg = m["msg"]
    failed, accepted = FAILED_RE.match(msg), ACCEPTED_RE.match(msg)
    if failed is None and accepted is None: # sshd nhưng không phải đăng nhập (vd: Connection closed)
        return None

    h,mi, sec = (int(x) for x in m["time"].split(":"))
    ts = datetime(year, MONTHS[m["mon"]], int(m["day"]), h, mi, sec,
                  tzinfo=timezone.utc).timestamp()  # ngày không tồn tại (Feb 30) -> ValueError

    hit = failed or accepted
    extra = {"method": hit["method"], "port": int(hit["port"]), "pid": int(m["pid"])}
    if failed:
        extra["invalid_user"] = failed["invalid"] is not None
    return Event(
        id = make_id("auth", year, line.strip()),
        ts =ts,
        source="auth",
        event_type="ssh_failed_login" if failed else "ssh_login_success",
        severity=30 if failed else 10,
        message=f"{'Failed' if failed else 'Accepted'} {hit['method']} for {hit['user']} from {hit['ip']}",
        src_ip=hit["ip"],
        host=m["host"],
        user = hit["user"],
        extra=extra,
    )

# ----------------------------------------------------------------- honeypot
def parse_honeypot(obj: dict) -> Event:
    """Một event của honeypot (export_ndjson.py) -> Event."""
    data = obj.get("service_data") or {}
    tags = obj.get("tags") or []
    techniques = [t for t in tags if t.startswith("T")]
    kind = obj["event_type"]                      # vd "command.input"
    service = obj["service_type"]

    if "T1105" in techniques:                     # tải công cụ từ ngoài vào
        severity, mitre = 75, "T1105"
    else:
        severity = 25 if kind in ("connect", "disconnect") else 50
        mitre = techniques[0] if techniques else None

    detail = data.get("command") or data.get("username") or ""
    return Event(
        id=obj["id"],
        ts=iso_to_epoch(obj["timestamp"]),
        source="honeypot",
        # tiền tố riêng: honeypot nhận mọi mật khẩu, không được tính là ssh_login_success
        event_type="honeypot_" + kind.replace(".", "_"),
        severity=severity,
        message=f"{service} {kind} from {obj['source_ip']} {detail}".strip(),
        src_ip=obj["source_ip"],
        host=obj.get("sensor_id"),
        user=data.get("username"),
        mitre=mitre,
        extra={"service": service, "session_id": obj.get("session_id"),
               "techniques": techniques},
    )

Parser = Callable[[dict], Event]
PARSERS: dict[str, Parser] = {
    "netanal": parse_netanal,
    "dlp": parse_dlp,
    "honeypot": parse_honeypot,
}

# Nguồn dạng văn bản thô (không phải JSON): hàm nhận (dòng, năm)
TEXT_PARSERS: dict[str, Callable[[str, int], Event | None]] = {
    "auth": parse_auth_line
}

# ------------------------------------------------------------------- nạp file
@dataclass
class LoadResult:
    events: list[Event] = field(default_factory=list)
    lines_read: int = 0 # số dòng không rỗng đã thử parse
    lines_skipped: int = 0 # dòng hợp lệ nhưng không phải event cần quan tâm
    error_count: int = 0
    error_samples: list[tuple[int, str]] = field(default_factory=list) # (số dòng, lý do)

def _load(path: Path, handle: Callable[[str], Event | None],
          max_error_samples: int) -> LoadResult:
    """Vòng lặp đọc file dùng chung: handle(line) trả Event, hoặc None nếu bỏ qua dòng đó.

    Một dòng hỏng KHÔNG làm sập cả lần nạp: bắt lỗi từng dòng, đếm lại,
    giữ vài mẫu để người dùng biết dòng nào hỏng.
    """
    result = LoadResult()
    with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:                      # dòng trống không phải lỗi
                continue
            result.lines_read += 1
            try:
                event = handle(line)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                result.error_count += 1
                if len(result.error_samples) < max_error_samples:
                    result.error_samples.append((line_no, f"{type(exc).__name__}: {exc}"))
                continue
            if event is None:
                result.lines_skipped += 1
            else:
                result.events.append(event)
    return result


def load_ndjson(path: Path, source: str, max_error_samples: int = 20) -> LoadResult:
    """Đọc file NDJSON/JSONL, mỗi dòng một event."""
    parser = PARSERS.get(source)
    if parser is None:
        raise ValueError(f"unknown source {source!r}; available: {sorted(PARSERS)}")

    def handle(line: str) -> Event:
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError("line is not a JSON object")
        return parser(obj)

    return _load(path, handle, max_error_samples)


def load_source(path: Path, source: str, year: int | None = None,
                max_error_samples: int = 20) -> LoadResult:
    """Nạp file của BẤT KỲ nguồn nào: tự chọn cách đọc theo tên nguồn."""
    text_parser = TEXT_PARSERS.get(source)
    if text_parser is None:
        return load_ndjson(path, source, max_error_samples)
    year = year or datetime.now(timezone.utc).year
    return _load(path, lambda line: text_parser(line, year), max_error_samples)


def source_names() -> list[str]:
    return sorted([*PARSERS, *TEXT_PARSERS])