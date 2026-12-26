"""Định nghĩa Event chuẩn hóa: dạng chung mà MỌI nguồn log phải đưa về."""
from dataclasses import dataclass, field
from typing import Any

# Thang severity chung 0-100 (giống ECS). netanal dùng chữ, DLP dùng số,
# nên phải quy về một thang để so sánh và sắp xếp được.
SEVERITY_BY_NAME = {"info": 10, "low": 25, "medium": 50, "high": 75, "critical": 100}
DEFAULT_SEVERITY = 50 # giá trị lạ/thiếu thì nhận mức trung bình
ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")

def severity_to_int(value: Any) -> int:
    """Chuỗi ('high') hoặc số (80) -> số nguyên 0-100."""
    if isinstance(value,bool): # bool là con của int, loại ra cho khỏi nhầm
        return DEFAULT_SEVERITY
    if isinstance(value, (int,float)):
        return max(0, min(100, int(value)))
    if isinstance(value, str):
        return SEVERITY_BY_NAME.get(value.strip().lower(), DEFAULT_SEVERITY)
    return DEFAULT_SEVERITY

def severity_label(score: int) -> str:
    """Số 0-100 -> nhãn để hiển thị trên dashboard."""
    if score >= 90:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"

@dataclass(frozen=True)
class Event:
    id: str # duy nhất, ổn định giữa các lần nạp (để chống nạp trùng)
    ts: float # epoch giây UTC (số thì truy vấn khoảng thời gian nhanh)
    source: str # "netanal" | "dlp" | ...
    event_type: str # ví dụ "port_scan_burst", "credit_card"
    severity: int # 0-100
    message: str # một câu người đọc được
    src_ip: str | None = None # DLP không có IP -> cho phép rỗng
    host: str | None = None # netanal không có host -> cho phép rỗng
    user: str | None = None
    mitre: str | None = None # mã kỹ thuật MITRE ATT&CK nếu nguồn có
    extra: dict[str, Any] = field(default_factory=dict) # phần còn lại của nguồn


@dataclass(frozen=True)
class Alert:
    """Một cảnh báo do luật correlation sinh ra, kèm bằng chứng (danh sách id event)."""
    id: str                      # ổn định: cùng luật + cùng đối tượng + cùng thời điểm bắt đầu
    rule_id: str
    title: str
    severity: int                # 0-100
    entity: str                  # đối tượng bị gom nhóm, ví dụ một địa chỉ IP
    first_ts: float
    last_ts: float
    event_ids: tuple[str, ...]   # các event làm bằng chứng
    mitre: str | None = None

    @property
    def event_count(self) -> int:
        return len(self.event_ids)