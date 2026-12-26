"""Dựng event giả lập từ kịch bản tấn công viết bằng YAML (để demo và thử luật)."""
from pathlib import Path

import yaml

from siem.models import Event, severity_to_int
from siem.parsers import make_id


def load_scenario(path: str | Path, start: float) -> list[Event]:
    """Đọc kịch bản, trả về danh sách event bắt đầu từ thời điểm `start` (epoch)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    events: list[Event] = []
    ts = start
    for i, step in enumerate(data["steps"]):
        users = step.get("users") or [None]
        ts += step.get("delay_seconds", 0)
        for n in range(step.get("count", 1)):
            if n:
                ts += step.get("interval_seconds", 1)
            events.append(Event(
                id=make_id("sim", data["id"], start, i, n),
                ts=ts, source=step["source"], event_type=step["event_type"],
                severity=severity_to_int(step.get("severity")),
                message=f"[mô phỏng] {step.get('message', step['event_type'])}",
                src_ip=step.get("src_ip", data.get("src_ip")),
                host=step.get("host", data.get("host")),
                user=users[n % len(users)],
                extra={"simulated": True, "scenario": data["id"]},
            ))
    return events
