"""Engine correlation: chạy luật lên event trong database và sinh Alert."""
import sqlite3
from collections import defaultdict, deque

from siem import db
from siem.models import Alert, Event
from siem.parsers import make_id
from siem.rules import Rule, Step

def matches(event: Event, match: dict) -> bool:
    """Event có khớp điều kiện không? Giá trị là danh sách thì khớp một trong số đó."""
    for column, wanted in match.items():
        value = getattr(event, column)
        if not (value in wanted if isinstance(wanted, list) else value == wanted):
            return False
    return True

def find_bursts(events: list[Event], threshold: int, window: float) -> list[list[Event]]:
    """Threshold: >= `threshold` event trong `window` giây. `events` đã sắp xếp theo thời gian.

    Một đợt tấn công kéo dài chỉ cho MỘT alert: khi đã báo, event nào đến tiếp trong vòng
    `window` giây kể từ event cuối của alert thì được gộp vào alert đó.
    """
    bursts: list[list[Event]] = []
    recent : deque[Event] = deque()
    open_burst: list[Event] | None = None
    for ev in events:
        recent.append(ev)
        while ev.ts - recent[0].ts > window: # đẩy event quá cũ ra khỏi cửa sổ
            recent.popleft()
        if open_burst is not None:
            if ev.ts - open_burst[-1].ts <= window:
                open_burst.append(ev)
                continue
            bursts.append(open_burst)
            open_burst = None
        if len(recent) >= threshold:
            open_burst = list(recent)
    if open_burst is not None:
        bursts.append(open_burst)
    return bursts

def find_distinct(events: list[Event], field: str, threshold: int, window: float) -> list[list[Event]]:
    """Aggregation: >= `threshold` giá trị KHÁC NHAU của `field` trong `window` giây."""
    bursts: list[list[Event]] = []
    recent: deque[Event] = deque()
    open_burst: list[Event] | None = None
    for ev in events:
        if getattr(ev, field) is None:
            continue
        if open_burst is not None:
            if ev.ts - open_burst[-1].ts <= window:
                open_burst.append(ev)
                continue
            bursts.append(open_burst)
            open_burst = None
            recent.clear()  # event đã báo rồi thì không tính lại
        recent.append(ev)
        while ev.ts - recent[0].ts > window:
            recent.popleft()
        if len({getattr(e, field) for e in recent}) >= threshold:
            open_burst = list(recent)
    if open_burst is not None:
        bursts.append(open_burst)
    return bursts

def find_sequences(events: list[Event], steps: tuple[Step, ...], window: float) -> list[list[Event]]:
    """Sequence: các bước xảy ra ĐÚNG THỨ TỰ, mỗi bước đủ `count` event, tất cả trong `window` giây
    tính từ event đầu tiên. Trả về, với mỗi lần khớp, các event làm bằng chứng."""
    found: list[list[Event]] = []
    i = 0
    while i < len(events):
        if not matches(events[i], steps[0].match):
            i += 1
            continue
        start_ts = events[i].ts
        step, got, evidence, end = 0, 0, [], None
        for j in range(i, len(events)):
            ev = events[j]
            if ev.ts - start_ts > window:
                break
            if matches(ev, steps[step].match):
                evidence.append(ev)
                got += 1
                if got >= steps[step].count:
                    step, got = step + 1, 0
                    if step == len(steps):
                        end = j
                        break
        if end is None:
            i += 1 # thử bắt đầu từ event kế tiếp
        else:
            found.append(evidence)
            i = end + 1 # không cho hai alert chồng lên nhau
    return found

def run_rule(conn: sqlite3.Connection, rule: Rule) -> list[Alert]:
    """Chạy một luật lên toàn bộ database, trả về danh sách alert."""
    events = db.fetch_events(conn, [s.match for s in rule.steps])
    by_entity: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        key = getattr(ev, rule.group_by)
        if key is not None: # event không có IP/host/user thì không gom được
            by_entity[key].append(ev)

    alerts: list[Alert] = []
    for entity, evs in by_entity.items():
        if rule.type == "threshold":
            groups = find_bursts(evs, rule.steps[0].count, rule.window_seconds)
        elif rule.type == "aggregation":
            groups = find_distinct(evs, rule.distinct, rule.steps[0].count, rule.window_seconds)
        else:
            groups = find_sequences(evs, rule.steps, rule.window_seconds)
        for group in groups:
            alerts.append(Alert(
                id=make_id("alert", rule.id, entity, group[0].ts),
                rule_id=rule.id, title=rule.title, severity=rule.severity, mitre=rule.mitre,
                entity=entity, first_ts=group[0].ts, last_ts=group[-1].ts,
                event_ids = tuple(e.id for e in group),
            ))
    alerts.sort(key=lambda a: (a.first_ts, a.id))
    return alerts



    