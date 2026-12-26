"""Đọc và kiểm tra luật correlation viết bằng YAML."""
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from siem.db import MATCHABLE
from siem.models import severity_to_int

GROUPABLE_KEYS = {"src_ip", "host", "user"} # luật được gom nhóm theo những trường này
COMMON_KEYS = {"id", "title","type","severity","mitre","group_by","window_seconds"}
ALLOWED_KEYS = {
    "threshold": COMMON_KEYS | {"match", "threshold"},
    "sequence": COMMON_KEYS | {"steps"},
    "aggregation": COMMON_KEYS | {"match", "threshold", "distinct"},
}
DISTINCT_KEYS = {"user", "src_ip", "host", "event_type"}
STEP_KEYS = {"match", "count"}

class RuleError(ValueError):
    """Luật viết sai. Thông báo luôn nói rõ file nào, lỗi gì."""

@dataclass(frozen=True)
class Step:
    match: dict[str, Any]
    count: int = 1 # cần bao nhiêu event khớp ở bước này

@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    type: str # "threshold" | "sequence"
    severity: int
    mitre: str | None
    group_by: str
    window_seconds: int
    steps: tuple[Step, ...] # threshold/aggregation: đúng 1 bước, count = ngưỡng
    distinct: str | None = None # aggregation: trường cần đếm giá trị khác nhau

def _fail(origin: str, message: str):
    raise RuleError(f"{origin}: {message}")

def _positive_int(value: Any, name: str, origin: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        _fail(origin, f"{name} must be a positive integer , got {value!r}")
    return value

def _parse_match(match: Any, origin: str) -> dict[str, Any]:
    if not isinstance(match, dict) or not match:
        _fail(origin, "match must be a non-empty mapping")
    bad = set(match) - MATCHABLE
    if bad:
        _fail(origin, f"cannot match on {sorted(bad)}; allowed: {sorted(MATCHABLE)}")
    return dict(match)

def parse_rule(data: dict, origin: str = "<rule>") -> Rule:
    kind = data.get("type")
    if kind not in ALLOWED_KEYS:
        _fail(origin, f"type must be one of {sorted(ALLOWED_KEYS)}, got{kind!r}")
    unknown = set(data) - ALLOWED_KEYS[kind]
    if unknown:
        _fail(origin, f"unknown key(s) {sorted(unknown)} for a {kind} rule")
    for key in ("id", "title","group_by", "window_seconds"):
        if key not in data:
            _fail(origin, f"missing required key {key!r}")
    if data["group_by"] not in GROUPABLE_KEYS:
        _fail(origin, f"group_by must be one of {sorted(GROUPABLE_KEYS)}, got {data['group_by']!r}")
    window = _positive_int(data["window_seconds"], "window_seconds", origin)

    distinct = data.get("distinct")
    if kind == "aggregation" and distinct not in DISTINCT_KEYS:
        _fail(origin, f"distinct must be one of {sorted(DISTINCT_KEYS)}, got {distinct!r}")

    if kind in ("threshold", "aggregation"):
        if "match" not in data or "threshold" not in data:
            _fail(origin, "a threshold/aggregation rule needs 'match' and 'threshold'")
        steps = (Step(_parse_match(data["match"], origin),
                    _positive_int(data["threshold"], "threshold", origin)),)

    else:
        raw = data.get("steps")
        if not isinstance(raw, list) or len(raw) < 2:
            _fail(origin, "a sequence rule needs 'steps' with at least 2 steps")
        parsed = []
        for i, step in enumerate(raw, start=1):
            if not isinstance(step, dict) or set(step) - STEP_KEYS or "match" not in step:
                _fail(origin, f"step {i} must be mapping with 'match' (and optional 'count')")
            parsed.append(Step(_parse_match(step["match"], origin),
                               _positive_int(step.get("count", 1), f"step {i} count", origin)))

        steps = tuple(parsed)
    return Rule(id=str(data["id"]), title=str(data["title"]), type=kind,
                severity=severity_to_int(data.get("severity")), mitre=data.get("mitre"),
                group_by=data["group_by"], window_seconds=window, steps=steps,
                distinct=distinct)

def load_rules(directory: str | Path) -> list[Rule]:
    """Đọc mọi file *.yaml / *.yml trong thư mục."""
    folder = Path(directory)
    if not folder.is_dir():
        raise RuleError(f"rules directory not found: {folder}")
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in sorted([*folder.glob("*.yaml"), *folder.glob("*.yml")]):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) # safe_load: KHÔNG chạy code
        except yaml.YAMLError as exc:
            raise RuleError(f"{path.name}: invalid YAML: {exc}") from exc
        if not isinstance(data,dict):
            _fail(path.name, "file must contain a mapping at the top level")
        rule = parse_rule(data, path.name)
        if rule.id in seen:
            _fail(path.name, f"duplicate rule id {rule.id!r} (also in {seen[rule.id]})")
        seen[rule.id] = path.name
        rules.append(rule)
    return rules


