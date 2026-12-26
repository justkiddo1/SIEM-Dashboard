#!/usr/bin/env python3
"""Sinh auth.log GIẢ (sshd, định dạng syslog) có gài sẵn các cuộc tấn công để thử luật correlation.

Chỉ dùng thư viện chuẩn của Python.

Đọc file cảnh báo của netanal để lấy IP và thời điểm quét thật, rồi dựng kịch bản:
  1. scan_then_bruteforce : IP đã quét cổng (port_scan_burst) rồi brute force SSH ngay sau đó
                            (IP đầu tiên còn đăng nhập thành công = bị chiếm tài khoản)
  2. bruteforce_only      : IP lạ (dải TEST-NET, không có trong netanal) brute force SSH
  3. đăng nhập bình thường của vài người dùng nội bộ, thỉnh thoảng gõ nhầm mật khẩu 1-2 lần
     (luật KHÔNG được báo những trường hợp này)
  4. dòng nhiễu (cron, sshd ngắt kết nối) mà parser phải bỏ qua

Ghi thêm <out>.manifest.json: đáp án những gì đã gài.

Ví dụ:
  python tools/gen_logs.py --alerts data/alerts.ndjson --out data/auth.log
Khi nạp: python -m siem load -i auth data/auth.log --year <năm của pcap>
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
HOST = "web01"
ATTACK_USERS = ["admin", "test", "oracle", "ubuntu", "postgres", "user", "git", "guest"]
BENIGN = {"alice": "10.0.0.11", "bob": "10.0.0.12", "carol": "10.0.0.23", "dave": "10.0.0.31"}


# ---------------------------------------------------------------- tiện ích
def to_dt(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def syslog(ts: datetime, proc: str, pid: int, msg: str) -> tuple[datetime, str]:
    # syslog đệm ngày bằng dấu cách ("Nov  5"), không ghi năm
    line = f"{MONTHS[ts.month - 1]} {ts.day:2d} {ts:%H:%M:%S} {HOST} {proc}[{pid}]: {msg}"
    return ts, line


def port(rng: random.Random) -> int:
    return rng.randint(1024, 65535)


def pid(rng: random.Random) -> int:
    return rng.randint(1000, 99999)


def failed(rng, ts, user, ip, valid: bool):
    who = user if valid else f"invalid user {user}"
    return syslog(ts, "sshd", pid(rng), f"Failed password for {who} from {ip} port {port(rng)} ssh2")


def accepted(rng, ts, user, ip, method="password"):
    tail = ": ED25519 SHA256:" + "".join(rng.choices("abcdefghijklmnop", k=12)) if method == "publickey" else ""
    return syslog(ts, "sshd", pid(rng), f"Accepted {method} for {user} from {ip} port {port(rng)} ssh2{tail}")


def load_alerts(path: Path) -> list[dict]:
    alerts = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            if isinstance(obj, dict) and "src_ip" in obj and "first_seen" in obj:
                alerts.append(obj)
    return alerts


# ---------------------------------------------------------------- kịch bản
def bruteforce(rng, start: datetime, ip: str, n: int, succeed: bool):
    """n lần thất bại cách nhau 1-4 giây (nhanh = máy làm), tùy chọn kết thúc bằng thành công."""
    lines, ts = [], start
    for _ in range(n):
        user = rng.choice(["root", "root", *ATTACK_USERS])   # root hay bị thử nhiều nhất
        lines.append(failed(rng, ts, user, ip, valid=(user == "root")))
        ts += timedelta(seconds=rng.randint(1, 4))
    if succeed:
        lines.append(accepted(rng, ts, "root", ip))
    return lines


def benign_session(rng, ts: datetime):
    user = rng.choice(list(BENIGN))
    ip = BENIGN[user]
    lines = []
    if rng.random() < 0.15:   # gõ nhầm mật khẩu 1-2 lần rồi đăng nhập được
        for _ in range(rng.randint(1, 2)):
            lines.append(failed(rng, ts, user, ip, valid=True))
            ts += timedelta(seconds=rng.randint(3, 10))
    method = "publickey" if rng.random() < 0.7 else "password"
    lines.append(accepted(rng, ts, user, ip, method))
    return lines


def noise(rng, ts: datetime):
    ip = rng.choice(list(BENIGN.values()))
    kind = rng.choice(["cron", "closed", "disconnect"])
    if kind == "cron":
        return syslog(ts, "CRON", pid(rng), "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
    if kind == "closed":
        return syslog(ts, "sshd", pid(rng), f"Connection closed by {ip} port {port(rng)} [preauth]")
    return syslog(ts, "sshd", pid(rng), f"Received disconnect from {ip} port {port(rng)}:11: Bye Bye [preauth]")


# ---------------------------------------------------------------- chương trình chính
def main() -> None:
    ap = argparse.ArgumentParser(description="Sinh auth.log giả để thử luật correlation")
    ap.add_argument("--alerts", default="data/alerts.ndjson", help="file NDJSON cảnh báo của netanal")
    ap.add_argument("--out", default="data/auth.log", help="file log đầu ra")
    ap.add_argument("--seed", type=int, default=42, help="cùng seed ra cùng dữ liệu")
    ap.add_argument("--benign", type=int, default=300, help="số phiên đăng nhập bình thường")
    ap.add_argument("--extra-attackers", type=int, default=2, help="số IP lạ brute force")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    alerts = load_alerts(Path(args.alerts))
    if not alerts:
        raise SystemExit(f"Không đọc được cảnh báo nào từ {args.alerts}")

    t_min = min(to_dt(a["first_seen"]) for a in alerts)
    t_max = max(to_dt(a.get("last_seen") or a["first_seen"]) for a in alerts)
    span = max(int((t_max - t_min).total_seconds()), 3600)

    # IP chiến dịch: những IP netanal báo port_scan_burst (nếu không có thì lấy 3 IP quét nhiều đích nhất)
    seen, campaigns = set(), []
    pool = [a for a in alerts if a.get("rule_id") == "port_scan_burst"] or \
        sorted(alerts, key=lambda a: a.get("distinct_targets", 0), reverse=True)[:3]
    for a in pool:
        if a["src_ip"] not in seen:
            seen.add(a["src_ip"])
            campaigns.append(a)

    entries: list[tuple[datetime, str]] = []
    planted = []

    for i, a in enumerate(campaigns):
        scan_end = to_dt(a.get("last_seen") or a["first_seen"])
        start = scan_end + timedelta(seconds=rng.randint(30, 300))   # brute force NGAY SAU khi quét xong
        n, ok = rng.randint(25, 60), (i == 0)
        entries += bruteforce(rng, start, a["src_ip"], n, ok)
        planted.append({"kind": "scan_then_bruteforce", "ip": a["src_ip"], "starts_at": start.isoformat(),
                        "failures": n, "success": ok, "scan_ended_at": scan_end.isoformat()})

    for i in range(args.extra_attackers):
        ip = f"203.0.113.{rng.randint(1, 254)}"        # TEST-NET-3: dải dành riêng cho tài liệu
        start = t_min + timedelta(seconds=rng.randint(0, span))
        n, ok = rng.randint(15, 40), (i % 2 == 1)
        entries += bruteforce(rng, start, ip, n, ok)
        planted.append({"kind": "bruteforce_only", "ip": ip, "starts_at": start.isoformat(),
                        "failures": n, "success": ok})

    benign_failed = 0
    for _ in range(args.benign):
        sess = benign_session(rng, t_min + timedelta(seconds=rng.randint(0, span)))
        benign_failed += sum(1 for _, l in sess if "Failed password" in l)
        entries += sess

    for _ in range(max(args.benign // 2, 1)):
        entries.append(noise(rng, t_min + timedelta(seconds=rng.randint(0, span))))

    failed_lines = sum(1 for _, line in entries if 'Failed password' in line)
    expected_failed = sum(p["failures"] for p in planted) + benign_failed
    assert failed_lines == expected_failed, (
        f"đáp án lệch: log có {failed_lines} dòng thất bại nhưng đáp án chỉ ghi {expected_failed}"
    )

    entries.sort(key=lambda e: (e[0], e[1]))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(line for _, line in entries) + "\n", encoding="utf-8")

    manifest = {
        "params": {"seed": args.seed, "benign": args.benign, "extra_attackers": args.extra_attackers},
        "year_in_logs": t_min.year,
        "lines": len(entries),
        "planted_attacks": planted,
        "benign_failed_logins": benign_failed,
        "note": ("Luật threshold (>=10 lần thất bại/60s) phải báo ĐÚNG các IP trong planted_attacks "
                 "và KHÔNG báo người dùng nội bộ. Luật sequence (thất bại rồi thành công) phải báo "
                 "đúng các IP có success=true."),
    }
    Path(str(out) + ".manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Đã tạo {len(entries)} dòng -> {out} (năm trong log: {t_min.year})")
    for p in planted:
        print(f"  {p['kind']:20s} {p['ip']:16s} {p['failures']:>3} lần thất bại, thành công={p['success']}")
    print(f"Đăng nhập thất bại bình thường (không được báo): {benign_failed}")


if __name__ == "__main__":
    main()