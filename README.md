# Mini SIEM Dashboard

SIEM thu nhỏ: nạp log từ nhiều nguồn, chuẩn hóa về một định dạng chung, chạy luật correlation và hiển thị alert trên dashboard.

Đây là phần cuối trong chuỗi 3 project SOC:

1. [DLP_Lab](https://github.com/justkiddo1/DLP_Lab): quét dữ liệu nhạy cảm, xuất `out.jsonl`
2. [Network-Traffic-Analyzer](https://github.com/justkiddo1/Network-Traffic-Analyzer): phân tích pcap, xuất `alerts.ndjson`
3. **SIEM Dashboard**: gom hai nguồn trên cùng log SSH để phát hiện chuỗi tấn công

```mermaid
flowchart LR
    A[DLP_Lab<br>out.jsonl] --> P[Parser]
    B[netanal<br>alerts.ndjson] --> P
    C[auth.log] --> P
    P --> D[(SQLite)]
    D --> E[Correlation rules]
    E --> D
    D --> F[FastAPI] --> G[Next.js dashboard]
```

## Tính năng

- Chuẩn hóa 3 nguồn log: `dlp`, `netanal`, `auth`
- Luật YAML với 3 loại: threshold, sequence, aggregation
- Triage alert: đổi trạng thái và ghi chú
- Mô phỏng kịch bản tấn công bằng YAML
- Pivot theo IP, host, user

## Luật phát hiện

| Luật | Loại | MITRE |
|---|---|---|
| `ssh_bruteforce` | threshold | T1110 |
| `ssh_bruteforce_success` | sequence | T1110 |
| `password_spraying` | aggregation | T1110.003 |
| `scan_then_bruteforce` | sequence | T1595 |
| `ssh_compromise_then_sensitive_data` | sequence | T1005 |

## Cài đặt

Cần Python 3.10+ và Node.js 20.9+.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PYTHONPATH="src"
```

## Chạy demo

```powershell
python -m siem simulate scenarios/full_chain.yaml
python -m siem detect --db demo.db
python -m siem serve --db demo.db
```

Mở terminal thứ hai:

```powershell
cd dashboard
npm install
npm run dev
```

Truy cập http://localhost:3000

## Nạp dữ liệu từ file

Đặt `out.jsonl` và `alerts.ndjson` vào thư mục `data/`, rồi:

```powershell
python tools/gen_logs.py --alerts data/alerts.ndjson --out data/auth.log
python -m siem load -i dlp data/out.jsonl -i netanal data/alerts.ndjson -i auth data/auth.log --year 2026
python -m siem detect
python -m siem serve
```

Thay `2026` bằng giá trị `year_in_logs` trong `data/auth.log.manifest.json`.

## Test

```powershell
python -m pytest -q
```

## Giới hạn

- `auth.log` và kịch bản mô phỏng là dữ liệu giả lập.
- Luật nối DLP cần trùng `host` và đúng thứ tự thời gian, nên file DLP quét trên máy khác hoặc vào lúc khác sẽ không khớp.
- API chưa có xác thực, chỉ nên chạy trên máy cá nhân.

## Tham khảo

Ý tưởng từ [siem-dashboard](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/siem-dashboard) của CarterPerez-dev.