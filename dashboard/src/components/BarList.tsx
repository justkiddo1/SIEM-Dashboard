import Link from "next/link";
import type { CountRow } from "@/lib/api";

type Props = {
  rows: CountRow[];
  /** Nếu có, mỗi dòng trở thành liên kết tới địa chỉ này (nhận giá trị của dòng). */
  href?: (value: string) => string;
};

// Danh sách thanh ngang thuần CSS: độ dài thanh tỉ lệ với giá trị lớn nhất.
export function BarList({ rows, href }: Props) {
  if (rows.length === 0) return <p className="muted">Chưa có dữ liệu.</p>;
  const max = Math.max(...rows.map((r) => r.n));
  return (
    <div className="barlist">
      {rows.map((r) => {
        const label = String(r.value);
        return (
          <div className="bar-row" key={label}>
            <span>{href ? <Link href={href(label)}>{label}</Link> : label}</span>
            <span className="mono">{r.n.toLocaleString("en-US")}</span>
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${(r.n / max) * 100}%` }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}