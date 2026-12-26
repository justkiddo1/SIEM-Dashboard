import Link from "next/link";
import type { Alert } from "@/lib/api";
import { fmtTime } from "@/lib/format";
import { SeverityBadge, StatusBadge } from "./SeverityBadge";

export function AlertsTable({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) return <p className="muted">Không có alert nào.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Mức</th><th>Luật</th><th>Đối tượng</th><th>Bắt đầu</th>
            <th>Events</th><th>MITRE</th><th>Trạng thái</th><th></th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id}>
              <td><SeverityBadge label={a.severity_label} /></td>
              <td title={a.title}>{a.rule_id}</td>
              <td className="mono">
                <Link href={`/pivot?field=src_ip&value=${encodeURIComponent(a.entity)}`}>{a.entity}</Link>
              </td>
              <td className="mono">{fmtTime(a.first_time)}</td>
              <td>{a.event_count}</td>
              <td>{a.mitre ?? "-"}</td>
              <td><StatusBadge status={a.status} /></td>
              <td><Link href={`/alerts/${a.id}`}>Chi tiết →</Link></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}