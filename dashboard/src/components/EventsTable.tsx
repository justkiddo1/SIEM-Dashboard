import Link from "next/link";
import type { EventItem } from "@/lib/api";
import { fmtTime } from "@/lib/format";
import { SeverityBadge } from "./SeverityBadge";

export function EventsTable({ events }: { events: EventItem[] }) {
  if (events.length === 0) return <p className="muted">Không có event nào.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Thời gian</th><th>Nguồn</th><th>Loại</th><th>Mức</th>
            <th>IP</th><th>Host</th><th>User</th><th>Nội dung</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id}>
              <td className="mono">{fmtTime(e.time)}</td>
              <td>{e.source}</td>
              <td>{e.event_type}</td>
              <td><SeverityBadge label={e.severity_label} /></td>
              <td className="mono">
                {e.src_ip ? <Link href={`/pivot?field=src_ip&value=${encodeURIComponent(e.src_ip)}`}>{e.src_ip}</Link> : "-"}
              </td>
              <td>{e.host ?? "-"}</td>
              <td>{e.user ?? "-"}</td>
              <td>{e.message}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}