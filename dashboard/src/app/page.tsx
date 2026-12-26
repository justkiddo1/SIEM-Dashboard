import Link from "next/link";
import { AlertsTable } from "@/components/AlertsTable";
import { BarList } from "@/components/BarList";
import { TimelineChart } from "@/components/TimelineChart";
import { apiGet, type Alert, type Paged, type Stats, type TimelinePoint } from "@/lib/api";
import { fillTimeline, fmtTime } from "@/lib/format";

export const dynamic = "force-dynamic";   // dữ liệu thay đổi liên tục: không dựng sẵn lúc build

const DAY = 86400;

export default async function Overview() {
  const [stats, timeline, alerts] = await Promise.all([
    apiGet<Stats>("/api/stats"),
    apiGet<TimelinePoint[]>("/api/timeline", { bucket_seconds: DAY }),
    apiGet<Paged<Alert>>("/api/alerts", { limit: 8 }),
  ]);
  const open = stats.alerts_by_status
    .filter((r) => r.value === "new" || r.value === "acknowledged" || r.value === "investigating")
    .reduce((sum, r) => sum + r.n, 0);

  return (
    <>
      <h1>Tổng quan</h1>

      <div className="grid kpi">
        <div className="card"><div className="kpi-value">{stats.events.toLocaleString("en-US")}</div><div className="kpi-label">Events</div></div>
        <div className="card"><div className="kpi-value">{stats.alerts}</div><div className="kpi-label">Alerts ({open} đang mở)</div></div>
        <div className="card"><div className="kpi-value">{stats.by_source.length}</div><div className="kpi-label">Nguồn log</div></div>
        <div className="card">
          <div className="kpi-value mono" style={{ fontSize: 14 }}>
            {stats.time_range ? `${fmtTime(stats.time_range.from)} → ${fmtTime(stats.time_range.to)}` : "-"}
          </div>
          <div className="kpi-label">Khoảng thời gian dữ liệu</div>
        </div>
      </div>

      <div className="card">
        <h2>Events theo ngày</h2>
        <TimelineChart points={fillTimeline(timeline, DAY)} />
      </div>

      <div className="card">
        <h2>Alert mới nhất, nghiêm trọng nhất</h2>
        <AlertsTable alerts={alerts.items} />
        <p><Link href="/alerts">Xem tất cả alert →</Link></p>
      </div>

      <div className="grid two">
        <div className="card"><h2>Theo nguồn</h2><BarList rows={stats.by_source} /></div>
        <div className="card"><h2>Theo mức độ</h2><BarList rows={stats.by_severity} /></div>
        <div className="card"><h2>Alert theo luật</h2><BarList rows={stats.alerts_by_rule} /></div>
        <div className="card"><h2>Loại event nhiều nhất</h2><BarList rows={stats.top_event_types} /></div>
        <div className="card">
          <h2>IP nguồn nhiều event nhất</h2>
          <BarList rows={stats.top_src_ip} href={(v) => `/pivot?field=src_ip&value=${encodeURIComponent(v)}`} />
        </div>
        <div className="card">
          <h2>Host nhiều event nhất</h2>
          <BarList rows={stats.top_host} href={(v) => `/pivot?field=host&value=${encodeURIComponent(v)}`} />
        </div>
      </div>
    </>
  );
}