import { AlertsTable } from "@/components/AlertsTable";
import { BarList } from "@/components/BarList";
import { EventsTable } from "@/components/EventsTable";
import { apiGet, type Pivot, type PivotField } from "@/lib/api";
import { first, fmtTime } from "@/lib/format";

export const dynamic = "force-dynamic";

const FIELDS: { value: PivotField; label: string }[] = [
  { value: "src_ip", label: "IP nguồn" },
  { value: "host", label: "Host" },
  { value: "user", label: "User" },
];

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function PivotPage({ searchParams }: Props) {
  const sp = await searchParams;
  const requested = first(sp.field);
  const field = FIELDS.find((f) => f.value === requested)?.value ?? "src_ip";   // chỉ nhận giá trị hợp lệ
  const value = first(sp.value)?.trim();
  const data = value ? await apiGet<Pivot>("/api/pivot", { field, value }) : null;

  return (
    <>
      <h1>Điều tra</h1>
      <form className="filters">
        <label>Tìm theo
          <select name="field" defaultValue={field}>
            {FIELDS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
          </select>
        </label>
        <label>Giá trị<input name="value" defaultValue={value ?? ""} placeholder="vd: 45.151.183.179" /></label>
        <button type="submit">Điều tra</button>
      </form>

      {!data && (
        <div className="card">
          <p className="muted">
            Nhập một IP, host hoặc user để xem mọi hoạt động liên quan, xuyên tất cả nguồn log.
            Bạn cũng có thể bấm vào một IP bất kỳ ở trang Tổng quan, Alerts hay Events.
          </p>
        </div>
      )}

      {data && data.events.total === 0 && data.alerts.length === 0 && (
        <div className="card"><p className="muted">Không có event hay alert nào cho {data.value}.</p></div>
      )}

      {data && (data.events.total > 0 || data.alerts.length > 0) && (
        <>
          <div className="grid kpi">
            <div className="card"><div className="kpi-value">{data.events.total}</div><div className="kpi-label">Events</div></div>
            <div className="card"><div className="kpi-value">{data.alerts.length}</div><div className="kpi-label">Alerts</div></div>
            <div className="card">
              <div className="kpi-value mono" style={{ fontSize: 14 }}>
                {data.events.time_range ? `${fmtTime(data.events.time_range.from)} → ${fmtTime(data.events.time_range.to)}` : "-"}
              </div>
              <div className="kpi-label">Hoạt động từ → đến</div>
            </div>
          </div>

          <div className="grid two">
            <div className="card"><h2>Theo nguồn</h2><BarList rows={data.events.by_source} /></div>
            <div className="card"><h2>Theo loại event</h2><BarList rows={data.events.by_type} /></div>
          </div>

          <div className="card"><h2>Alerts liên quan</h2><AlertsTable alerts={data.alerts} /></div>
          <div className="card"><h2>Event gần nhất</h2><EventsTable events={data.events.recent} /></div>
        </>
      )}
    </>
  );
}