import Link from "next/link";
import { notFound } from "next/navigation";
import { EventsTable } from "@/components/EventsTable";
import { SeverityBadge, StatusBadge } from "@/components/SeverityBadge";
import { StatusButtons } from "@/components/StatusButtons";
import { ApiError, apiGet, type AlertDetail } from "@/lib/api";
import { fmtTime } from "@/lib/format";

export const dynamic = "force-dynamic";

type Props = { params: Promise<{ id: string }> };

export default async function AlertDetailPage({ params }: Props) {
  const { id } = await params;
  let alert: AlertDetail;
  try {
    alert = await apiGet<AlertDetail>(`/api/alerts/${encodeURIComponent(id)}`);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) notFound();
    throw e;                                    // lỗi khác (API sập...) để error.tsx xử lý
  }

  return (
    <>
      <p><Link href="/alerts">← Danh sách alert</Link></p>
      <h1>{alert.title}</h1>

      <div className="card">
        <dl className="detail">
          <dt>Mức độ</dt><dd><SeverityBadge label={alert.severity_label} /></dd>
          <dt>Trạng thái</dt><dd><StatusBadge status={alert.status} /></dd>
          <dt>Luật</dt><dd>{alert.rule_id}</dd>
          <dt>MITRE ATT&amp;CK</dt><dd>{alert.mitre ?? "-"}</dd>
          <dt>Đối tượng</dt>
          <dd className="mono">
            <Link href={`/pivot?field=src_ip&value=${encodeURIComponent(alert.entity)}`}>{alert.entity}</Link>
            {" "}<span className="muted">(xem mọi hoạt động của IP này)</span>
          </dd>
          <dt>Thời gian</dt><dd className="mono">{fmtTime(alert.first_time)} → {fmtTime(alert.last_time)}</dd>
          <dt>Số event</dt><dd>{alert.event_count}</dd>
        </dl>
      </div>

      <div className="card">
        <h2>Xử lý alert</h2>
        <StatusButtons alertId={alert.id} current={alert.status} note={alert.note} />
      </div>

      <div className="card">
        <h2>Bằng chứng ({alert.events.length} event)</h2>
        <EventsTable events={alert.events} />
      </div>
    </>
  );
}