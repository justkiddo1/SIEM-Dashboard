import { EventsTable } from "@/components/EventsTable";
import { Pager } from "@/components/Pager";
import { apiGet, type EventItem, type Paged, type Stats } from "@/lib/api";
import { first } from "@/lib/format";

export const dynamic = "force-dynamic";

const LIMIT = 50;
const MIN_SEVERITY = [
  { value: "", label: "Mọi mức" },
  { value: "40", label: "Medium trở lên" },
  { value: "65", label: "High trở lên" },
  { value: "90", label: "Critical" },
];

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function EventsPage({ searchParams }: Props) {
  const sp = await searchParams;
  const source = first(sp.source);
  const event_type = first(sp.event_type);
  const src_ip = first(sp.src_ip);
  const host = first(sp.host);
  const min_severity = first(sp.min_severity);
  const page = Math.max(1, Number(first(sp.page)) || 1);
  const filters = { source, event_type, src_ip, host, min_severity };

  const [stats, events] = await Promise.all([
    apiGet<Stats>("/api/stats"),
    apiGet<Paged<EventItem>>("/api/events", { ...filters, limit: LIMIT, offset: (page - 1) * LIMIT }),
  ]);

  return (
    <>
      <h1>Events</h1>
      <form className="filters">
        <label>Nguồn
          <select name="source" defaultValue={source ?? ""}>
            <option value="">Tất cả</option>
            {stats.by_source.map((r) => <option key={r.value} value={r.value}>{r.value}</option>)}
          </select>
        </label>
        <label>Loại event
          <select name="event_type" defaultValue={event_type ?? ""}>
            <option value="">Tất cả</option>
            {stats.top_event_types.map((r) => <option key={r.value} value={r.value}>{r.value}</option>)}
          </select>
        </label>
        <label>IP nguồn<input name="src_ip" defaultValue={src_ip ?? ""} placeholder="vd: 45.151.183.179" /></label>
        <label>Host<input name="host" defaultValue={host ?? ""} /></label>
        <label>Mức độ tối thiểu
          <select name="min_severity" defaultValue={min_severity ?? ""}>
            {MIN_SEVERITY.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        </label>
        <button type="submit">Lọc</button>
      </form>
      <div className="card">
        <EventsTable events={events.items} />
        <Pager basePath="/events" params={filters} total={events.total} limit={LIMIT} offset={events.offset} />
      </div>
    </>
  );
}