import { AlertsTable } from "@/components/AlertsTable";
import { Pager } from "@/components/Pager";
import { ALERT_STATUSES, apiGet, type Alert, type Paged, type Stats } from "@/lib/api";
import { first } from "@/lib/format";

export const dynamic = "force-dynamic";

const LIMIT = 20;

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function AlertsPage({ searchParams }: Props) {
  const sp = await searchParams;                 // Next.js 15+: searchParams là một Promise
  const rule = first(sp.rule);
  const status = first(sp.status);
  const page = Math.max(1, Number(first(sp.page)) || 1);

  const [stats, alerts] = await Promise.all([
    apiGet<Stats>("/api/stats"),
    apiGet<Paged<Alert>>("/api/alerts", { rule, status, limit: LIMIT, offset: (page - 1) * LIMIT }),
  ]);

  return (
    <>
      <h1>Alerts</h1>
      <form className="filters">
        <label>Luật
          <select name="rule" defaultValue={rule ?? ""}>
            <option value="">Tất cả</option>
            {stats.alerts_by_rule.map((r) => <option key={r.value} value={r.value}>{r.value}</option>)}
          </select>
        </label>
        <label>Trạng thái
          <select name="status" defaultValue={status ?? ""}>
            <option value="">Tất cả</option>
            {ALERT_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <button type="submit">Lọc</button>
      </form>
      <div className="card">
        <AlertsTable alerts={alerts.items} />
        <Pager basePath="/alerts" params={{ rule, status }} total={alerts.total} limit={LIMIT} offset={alerts.offset} />
      </div>
    </>
  );
}