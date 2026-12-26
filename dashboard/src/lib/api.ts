import build from "next/dist/build";

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

export const ALERT_STATUSES = ["new", "acknowledged", "investigating", "resolved", "false_positive"] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];

export type CountRow = {value: string | number; n: number};
export type TimeRange = {from: string, to: string} | null;

export type EventItem = {
    id: string;
    time: string;
    source: string;
    event_type: string;
    severity: number;
    severity_label: string;
    message: string;
    src_ip: string | null;
    host: string | null;
    user: string | null;
    mitre: string | null;
    extra: Record<string, unknown>;
};

export type Alert = {
    id: string;
    rule_id: string;
    title: string;
    severity: number;
    severity_label: string;
    mitre: string | null;
    entity: string;
    first_time: string;
    last_time: string;
    event_count: number;
    status: AlertStatus;
    note: string;
};


export type AlertDetail = Alert & {events: EventItem[] };

export type Stats = {
    events: number;
    alerts: number;
    time_range: TimeRange;
    by_source: CountRow[];
    by_severity: CountRow[];
    top_event_types: CountRow[];
    top_src_ip: CountRow[];
    top_host: CountRow[];
    alerts_by_rule: CountRow[];
    alerts_by_status: CountRow[];
};

export type Paged<T> = {total: number; limit: number; offset: number; items: T[] };
export type TimelinePoint = {time: string; n: number};

export type PivotField = "src_ip" | "host" | "user";
export type Pivot = {
    field: PivotField;
    value: string;
    events: {
        total: number;
        time_range: TimeRange;
        by_source: CountRow[];
        by_type: CountRow[];
        recent: EventItem[];
    };
    alerts: Alert[];
};

export class ApiError extends Error {
    constructor(public status: number, message: string) {
        super(message)
    }
}

type Params = Record<string, string | number | null | undefined>;

/** Tạo chuỗi truy vấn "?a=1&b=2", bỏ qua giá trị rỗng. */
export function buildQuery(params: Params): string {
    const q = new URLSearchParams();
    for(const [key, value] of Object.entries(params)) {
        if(value !== undefined && value !== null && value !== "") q.set(key, String(value));
    }
    const s = q.toString();
    return s ? `?${s}` : "";
}

/** Gọi API từ server component. no-store: luôn lấy dữ liệu mới, không cache. */
export async function apiGet<T>(path: string, params: Params = {}): Promise<T> {
    const res = await fetch(`${API_URL}${path}${buildQuery(params)}`, {cache: "no-store" });
    if(!res.ok) throw new ApiError(res.status, `API ${res.status} at ${path}`);
    return (await res.json()) as T
}


