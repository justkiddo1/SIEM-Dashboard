import { TimelinePoint } from "./api";
/** "2026-11-23T14:20:52+00:00" -> "2026-11-23 14:20:52" (API luôn trả giờ UTC). */
export function fmtTime(iso: string): string {
    return iso.slice(0,19).replace("T", " ");
}

/** Giá trị của query string có thể là chuỗi, mảng hoặc không có: lấy chuỗi đầu tiên. */
export function first(v: string | string[] | undefined): string | undefined {
    return Array.isArray(v) ? v[0] : v;
}

/**
 * API chỉ trả những khung thời gian CÓ event. Biểu đồ cần điền số 0 vào các khung còn thiếu,
 * nếu không hai điểm cách xa nhau sẽ bị nối thẳng thành một đường dốc sai lệch.
 */
export function fillTimeline(points: TimelinePoint[], bucketSeconds: number): TimelinePoint[] {
    if(points.length == 0) return [];
    const step = bucketSeconds * 1000;
    const counts = new Map(points.map((p) => [Date.parse(p.time), p.n]));
    const times = [...counts.keys()];
    const start = Math.min(...times);
    const end = Math.max(...times);
    if ((end - start) / step > 5000) return points; // quá nhiều khung: không điền nữa cho khỏi nặng
    const filled: TimelinePoint[] = [];
    for(let t=start; t <= end; t += step){
        filled.push({time: new Date(t).toISOString(), n: counts.get(t) ?? 0});
    }
    return filled;
}