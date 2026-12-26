"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { ALERT_STATUSES, API_URL, type AlertStatus } from "@/lib/api";

// Cần là Client Component vì phải xử lý sự kiện bấm nút và gọi API từ trình duyệt.
export function StatusButtons({ alertId, current, note }: { alertId: string; current: AlertStatus; note: string }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);

  const [text, setText] = useState(note);

  async function change(status: AlertStatus) {
    setError(null);
    try {
      const res = await fetch(`${API_URL}/api/alerts/${alertId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status, note: text }),
      });
      if (!res.ok) throw new Error(`API trả về ${res.status}`);
      startTransition(() => router.refresh());   // tải lại dữ liệu của trang (server component)
    } catch (e) {
      setError(e instanceof Error ? e.message : "Lỗi không xác định");
    }
  }

  return (
    <div>
      <div className="btn-row">
        {ALERT_STATUSES.map((s) => (
          <button key={s} className={s === current ? "active" : ""} disabled={pending || s === current}
                  onClick={() => change(s)}>
            {s}
          </button>
        ))}
      </div>
      <textarea rows={4} maxLength={2000} value={text} placeholder="Ghi chú triage..."
                style={{ width: "100%", marginTop: 8 }} onChange={(e) => setText(e.target.value)} />
      <button disabled={pending} onClick={() => change(current)}>Lưu ghi chú</button>
      {error && <p style={{ color: "var(--critical)" }}>Không lưu được: {error}</p>}
    </div>
  );
}