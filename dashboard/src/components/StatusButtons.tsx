"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { ALERT_STATUSES, API_URL, type AlertStatus } from "@/lib/api";

// Cần là Client Component vì phải xử lý sự kiện bấm nút và gọi API từ trình duyệt.
export function StatusButtons({ alertId, current }: { alertId: string; current: AlertStatus }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);

  async function change(status: AlertStatus) {
    setError(null);
    try {
      const res = await fetch(`${API_URL}/api/alerts/${alertId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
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
      {error && <p style={{ color: "var(--critical)" }}>Không đổi được trạng thái: {error}</p>}
    </div>
  );
}