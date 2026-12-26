"use client";

import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { TimelinePoint } from "@/lib/api";

// Recharts vẽ bằng JavaScript trên trình duyệt nên component này phải là Client Component.
export function TimelineChart({ points }: { points: TimelinePoint[] }) {
  if (points.length === 0) return <p className="muted">Chưa có dữ liệu.</p>;
  const data = points.map((p) => ({ day: p.time.slice(5, 10), n: p.n }));   // "MM-DD"
  return (
    <div style={{ width: "100%", height: 260 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid stroke="#2a3340" vertical={false} />
          <XAxis dataKey="day" stroke="#8b97a8" fontSize={12} />
          <YAxis stroke="#8b97a8" fontSize={12} />
          <Tooltip
            contentStyle={{ background: "#171d25", border: "1px solid #2a3340" }}
            cursor={{ fill: "rgba(255,255,255,0.05)" }}
          />
          <Bar dataKey="n" name="events" fill="#4c9aff" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}