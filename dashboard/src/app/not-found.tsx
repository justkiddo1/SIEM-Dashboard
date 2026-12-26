"use client";

// Error boundary: hiện khi một trang ném lỗi (thường là API chưa chạy).
export default function ErrorPage({ reset }: { error: Error; reset: () => void }) {
  return (
    <div className="error-box">
      <h1>Không lấy được dữ liệu</h1>
      <p>
        Dashboard không kết nối được tới API. Hãy kiểm tra API đang chạy:
      </p>
      <pre className="mono">python -m siem serve --db siem.db</pre>
      <p className="muted">Địa chỉ API đang dùng nằm trong NEXT_PUBLIC_API_URL (file .env.local).</p>
      <button onClick={() => reset()}>Thử lại</button>
    </div>
  );
}