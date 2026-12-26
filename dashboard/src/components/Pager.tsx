import Link from "next/link";
import { buildQuery } from "@/lib/api";

type Props = {
  basePath: string;
  params: Record<string, string | undefined>;   // các bộ lọc đang áp dụng, giữ nguyên khi chuyển trang
  total: number;
  limit: number;
  offset: number;
};

export function Pager({ basePath, params, total, limit, offset }: Props) {
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit));
  const href = (p: number) => `${basePath}${buildQuery({ ...params, page: p })}`;
  return (
    <div className="pager">
      <span>{total.toLocaleString("en-US")} kết quả</span>
      {page > 1 ? <Link href={href(page - 1)}>← Trước</Link> : <span>← Trước</span>}
      <span>Trang {page}/{pages}</span>
      {page < pages ? <Link href={href(page + 1)}>Sau →</Link> : <span>Sau →</span>}
    </div>
  );
}