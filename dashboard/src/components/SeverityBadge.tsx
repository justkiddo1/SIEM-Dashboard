export function SeverityBadge({ label }: { label: string }) {
  return <span className={`sev sev-${label}`}>{label}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  return <span className={`status status-${status}`}>{status}</span>;
}