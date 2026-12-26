import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Mini SIEM",
  description: "Dashboard cho mini SIEM: event, alert và điều tra theo IP",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="vi" suppressHydrationWarning>
      <body>
        <nav className="nav">
          <Link href="/" className="brand">Mini SIEM</Link>
          <Link href="/">Tổng quan</Link>
          <Link href="/alerts">Alerts</Link>
          <Link href="/events">Events</Link>
          <Link href="/pivot">Điều tra</Link>
          <span className="muted" style={{ marginLeft: "auto" }}>Giờ hiển thị: UTC</span>
        </nav>
        <main>{children}</main>
      </body>
    </html>
  );
}