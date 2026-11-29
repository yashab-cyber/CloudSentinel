import type { Metadata } from "next";
import "./globals.css";
import { Providers } from "@/lib/auth-context";

export const metadata: Metadata = {
  title: "CloudSentinel | AI Cloud Security Posture & Threat Monitoring",
  description:
    "Enterprise Cloud Security Posture Management (CSPM), Threat Monitoring, Correlation, and Evidence-Grounded AI Investigation.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-soc-bg text-slate-100 antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
