"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cloud,
  FileText,
  History,
  LayoutDashboard,
  Menu,
  Plug,
  Radar,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  Wrench,
  LogOut,
  X,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/primitives";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/cloud-accounts", label: "Cloud Accounts", icon: Cloud },
  { href: "/assets", label: "Asset Inventory", icon: Server },
  { href: "/findings", label: "Security Findings", icon: ShieldAlert },
  { href: "/threats", label: "Threat Monitoring", icon: Activity },
  { href: "/incidents", label: "Incidents", icon: AlertTriangle },
  { href: "/investigations", label: "AI Investigation", icon: Bot },
  { href: "/threat-intel", label: "Threat Intelligence", icon: Radar },
  { href: "/compliance", label: "Compliance", icon: CheckCircle2 },
  { href: "/remediation", label: "Remediation", icon: Wrench },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/audit-logs", label: "Audit Logs", icon: History },
  { href: "/integrations", label: "Integrations", icon: Plug },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const { auth, ready, logout } = useAuth();
  const pathname = usePathname();
  const router = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [globalQuery, setGlobalQuery] = useState("");

  useEffect(() => {
    if (ready && !auth) {
      router.replace("/login");
    }
  }, [ready, auth, router]);

  if (!ready || !auth) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-soc-bg text-slate-400">
        Verifying CloudSentinel session...
      </div>
    );
  }

  const handleGlobalSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (globalQuery.trim()) {
      router.push(`/investigations?q=${encodeURIComponent(globalQuery.trim())}`);
    }
  };

  return (
    <div className="flex min-h-screen bg-soc-bg text-slate-100">
      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 w-64 border-r border-soc-border bg-soc-surface transition-transform lg:static lg:translate-x-0",
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-soc-border px-5">
          <Link href="/" className="flex items-center gap-2.5">
            <Shield className="h-6 w-6 text-cyan-400" />
            <div>
              <div className="text-sm font-bold tracking-wider text-slate-100">CLOUDSENTINEL</div>
              <div className="text-[10px] font-mono uppercase text-cyan-400/90">CSPM & Threat SOC</div>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="text-slate-400 hover:text-slate-100 lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const active =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                  active
                    ? "bg-cyan-950/60 text-cyan-300 border border-cyan-500/30"
                    : "text-slate-400 hover:bg-soc-panel hover:text-slate-100 border border-transparent"
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-soc-border p-4 text-xs">
          <div className="font-medium text-slate-200 truncate">{auth.organization.name}</div>
          <div className="mt-0.5 text-slate-400 truncate">{auth.user.email}</div>
          <div className="mt-2 flex items-center justify-between">
            <span className="rounded border border-cyan-500/30 bg-cyan-950/40 px-2 py-0.5 text-[11px] text-cyan-300">
              {auth.role}
            </span>
            <button
              type="button"
              onClick={logout}
              className="inline-flex items-center gap-1 text-slate-400 hover:text-red-400"
            >
              <LogOut className="h-3.5 w-3.5" /> Sign out
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-4 border-b border-soc-border bg-soc-surface/95 px-4 backdrop-blur sm:px-6">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="text-slate-400 hover:text-slate-100 lg:hidden"
            aria-label="Open navigation"
          >
            <Menu className="h-5 w-5" />
          </button>
          <form onSubmit={handleGlobalSearch} className="relative flex-1 max-w-xl">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <Input
              value={globalQuery}
              onChange={(e) => setGlobalQuery(e.target.value)}
              placeholder="Search resource IDs, IPs, domains, identities, rule codes, incidents..."
              className="pl-9 h-9 bg-soc-bg"
            />
          </form>
          <div className="hidden sm:flex items-center gap-2 text-xs font-mono text-slate-400">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            TENANT: {auth.organization.slug}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
