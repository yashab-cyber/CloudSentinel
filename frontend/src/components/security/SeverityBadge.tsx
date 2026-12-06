import React from "react";
import { cn } from "@/lib/utils";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: "border-red-500/40 bg-red-950/60 text-red-300",
    high: "border-orange-500/40 bg-orange-950/60 text-orange-300",
    medium: "border-amber-500/40 bg-amber-950/60 text-amber-300",
    low: "border-blue-500/40 bg-blue-950/60 text-blue-300",
    informational: "border-slate-600 bg-slate-900 text-slate-300",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide",
        styles[s] || styles.informational
      )}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const s = status.toLowerCase();
  let cls = "border-slate-600 bg-slate-900 text-slate-300";
  if (["connected", "healthy", "resolved", "passed", "executed", "delivered", "ready"].includes(s)) {
    cls = "border-emerald-500/40 bg-emerald-950/50 text-emerald-300";
  } else if (["open", "critical", "failed", "unreachable", "confirmed", "error"].includes(s)) {
    cls = "border-red-500/40 bg-red-950/50 text-red-300";
  } else if (["investigating", "pending_approval", "pending_validation", "at_risk", "high_risk", "partial", "new"].includes(s)) {
    cls = "border-amber-500/40 bg-amber-950/50 text-amber-300";
  } else if (["approved", "dry_run_completed", "contained"].includes(s)) {
    cls = "border-cyan-500/40 bg-cyan-950/50 text-cyan-300";
  }

  return (
    <span className={cn("inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium", cls)}>
      {status.replaceAll("_", " ")}
    </span>
  );
}

export function ProviderBadge({ provider }: { provider: string }) {
  const p = provider.toLowerCase();
  const styles: Record<string, string> = {
    aws: "border-amber-500/30 bg-amber-950/40 text-amber-300",
    azure: "border-blue-500/30 bg-blue-950/40 text-blue-300",
    gcp: "border-cyan-500/30 bg-cyan-950/40 text-cyan-300",
    demo: "border-purple-500/30 bg-purple-950/40 text-purple-300",
    multi: "border-slate-500/30 bg-slate-900 text-slate-300",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs uppercase",
        styles[p] || styles.multi
      )}
    >
      {provider}
    </span>
  );
}
