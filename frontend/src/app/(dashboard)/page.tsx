"use client";

import React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { DashboardOverview } from "@/types/api";
import { AlertBox, Card, PageHeader } from "@/components/ui/primitives";
import { ProviderBadge, StatusBadge } from "@/components/security/SeverityBadge";
import {
  MisconfigurationTrendChart,
  ProviderPostureChart,
  SeverityDistributionChart,
} from "@/components/charts/SecurityCharts";

export default function OverviewPage() {
  const router = useRouter();
  const { data, isLoading, error } = useQuery({
    queryKey: ["dashboard-overview"],
    queryFn: () => apiRequest<DashboardOverview>("/dashboard/overview"),
  });

  if (isLoading) {
    return <div className="text-sm text-slate-400">Loading security posture telemetry...</div>;
  }
  if (error || !data) {
    return (
      <AlertBox tone="error" title="Unable to load posture overview">
        {error instanceof Error ? error.message : "Backend API unavailable."}
      </AlertBox>
    );
  }

  const kpis = [
    {
      label: "Security Posture Score",
      value: `${data.security_posture_score}%`,
      href: "/compliance",
      accent:
        data.security_posture_score >= 80
          ? "text-emerald-400"
          : data.security_posture_score >= 55
          ? "text-amber-400"
          : "text-red-400",
    },
    { label: "Cloud Accounts", value: data.total_cloud_accounts, href: "/cloud-accounts", accent: "text-cyan-400" },
    { label: "Discovered Assets", value: data.total_assets, href: "/assets", accent: "text-slate-100" },
    { label: "Publicly Exposed", value: data.exposed_assets, href: "/assets?is_public=true", accent: "text-orange-400" },
    { label: "Critical Findings", value: data.critical_findings, href: "/findings?severity=critical", accent: "text-red-400" },
    { label: "High Findings", value: data.high_findings, href: "/findings?severity=high", accent: "text-orange-400" },
    { label: "Active Incidents", value: data.active_incidents, href: "/incidents", accent: "text-red-300" },
    { label: "Anomalous Events", value: data.suspicious_events_count, href: "/threats", accent: "text-amber-300" },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Overview"
        subtitle="Real-time multi-cloud security posture, exposure metrics, and correlated threat activity."
      />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {kpis.map((kpi) => (
          <Link key={kpi.label} href={kpi.href}>
            <Card className="hover:border-cyan-500/40 transition-colors">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {kpi.label}
              </div>
              <div className={`mt-2 text-2xl font-bold font-mono ${kpi.accent}`}>{kpi.value}</div>
            </Card>
          </Link>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card>
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Open Findings by Severity</h2>
            <span className="text-xs text-slate-400">Click bar to filter</span>
          </div>
          <SeverityDistributionChart
            distribution={data.severity_distribution}
            onSelectSeverity={(sev) => router.push(`/findings?severity=${sev}`)}
          />
        </Card>

        <Card>
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Provider Security Posture</h2>
            <span className="text-xs text-slate-400">Click provider</span>
          </div>
          {data.provider_posture.length > 0 ? (
            <ProviderPostureChart
              data={data.provider_posture}
              onSelectProvider={(prov) => router.push(`/assets?provider=${prov}`)}
            />
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              Connect a cloud account and run discovery to compute provider posture.
            </div>
          )}
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Misconfiguration Trends</h2>
          {data.misconfiguration_trends.length > 0 ? (
            <MisconfigurationTrendChart data={data.misconfiguration_trends} />
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              No scan trend history recorded yet.
            </div>
          )}
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Risk Distribution by Region</h2>
          {data.region_distribution.length === 0 ? (
            <p className="text-xs text-slate-500">No regional findings recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-soc-border text-slate-400">
                  <tr>
                    <th className="py-2">Region</th>
                    <th className="py-2">Open Findings</th>
                    <th className="py-2">Avg Risk Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {data.region_distribution.map((r) => (
                    <tr key={r.region} className="hover:bg-soc-panel/60">
                      <td className="py-2 font-mono text-cyan-300">
                        <Link href={`/assets?region=${encodeURIComponent(r.region)}`}>{r.region}</Link>
                      </td>
                      <td className="py-2">{r.findings}</td>
                      <td className="py-2 font-mono">{r.avg_risk}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card>
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Recent Cloud Security Events</h2>
            <Link href="/threats" className="text-xs text-cyan-400 hover:underline">
              Explore all events →
            </Link>
          </div>
          {data.recent_events.length === 0 ? (
            <p className="text-xs text-slate-500">No cloud audit events ingested yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-soc-border text-slate-400">
                  <tr>
                    <th className="py-2">Time</th>
                    <th className="py-2">Provider</th>
                    <th className="py-2">Action</th>
                    <th className="py-2">Actor</th>
                    <th className="py-2">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {data.recent_events.map((ev) => (
                    <tr key={ev.id} className="hover:bg-soc-panel/60">
                      <td className="py-2 font-mono text-slate-400">{formatUtc(ev.event_time)}</td>
                      <td className="py-2"><ProviderBadge provider={ev.provider} /></td>
                      <td className="py-2 font-mono text-slate-200">{ev.action}</td>
                      <td className="py-2 text-slate-300 truncate max-w-[140px]">{ev.actor_id}</td>
                      <td className="py-2">
                        {ev.is_anomalous ? (
                          <StatusBadge status="critical" />
                        ) : (
                          <StatusBadge status={ev.status} />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
