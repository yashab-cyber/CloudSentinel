"use client";

import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { CloudResource } from "@/types/api";
import { Card, PageHeader } from "@/components/ui/primitives";
import { ProviderBadge, SeverityBadge, StatusBadge } from "@/components/security/SeverityBadge";

interface AssetDetailResponse {
  asset: CloudResource;
  findings: Array<{ id: string; rule_code: string; title: string; severity: string; status: string; risk_score: number }>;
  relationships: Array<{ id: string; source_resource_id: string; target_resource_id: string; relationship_type: string }>;
}

interface AssetSnapshot {
  id: string;
  config_hash: string;
  diff_summary: Record<string, unknown>;
  captured_at: string;
}

export default function AssetDetailPage() {
  const { id } = useParams<{ id: string }>();

  const { data: detail, isLoading } = useQuery({
    queryKey: ["asset-detail", id],
    queryFn: () => apiRequest<AssetDetailResponse>(`/assets/${id}`),
  });

  const { data: history = [] } = useQuery({
    queryKey: ["asset-history", id],
    queryFn: () => apiRequest<AssetSnapshot[]>(`/assets/${id}/history`),
  });

  if (isLoading || !detail) return <div className="text-sm text-slate-400">Loading asset telemetry...</div>;

  const { asset, findings, relationships } = detail;

  return (
    <div className="space-y-6">
      <PageHeader
        title={asset.name}
        subtitle={asset.external_id}
        actions={
          <Link href={`/investigations?resource_id=${asset.id}`} className="text-xs text-cyan-400 hover:underline">
            Investigate with AI →
          </Link>
        }
      />

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
        <Card><div className="text-xs text-slate-400">Provider</div><div className="mt-1"><ProviderBadge provider={asset.provider} /></div></Card>
        <Card><div className="text-xs text-slate-400">Type</div><div className="mt-1 font-mono text-sm">{asset.resource_type}</div></Card>
        <Card><div className="text-xs text-slate-400">Region</div><div className="mt-1 font-mono text-sm">{asset.region}</div></Card>
        <Card><div className="text-xs text-slate-400">Status</div><div className="mt-1"><StatusBadge status={asset.security_status} /></div></Card>
        <Card><div className="text-xs text-slate-400">Risk Score</div><div className="mt-1 font-mono text-lg font-bold text-amber-400">{asset.risk_score}</div></Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Associated Findings ({findings.length})</h2>
          {findings.length === 0 ? (
            <p className="text-xs text-slate-500">No findings recorded for this asset.</p>
          ) : (
            <div className="space-y-2">
              {findings.map((f) => (
                <Link key={f.id} href={`/findings/${f.id}`} className="flex items-center justify-between rounded border border-soc-border p-2.5 hover:bg-soc-panel">
                  <div>
                    <div className="text-xs font-medium text-slate-200">{f.title}</div>
                    <div className="font-mono text-[11px] text-slate-500">{f.rule_code}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <StatusBadge status={f.status} />
                  </div>
                </Link>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Resource Relationships ({relationships.length})</h2>
          {relationships.length === 0 ? (
            <p className="text-xs text-slate-500">No dependency edges mapped for this asset.</p>
          ) : (
            <div className="space-y-2 text-xs font-mono">
              {relationships.map((r) => (
                <div key={r.id} className="rounded border border-soc-border bg-soc-bg p-2">
                  <span className="text-cyan-400">{r.relationship_type}</span>: {r.source_resource_id.slice(0, 8)} → {r.target_resource_id.slice(0, 8)}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Normalized Configuration Snapshot</h2>
        <pre className="max-h-72 overflow-auto rounded bg-soc-bg p-3 font-mono text-xs text-slate-300">
          {JSON.stringify(asset.configuration, null, 2)}
        </pre>
      </Card>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Configuration Change History ({history.length})</h2>
        <div className="space-y-2">
          {history.map((snap) => (
            <div key={snap.id} className="rounded border border-soc-border bg-soc-bg p-3 text-xs">
              <div className="flex justify-between text-slate-400 font-mono">
                <span>Hash: {snap.config_hash.slice(0, 16)}</span>
                <span>{formatUtc(snap.captured_at)}</span>
              </div>
              <pre className="mt-2 overflow-auto font-mono text-[11px] text-slate-300">
                {JSON.stringify(snap.diff_summary, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
