"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import type { Finding } from "@/types/api";
import { AlertBox, Button, Card, PageHeader } from "@/components/ui/primitives";
import { ProviderBadge, SeverityBadge, StatusBadge } from "@/components/security/SeverityBadge";

export default function FindingDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const qc = useQueryClient();
  const [msg, setMsg] = useState<{ tone: "info" | "error"; text: string } | null>(null);

  const { data: finding, isLoading } = useQuery({
    queryKey: ["finding-detail", id],
    queryFn: () => apiRequest<Finding>(`/findings/${id}`),
  });

  const { data: evidence = [] } = useQuery({
    queryKey: ["finding-evidence", id],
    queryFn: () => apiRequest<Array<{ id: string; evidence_type: string; summary: string; payload: Record<string, unknown> }>>(`/findings/${id}/evidence`),
  });

  const updateStatus = useMutation({
    mutationFn: (status: string) =>
      apiRequest(`/findings/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status, suppression_reason: status === "false_positive" ? "Verified analyst false positive" : undefined }),
      }),
    onSuccess: () => {
      setMsg({ tone: "info", text: "Finding status updated." });
      qc.invalidateQueries({ queryKey: ["finding-detail", id] });
    },
    onError: (e) => setMsg({ tone: "error", text: e instanceof Error ? e.message : "Failed to update finding" }),
  });

  const proposeRemediation = useMutation({
    mutationFn: () => {
      if (!finding?.resource_id || !finding?.remediation_action_type) {
        throw new Error("No automated remediation action mapped for this finding.");
      }
      return apiRequest("/remediations", {
        method: "POST",
        body: JSON.stringify({
          cloud_account_id: finding.cloud_account_id,
          resource_id: finding.resource_id,
          finding_id: finding.id,
          action_type: finding.remediation_action_type,
          dry_run: true,
        }),
      });
    },
    onSuccess: () => router.push("/remediation"),
    onError: (e) => setMsg({ tone: "error", text: e instanceof Error ? e.message : "Unable to propose remediation" }),
  });

  if (isLoading || !finding) return <div className="text-sm text-slate-400">Loading finding...</div>;

  return (
    <div className="space-y-6">
      <PageHeader
        title={finding.title}
        subtitle={`Rule ${finding.rule_code} · Source: ${finding.source}`}
        actions={
          <div className="flex flex-wrap gap-2">
            <Link href={`/investigations?finding_id=${finding.id}`}>
              <Button variant="secondary" size="sm">Ask AI Investigator</Button>
            </Link>
            {finding.remediation_action_type && finding.resource_id && (
              <Button size="sm" onClick={() => proposeRemediation.mutate()}>
                Propose Safe Remediation (Dry-Run)
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={() => updateStatus.mutate("false_positive")}>
              Mark False Positive
            </Button>
          </div>
        }
      />

      {msg && <AlertBox tone={msg.tone}>{msg.text}</AlertBox>}

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
        <Card><div className="text-xs text-slate-400">Severity</div><div className="mt-1"><SeverityBadge severity={finding.severity} /></div></Card>
        <Card><div className="text-xs text-slate-400">Status</div><div className="mt-1"><StatusBadge status={finding.status} /></div></Card>
        <Card><div className="text-xs text-slate-400">Provider</div><div className="mt-1"><ProviderBadge provider={finding.provider} /></div></Card>
        <Card><div className="text-xs text-slate-400">Risk Score</div><div className="mt-1 font-mono text-lg font-bold text-red-400">{finding.risk_score}</div></Card>
        <Card><div className="text-xs text-slate-400">Category</div><div className="mt-1 font-mono uppercase text-sm">{finding.risk_category}</div></Card>
      </div>

      <Card className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Description & Remediation Instructions</h2>
        <p className="text-sm text-slate-300">{finding.description}</p>
        <div className="rounded border border-cyan-500/20 bg-cyan-950/20 p-3 text-sm text-cyan-200">
          <strong>Remediation:</strong> {finding.remediation_instructions}
        </div>
        <div className="flex flex-wrap gap-2 pt-1">
          {finding.standards_mappings.map((m, idx) => (
            <span key={idx} className="rounded border border-soc-border bg-soc-bg px-2 py-0.5 font-mono text-xs text-slate-300">
              {m.framework}: {m.control}
            </span>
          ))}
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Deterministic Risk Score Breakdown</h2>
          <pre className="max-h-72 overflow-auto rounded bg-soc-bg p-3 font-mono text-xs text-slate-300">
            {JSON.stringify(finding.scoring_breakdown, null, 2)}
          </pre>
        </Card>
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Collected Evidence ({evidence.length})</h2>
          {evidence.length === 0 ? (
            <p className="text-xs text-slate-500">No attached configuration evidence snapshots.</p>
          ) : (
            evidence.map((ev) => (
              <div key={ev.id} className="mb-3 rounded border border-soc-border bg-soc-bg p-3">
                <div className="text-xs font-medium text-cyan-300">{ev.summary}</div>
                <pre className="mt-2 max-h-56 overflow-auto font-mono text-[11px] text-slate-300">
                  {JSON.stringify(ev.payload, null, 2)}
                </pre>
              </div>
            ))
          )}
        </Card>
      </div>
    </div>
  );
}
