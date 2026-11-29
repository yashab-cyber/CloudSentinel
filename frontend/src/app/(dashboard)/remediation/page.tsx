"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { RemediationActionRecord } from "@/types/api";
import { AlertBox, Button, Card, EmptyState, Input, PageHeader } from "@/components/ui/primitives";
import { StatusBadge } from "@/components/security/SeverityBadge";

export default function RemediationPage() {
  const qc = useQueryClient();
  const [justification, setJustification] = useState("Approved after reviewing before/after diff.");
  const [feedback, setFeedback] = useState<{ tone: "info" | "error" | "success"; text: string } | null>(null);

  const { data: items = [], isLoading } = useQuery({
    queryKey: ["remediations"],
    queryFn: () => apiRequest<RemediationActionRecord[]>("/remediations"),
  });

  const approveMutation = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      apiRequest(`/remediations/${id}/approve`, {
        method: "POST",
        body: JSON.stringify({ decision, justification }),
      }),
    onSuccess: () => {
      setFeedback({ tone: "success", text: "Approval decision recorded in audit log." });
      qc.invalidateQueries({ queryKey: ["remediations"] });
    },
    onError: (e) => setFeedback({ tone: "error", text: e instanceof Error ? e.message : "Approval failed" }),
  });

  const executeMutation = useMutation({
    mutationFn: ({ id, dry_run }: { id: string; dry_run: boolean }) =>
      apiRequest<{ status: string; error_message?: string }>(`/remediations/${id}/execute`, {
        method: "POST",
        body: JSON.stringify({ dry_run }),
      }),
    onSuccess: (res) => {
      setFeedback({
        tone: res.error_message ? "error" : "success",
        text: res.error_message || `Remediation state: ${res.status}`,
      });
      qc.invalidateQueries({ queryKey: ["remediations"] });
    },
    onError: (e) => setFeedback({ tone: "error", text: e instanceof Error ? e.message : "Execution blocked" }),
  });

  const rollbackMutation = useMutation({
    mutationFn: (id: string) => apiRequest(`/remediations/${id}/rollback`, { method: "POST" }),
    onSuccess: () => {
      setFeedback({ tone: "info", text: "Rollback attempted and audited." });
      qc.invalidateQueries({ queryKey: ["remediations"] });
    },
    onError: (e) => setFeedback({ tone: "error", text: e instanceof Error ? e.message : "Rollback failed" }),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Controlled Remediation & Response"
        subtitle="Safety-gated remediation workflows with explicit approval, before/after state diffing, dry-run validation, and rollback."
      />

      <AlertBox tone="info">
        CloudSentinel operates in <strong>read-only mode by default</strong>. Live execution requires
        explicit approval, write-enabled organization settings, read_write cloud credentials, and provider confirmation.
      </AlertBox>

      {feedback && <AlertBox tone={feedback.tone}>{feedback.text}</AlertBox>}

      <Card className="flex items-center gap-3">
        <span className="text-xs text-slate-400 shrink-0">Approval Justification:</span>
        <Input value={justification} onChange={(e) => setJustification(e.target.value)} />
      </Card>

      {isLoading ? (
        <div className="text-sm text-slate-400">Loading remediation queue...</div>
      ) : items.length === 0 ? (
        <EmptyState
          title="No proposed remediations"
          description="Open a Security Finding and click 'Propose Safe Remediation' to inspect a before/after diff."
        />
      ) : (
        <div className="space-y-4">
          {items.map((r) => (
            <Card key={r.id} className="space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={r.status} />
                    <span className="font-mono text-xs text-cyan-300">{r.action_type}</span>
                    <span className="rounded bg-soc-bg px-2 py-0.5 text-xs uppercase text-slate-400">
                      Impact: {r.impact_level}
                    </span>
                  </div>
                  <div className="mt-1 font-semibold text-slate-100">{r.title}</div>
                  <div className="text-xs text-slate-400">{r.description} · Created {formatUtc(r.created_at)}</div>
                </div>

                <div className="flex flex-wrap gap-2">
                  {r.status === "pending_approval" && (
                    <>
                      <Button size="sm" onClick={() => approveMutation.mutate({ id: r.id, decision: "approved" })}>
                        Approve
                      </Button>
                      <Button size="sm" variant="danger" onClick={() => approveMutation.mutate({ id: r.id, decision: "rejected" })}>
                        Reject
                      </Button>
                    </>
                  )}
                  {r.status === "approved" && (
                    <>
                      <Button size="sm" variant="secondary" onClick={() => executeMutation.mutate({ id: r.id, dry_run: true })}>
                        Run Dry-Run
                      </Button>
                      <Button size="sm" variant="danger" onClick={() => executeMutation.mutate({ id: r.id, dry_run: false })}>
                        Execute Live
                      </Button>
                    </>
                  )}
                  {r.status === "executed" && (
                    <Button size="sm" variant="secondary" onClick={() => rollbackMutation.mutate(r.id)}>
                      Rollback
                    </Button>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <div>
                  <div className="text-xs font-semibold text-slate-400 mb-1">Before State</div>
                  <pre className="max-h-40 overflow-auto rounded bg-soc-bg p-2 font-mono text-[11px] text-slate-300">
                    {JSON.stringify(r.before_state, null, 2)}
                  </pre>
                </div>
                <div>
                  <div className="text-xs font-semibold text-cyan-400 mb-1">Proposed After State</div>
                  <pre className="max-h-40 overflow-auto rounded bg-soc-bg p-2 font-mono text-[11px] text-cyan-200">
                    {JSON.stringify(r.proposed_after_state, null, 2)}
                  </pre>
                </div>
              </div>
              {r.error_message && <AlertBox tone="error">{r.error_message}</AlertBox>}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
