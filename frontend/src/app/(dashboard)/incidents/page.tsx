"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { IncidentSummary } from "@/types/api";
import { Button, Card, EmptyState, Input, PageHeader, Select, Textarea } from "@/components/ui/primitives";
import { SeverityBadge, StatusBadge } from "@/components/security/SeverityBadge";

export default function IncidentsPage() {
  const qc = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const [severity, setSeverity] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({ title: "", description: "", severity: "high" });

  const qs = new URLSearchParams();
  if (statusFilter) qs.set("status", statusFilter);
  if (severity) qs.set("severity", severity);

  const { data: incidents = [], isLoading } = useQuery({
    queryKey: ["incidents", statusFilter, severity],
    queryFn: () => apiRequest<IncidentSummary[]>(`/incidents?${qs.toString()}`),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiRequest("/incidents", {
        method: "POST",
        body: JSON.stringify(form),
      }),
    onSuccess: () => {
      setShowCreate(false);
      setForm({ title: "", description: "", severity: "high" });
      qc.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Incidents"
        subtitle="Correlated multi-stage cloud attack chains and analyst case management."
        actions={<Button onClick={() => setShowCreate((v) => !v)}>{showCreate ? "Cancel" : "Create Incident"}</Button>}
      />

      {showCreate && (
        <Card className="space-y-3 border-cyan-500/30">
          <Input placeholder="Incident title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
          <Select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <Textarea rows={3} placeholder="Initial investigation summary..." value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <Button onClick={() => createMutation.mutate()} disabled={createMutation.isPending}>Create Case</Button>
        </Card>
      )}

      <Card>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 max-w-lg">
          <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="new">New</option>
            <option value="investigating">Investigating</option>
            <option value="confirmed">Confirmed</option>
            <option value="contained">Contained</option>
            <option value="false_positive">False Positive</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </Select>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
        </div>
      </Card>

      {isLoading ? (
        <div className="text-sm text-slate-400">Loading incidents...</div>
      ) : incidents.length === 0 ? (
        <EmptyState title="No active incidents" description="No correlated security incidents match your current filters." />
      ) : (
        <div className="space-y-3">
          {incidents.map((inc) => (
            <Card key={inc.id} className="hover:border-cyan-500/40 transition-colors">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                    <span className="font-mono text-xs text-slate-400">
                      Confidence: {Math.round(inc.confidence * 100)}%
                    </span>
                  </div>
                  <Link href={`/incidents/${inc.id}`} className="mt-1.5 block text-base font-semibold text-cyan-300 hover:underline">
                    {inc.title}
                  </Link>
                  <p className="mt-1 text-xs text-slate-400">{inc.description}</p>
                </div>
                <div className="text-right font-mono text-xs text-slate-400 shrink-0">
                  <div>First: {formatUtc(inc.first_detected_at)}</div>
                  <div>Last: {formatUtc(inc.last_observed_at)}</div>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
