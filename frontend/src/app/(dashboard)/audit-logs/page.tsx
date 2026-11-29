"use client";

import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import { Card, Input, PageHeader } from "@/components/ui/primitives";
import { StatusBadge } from "@/components/security/SeverityBadge";

interface AuditEntry {
  id: string;
  actor_email: string;
  action: string;
  resource_type: string;
  resource_id?: string;
  ip_address?: string;
  status: string;
  entry_hash: string;
  prev_hash: string;
  created_at: string;
}

export default function AuditLogsPage() {
  const [actionFilter, setActionFilter] = useState("");
  const qs = actionFilter ? `?action=${encodeURIComponent(actionFilter)}` : "";

  const { data: logs = [], isLoading } = useQuery({
    queryKey: ["audit-logs", actionFilter],
    queryFn: () => apiRequest<AuditEntry[]>(`/audit-logs${qs}`),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Immutable Audit Logs"
        subtitle="SHA-256 hash-chained record of authentication, cloud configuration, incident, and remediation actions."
      />

      <Card className="max-w-md">
        <Input placeholder="Filter by action (e.g. remediation, auth, incident)..." value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} />
      </Card>

      {isLoading ? (
        <div className="text-sm text-slate-400">Loading audit trail...</div>
      ) : (
        <Card className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Chain Hash (SHA-256)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {logs.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(a.created_at)}</td>
                  <td className="px-4 py-3 text-slate-200">{a.actor_email}</td>
                  <td className="px-4 py-3 font-mono text-cyan-300">{a.action}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{a.resource_type}:{a.resource_id?.slice(0, 12) || "-"}</td>
                  <td className="px-4 py-3"><StatusBadge status={a.status} /></td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-500">{a.entry_hash.slice(0, 16)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
