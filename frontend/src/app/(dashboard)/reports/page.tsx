"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest, downloadProtectedFile } from "@/lib/api-client";
import { reportSchema } from "@/lib/schemas";
import { formatUtc } from "@/lib/utils";
import { AlertBox, Button, Card, Input, PageHeader, Select } from "@/components/ui/primitives";
import { StatusBadge } from "@/components/security/SeverityBadge";

interface ReportItem {
  id: string;
  report_type: string;
  title: string;
  format: string;
  status: string;
  file_size_bytes: number;
  generated_at?: string;
}

export default function ReportsPage() {
  const qc = useQueryClient();
  const [form, setForm] = useState({
    title: "Executive Cloud Security Posture Report",
    report_type: "posture",
    format: "pdf",
  });
  const [err, setErr] = useState<string | null>(null);

  const { data: reports = [] } = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiRequest<ReportItem[]>("/reports"),
  });

  const createReport = useMutation({
    mutationFn: async () => {
      const parsed = reportSchema.parse(form);
      return apiRequest("/reports", {
        method: "POST",
        body: JSON.stringify(parsed),
      });
    },
    onSuccess: () => {
      setErr(null);
      qc.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (e) => setErr(e instanceof Error ? e.message : "Failed to generate report"),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Reports & Exports"
        subtitle="Generate real-data PDF and CSV posture, compliance, threat, incident, and executive reports."
      />

      <Card className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200">Generate New Report</h2>
        {err && <AlertBox tone="error">{err}</AlertBox>}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Input value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="Report title" />
          <Select value={form.report_type} onChange={(e) => setForm({ ...form, report_type: e.target.value })}>
            <option value="posture">Cloud Security Posture</option>
            <option value="misconfiguration">Misconfiguration Report</option>
            <option value="threat_detection">Threat Detection Report</option>
            <option value="incident_investigation">Incident Investigation Report</option>
            <option value="compliance">Compliance Assessment Report</option>
            <option value="asset_exposure">Asset Exposure Report</option>
            <option value="remediation">Remediation Activity Report</option>
            <option value="executive_summary">Executive Security Summary</option>
          </Select>
          <Select value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>
            <option value="pdf">PDF Document</option>
            <option value="csv">CSV Export</option>
          </Select>
        </div>
        <Button onClick={() => createReport.mutate()} disabled={createReport.isPending}>
          {createReport.isPending ? "Generating..." : "Generate Report"}
        </Button>
      </Card>

      <Card className="overflow-x-auto p-0">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
            <tr>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Format</th>
              <th className="px-4 py-3">Size</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Generated At</th>
              <th className="px-4 py-3">Download</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border">
            {reports.map((r) => (
              <tr key={r.id}>
                <td className="px-4 py-3 font-medium text-slate-200">{r.title}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{r.report_type}</td>
                <td className="px-4 py-3 font-mono uppercase text-cyan-300">{r.format}</td>
                <td className="px-4 py-3 font-mono">{r.file_size_bytes} B</td>
                <td className="px-4 py-3"><StatusBadge status={r.status} /></td>
                <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(r.generated_at)}</td>
                <td className="px-4 py-3">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => downloadProtectedFile(`/reports/${r.id}/download`, `cloudsentinel-${r.report_type}.${r.format}`)}
                  >
                    Download
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
