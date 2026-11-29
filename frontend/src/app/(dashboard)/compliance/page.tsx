"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import { AlertBox, Button, Card, PageHeader } from "@/components/ui/primitives";
import { StatusBadge } from "@/components/security/SeverityBadge";

interface Framework {
  id: string;
  code: string;
  name: string;
  version: string;
  description: string;
}

interface Assessment {
  id: string;
  framework_code: string;
  framework_name: string;
  overall_score: number;
  passed_controls: number;
  failed_controls: number;
  partial_controls: number;
  not_assessed_controls: number;
  control_results: Array<{
    control_code: string;
    title: string;
    domain: string;
    status: string;
    open_findings_count: number;
    remediation_guidance: string;
  }>;
  disclaimer: string;
  assessed_at: string;
}

export default function CompliancePage() {
  const qc = useQueryClient();
  const [selected, setSelected] = useState<Assessment | null>(null);

  const { data: frameworks = [] } = useQuery({
    queryKey: ["compliance-frameworks"],
    queryFn: () => apiRequest<Framework[]>("/compliance/frameworks"),
  });

  const { data: assessments = [] } = useQuery({
    queryKey: ["compliance-assessments"],
    queryFn: () => apiRequest<Assessment[]>("/compliance/assessments"),
  });

  const assessMutation = useMutation({
    mutationFn: (code: string) =>
      apiRequest<Assessment>("/compliance/assess", {
        method: "POST",
        body: JSON.stringify({ framework_code: code }),
      }),
    onSuccess: (res) => {
      setSelected(res);
      qc.invalidateQueries({ queryKey: ["compliance-assessments"] });
    },
  });

  const active = selected || assessments[0] || null;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Compliance & Security Frameworks"
        subtitle="Technical control assessments mapped to CIS, NIST CSF, NIST 800-53, ISO 27001, SOC 2, PCI DSS, and GDPR."
      />

      <AlertBox tone="warning" title="Technical Assessment Scope Notice">
        Automated technical posture checks evaluate collected cloud configurations and rule executions;
        they do not constitute formal legal or regulatory certification.
      </AlertBox>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {frameworks.map((fw) => (
          <Card key={fw.id} className="flex flex-col justify-between">
            <div>
              <div className="font-mono text-xs text-cyan-400">{fw.code} · {fw.version}</div>
              <div className="mt-1 font-semibold text-slate-100">{fw.name}</div>
              <p className="mt-1 text-xs text-slate-400">{fw.description}</p>
            </div>
            <Button
              size="sm"
              className="mt-4 w-full"
              onClick={() => assessMutation.mutate(fw.code)}
              disabled={assessMutation.isPending}
            >
              Assess Posture
            </Button>
          </Card>
        ))}
      </div>

      {active && (
        <Card className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Latest Assessment: {active.framework_code} ({active.overall_score}%)
              </h2>
              <p className="text-xs text-slate-400">Assessed: {formatUtc(active.assessed_at)}</p>
            </div>
            <div className="flex gap-3 font-mono text-xs">
              <span className="text-emerald-400">Passed: {active.passed_controls}</span>
              <span className="text-red-400">Failed: {active.failed_controls}</span>
              <span className="text-amber-400">Partial: {active.partial_controls}</span>
              <span className="text-slate-400">Not Assessed: {active.not_assessed_controls}</span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border text-slate-400">
                <tr>
                  <th className="py-2">Control</th>
                  <th className="py-2">Domain</th>
                  <th className="py-2">Status</th>
                  <th className="py-2">Open Findings</th>
                  <th className="py-2">Remediation Guidance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {active.control_results.map((c) => (
                  <tr key={c.control_code}>
                    <td className="py-2.5 pr-3">
                      <div className="font-mono text-cyan-300">{c.control_code}</div>
                      <div className="text-slate-200">{c.title}</div>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400">{c.domain}</td>
                    <td className="py-2.5 pr-3"><StatusBadge status={c.status} /></td>
                    <td className="py-2.5 pr-3 font-mono">{c.open_findings_count}</td>
                    <td className="py-2.5 text-slate-400">{c.remediation_guidance}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
