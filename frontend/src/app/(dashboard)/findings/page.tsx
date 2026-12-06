"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { Finding } from "@/types/api";
import { AlertBox, Button, Card, EmptyState, Input, PageHeader, Select, Textarea } from "@/components/ui/primitives";
import { ProviderBadge, SeverityBadge, StatusBadge } from "@/components/security/SeverityBadge";

interface SecurityRuleRow {
  id: string;
  rule_code: string;
  name: string;
  description: string;
  provider: string;
  affected_resource_types: string[];
  risk_category: string;
  severity: string;
  evaluation_mode: string;
  is_builtin: boolean;
  enabled: boolean;
}

function FindingsContent() {
  const sp = useSearchParams();
  const qc = useQueryClient();
  const [tab, setTab] = useState<"findings" | "rules">("findings");
  const [severity, setSeverity] = useState(sp.get("severity") || "");
  const [statusFilter, setStatusFilter] = useState("open");

  const sevParam = sp.get("severity") || "";
  useEffect(() => {
    setSeverity(sevParam);
  }, [sevParam]);
  const [provider, setProvider] = useState("");
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");
  const [ruleMsg, setRuleMsg] = useState<string | null>(null);
  const [ruleForm, setRuleForm] = useState({
    rule_code: "",
    name: "",
    description: "",
    provider: "multi" as "aws" | "azure" | "gcp" | "demo" | "multi",
    affected_resource_types: "storage_bucket",
    risk_category: "storage" as "storage" | "iam" | "network" | "compute" | "database" | "logging",
    severity: "high" as "critical" | "high" | "medium" | "low" | "informational",
    evaluation_mode: "ast" as "ast" | "rego",
    condition_ast_json: '{"field": "configuration.public_access", "op": "eq", "value": true}',
    rego_policy: "",
    remediation_instructions: "Restrict public access and verify resource policy.",
  });

  const qs = new URLSearchParams();
  if (severity) qs.set("severity", severity);
  if (statusFilter) qs.set("status", statusFilter);
  if (provider) qs.set("provider", provider);
  if (category) qs.set("risk_category", category);
  if (search) qs.set("search", search);

  const { data, isLoading } = useQuery({
    queryKey: ["findings", severity, statusFilter, provider, category, search],
    queryFn: () => apiRequest<{ total: number; items: Finding[] }>(`/findings?${qs.toString()}`),
  });

  const { data: rules = [] } = useQuery({
    queryKey: ["detection-rules"],
    queryFn: () => apiRequest<SecurityRuleRow[]>("/rules"),
    enabled: tab === "rules",
  });

  const createRule = useMutation({
    mutationFn: async () => {
      const payload: Record<string, unknown> = {
        rule_code: ruleForm.rule_code,
        name: ruleForm.name,
        description: ruleForm.description,
        provider: ruleForm.provider,
        affected_resource_types: ruleForm.affected_resource_types
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        risk_category: ruleForm.risk_category,
        severity: ruleForm.severity,
        evaluation_mode: ruleForm.evaluation_mode,
        remediation_instructions: ruleForm.remediation_instructions,
      };
      if (ruleForm.evaluation_mode === "ast") {
        payload.condition_ast = JSON.parse(ruleForm.condition_ast_json);
      } else {
        payload.rego_policy = ruleForm.rego_policy;
      }
      return apiRequest("/rules", { method: "POST", body: JSON.stringify(payload) });
    },
    onSuccess: () => {
      setRuleMsg("Custom detection rule registered and active for subsequent scans.");
      setRuleForm({ ...ruleForm, rule_code: "", name: "", description: "" });
      qc.invalidateQueries({ queryKey: ["detection-rules"] });
    },
    onError: (e) => setRuleMsg(e instanceof Error ? e.message : "Failed to create custom rule"),
  });

  const items = data?.items || [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Findings & Detection Rules"
        subtitle="Prioritized CSPM misconfigurations, native cloud security alerts, and declarative AST/Rego detection policies."
        actions={
          <div className="flex gap-2">
            <Button size="sm" variant={tab === "findings" ? "primary" : "secondary"} onClick={() => setTab("findings")}>
              Findings ({data?.total ?? items.length})
            </Button>
            <Button size="sm" variant={tab === "rules" ? "primary" : "secondary"} onClick={() => setTab("rules")}>
              Detection Rules & Custom Policies
            </Button>
          </div>
        }
      />

      {tab === "findings" ? (
        <>
          <Card>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-5">
              <Input placeholder="Search rule or title..." value={search} onChange={(e) => setSearch(e.target.value)} />
              <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                <option value="">All Statuses</option>
                <option value="open">Open</option>
                <option value="resolved">Resolved</option>
                <option value="suppressed">Suppressed</option>
                <option value="false_positive">False Positive</option>
              </Select>
              <Select value={provider} onChange={(e) => setProvider(e.target.value)}>
                <option value="">All Providers</option>
                <option value="aws">AWS</option>
                <option value="azure">Azure</option>
                <option value="gcp">GCP</option>
                <option value="demo">Demo Sandbox</option>
              </Select>
              <Select value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">All Categories</option>
                <option value="storage">Storage</option>
                <option value="iam">Identity & Access</option>
                <option value="network">Network</option>
                <option value="compute">Compute</option>
                <option value="database">Database</option>
                <option value="logging">Logging</option>
              </Select>
            </div>
          </Card>

          {isLoading ? (
            <div className="text-sm text-slate-400">Loading findings...</div>
          ) : items.length === 0 ? (
            <EmptyState title="No findings match current filters" description="All evaluated resources passed or adjust your severity/status filter." />
          ) : (
            <Card className="overflow-x-auto p-0">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Title & Rule</th>
                    <th className="px-4 py-3">Provider</th>
                    <th className="px-4 py-3">Category</th>
                    <th className="px-4 py-3">Risk Score</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Last Observed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {items.map((f) => (
                    <tr key={f.id} className="hover:bg-soc-panel/40">
                      <td className="px-4 py-3"><SeverityBadge severity={f.severity} /></td>
                      <td className="px-4 py-3">
                        <Link href={`/findings/${f.id}`} className="font-medium text-cyan-300 hover:underline">
                          {f.title}
                        </Link>
                        <div className="font-mono text-[11px] text-slate-500">{f.rule_code} · {f.region}</div>
                      </td>
                      <td className="px-4 py-3"><ProviderBadge provider={f.provider} /></td>
                      <td className="px-4 py-3 text-slate-300 uppercase text-[11px]">{f.risk_category}</td>
                      <td className="px-4 py-3 font-mono font-bold text-slate-100">{f.risk_score}</td>
                      <td className="px-4 py-3"><StatusBadge status={f.status} /></td>
                      <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(f.last_observed_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
        </>
      ) : (
        <div className="space-y-6">
          <Card className="space-y-4 border-cyan-500/30">
            <h2 className="text-sm font-semibold text-cyan-300">Create Custom Detection Rule (No Code Changes Required)</h2>
            {ruleMsg && <AlertBox tone="info">{ruleMsg}</AlertBox>}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Input placeholder="Rule Code (e.g. CUSTOM-STR-001)" value={ruleForm.rule_code} onChange={(e) => setRuleForm({ ...ruleForm, rule_code: e.target.value })} />
              <Input placeholder="Rule Name" value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} />
              <Input placeholder="Resource Types (csv)" value={ruleForm.affected_resource_types} onChange={(e) => setRuleForm({ ...ruleForm, affected_resource_types: e.target.value })} />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
              <Select value={ruleForm.provider} onChange={(e) => setRuleForm({ ...ruleForm, provider: e.target.value as "aws" | "azure" | "gcp" | "demo" | "multi" })}>
                <option value="multi">Multi-Cloud</option>
                <option value="aws">AWS</option>
                <option value="azure">Azure</option>
                <option value="gcp">GCP</option>
                <option value="demo">Demo Sandbox</option>
              </Select>
              <Select value={ruleForm.risk_category} onChange={(e) => setRuleForm({ ...ruleForm, risk_category: e.target.value as "storage" | "iam" | "network" | "compute" | "database" | "logging" })}>
                <option value="storage">Storage</option>
                <option value="iam">IAM</option>
                <option value="network">Network</option>
                <option value="compute">Compute</option>
                <option value="database">Database</option>
                <option value="logging">Logging</option>
              </Select>
              <Select value={ruleForm.severity} onChange={(e) => setRuleForm({ ...ruleForm, severity: e.target.value as "critical" | "high" | "medium" | "low" | "informational" })}>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Select value={ruleForm.evaluation_mode} onChange={(e) => setRuleForm({ ...ruleForm, evaluation_mode: e.target.value as "ast" | "rego" })}>
                <option value="ast">Safe Declarative AST</option>
                <option value="rego">OPA / Rego Policy</option>
              </Select>
            </div>
            <Input placeholder="Rule description" value={ruleForm.description} onChange={(e) => setRuleForm({ ...ruleForm, description: e.target.value })} />
            {ruleForm.evaluation_mode === "ast" ? (
              <Textarea rows={3} className="font-mono text-xs" value={ruleForm.condition_ast_json} onChange={(e) => setRuleForm({ ...ruleForm, condition_ast_json: e.target.value })} />
            ) : (
              <Textarea rows={4} className="font-mono text-xs" placeholder="package cloudsentinel.custom..." value={ruleForm.rego_policy} onChange={(e) => setRuleForm({ ...ruleForm, rego_policy: e.target.value })} />
            )}
            <Input placeholder="Remediation instructions" value={ruleForm.remediation_instructions} onChange={(e) => setRuleForm({ ...ruleForm, remediation_instructions: e.target.value })} />
            <Button size="sm" onClick={() => createRule.mutate()} disabled={!ruleForm.rule_code || !ruleForm.name || createRule.isPending}>
              Register Custom Rule
            </Button>
          </Card>

          <Card className="overflow-x-auto p-0">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                <tr>
                  <th className="px-4 py-3">Rule Code</th>
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Provider</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Engine</th>
                  <th className="px-4 py-3">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-3 font-mono text-cyan-300">{r.rule_code}</td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-200">{r.name}</div>
                      <div className="text-slate-400 line-clamp-1">{r.description}</div>
                    </td>
                    <td className="px-4 py-3"><ProviderBadge provider={r.provider} /></td>
                    <td className="px-4 py-3 uppercase text-slate-300">{r.risk_category}</td>
                    <td className="px-4 py-3"><SeverityBadge severity={r.severity} /></td>
                    <td className="px-4 py-3 font-mono text-slate-300">{r.evaluation_mode}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{r.is_builtin ? "Built-in" : "Custom"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </div>
      )}
    </div>
  );
}

export default function FindingsPage() {
  return (
    <Suspense fallback={<div className="text-sm text-slate-400">Loading findings...</div>}>
      <FindingsContent />
    </Suspense>
  );
}
