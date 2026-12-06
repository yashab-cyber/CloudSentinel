"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { investigationSchema } from "@/lib/schemas";
import { formatUtc } from "@/lib/utils";
import { AlertBox, Button, Card, Input, PageHeader, Select, Textarea } from "@/components/ui/primitives";
import { SeverityBadge, StatusBadge } from "@/components/security/SeverityBadge";

interface InvestigationResult {
  id: string;
  question: string;
  provider: string;
  model: string;
  fallback_used: boolean;
  summary_answer: string;
  confirmed_observations: Array<{ statement: string; evidence_id: string; source: string }>;
  suspected_threats: Array<{ statement: string; evidence_id?: string; confidence?: number }>;
  ai_hypotheses: Array<{ statement: string; rationale?: string; note?: string }>;
  citations: Array<{ id: string; type: string; label: string }>;
  recommended_next_steps: string[];
  created_at: string;
}

interface SearchResults {
  resources: Array<{ id: string; name: string; external_id: string; provider: string; risk_score: number }>;
  findings: Array<{ id: string; title: string; rule_code: string; severity: string; risk_score: number }>;
  incidents: Array<{ id: string; title: string; severity: string; status: string }>;
  events: Array<{ id: string; action: string; actor_id: string; source_ip?: string; event_time: string }>;
}

function InvestigationsContent() {
  const sp = useSearchParams();
  const qc = useQueryClient();
  const [question, setQuestion] = useState("What caused the highest-risk security exposure and what should we investigate first?");
  const [incidentId, setIncidentId] = useState(sp.get("incident_id") || "");
  const [findingId, setFindingId] = useState(sp.get("finding_id") || "");
  const [resourceId, setResourceId] = useState(sp.get("resource_id") || "");
  const [searchTerm, setSearchTerm] = useState(sp.get("q") || "");
  const [searchProvider, setSearchProvider] = useState("");
  const [searchSeverity, setSearchSeverity] = useState("");
  const [searchIp, setSearchIp] = useState("");
  const [latest, setLatest] = useState<InvestigationResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const qParam = sp.get("q") || "";
  const incParam = sp.get("incident_id") || "";
  const findParam = sp.get("finding_id") || "";
  const resParam = sp.get("resource_id") || "";

  useEffect(() => {
    setSearchTerm(qParam);
  }, [qParam]);

  useEffect(() => {
    if (incParam) setIncidentId(incParam);
  }, [incParam]);

  useEffect(() => {
    if (findParam) setFindingId(findParam);
  }, [findParam]);

  useEffect(() => {
    if (resParam) setResourceId(resParam);
  }, [resParam]);

  const { data: history = [] } = useQuery({
    queryKey: ["investigations-history"],
    queryFn: () => apiRequest<Array<{ id: string; question: string; provider: string; model: string; summary_answer: string; created_at: string }>>("/investigations"),
  });

  const searchQs = new URLSearchParams();
  if (searchTerm.trim()) searchQs.set("q", searchTerm.trim());
  if (searchProvider) searchQs.set("provider", searchProvider);
  if (searchSeverity) searchQs.set("severity", searchSeverity);
  if (searchIp.trim()) searchQs.set("source_ip", searchIp.trim());
  const searchEnabled = searchTerm.trim().length >= 2 || Boolean(searchProvider || searchSeverity || searchIp.trim());

  const { data: searchData } = useQuery({
    queryKey: ["unified-search", searchTerm, searchProvider, searchSeverity, searchIp],
    queryFn: () => apiRequest<SearchResults>(`/search?${searchQs.toString()}`),
    enabled: searchEnabled,
  });

  const askMutation = useMutation({
    mutationFn: async () => {
      const parsed = investigationSchema.parse({
        question,
        incident_id: incidentId || undefined,
        finding_id: findingId || undefined,
        resource_id: resourceId || undefined,
      });
      return apiRequest<InvestigationResult>("/investigations", {
        method: "POST",
        body: JSON.stringify(parsed),
      });
    },
    onSuccess: (res) => {
      setErr(null);
      setLatest(res);
      qc.invalidateQueries({ queryKey: ["investigations-history"] });
    },
    onError: (e) => setErr(e instanceof Error ? e.message : "Investigation failed"),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Security Investigation & Unified Search"
        subtitle="Evidence-grounded analysis separating confirmed observations, suspected threats, and AI hypotheses."
      />

      <Card className="space-y-3 border-cyan-500/20">
        <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Unified Investigation Search (SQLite Indexed Telemetry & Posture)
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <Input
            placeholder="Search resource, IP, domain, identity, rule..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
          />
          <Select value={searchProvider} onChange={(e) => setSearchProvider(e.target.value)}>
            <option value="">All Providers</option>
            <option value="aws">AWS</option>
            <option value="azure">Azure</option>
            <option value="gcp">GCP</option>
            <option value="demo">Demo Sandbox</option>
          </Select>
          <Select value={searchSeverity} onChange={(e) => setSearchSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <Input
            placeholder="Source IP filter..."
            value={searchIp}
            onChange={(e) => setSearchIp(e.target.value)}
          />
        </div>
      </Card>

      {searchEnabled && searchData && (
        <Card className="space-y-4 border-cyan-500/30">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-cyan-300">
              Unified Search Results {searchTerm ? `for "${searchTerm}"` : ""}
            </h2>
          </div>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Findings ({searchData.findings.length})</div>
              {searchData.findings.map((f) => (
                <Link key={f.id} href={`/findings/${f.id}`} className="text-xs py-1.5 flex justify-between border-b border-soc-border hover:text-cyan-300">
                  <span>{f.title}</span>
                  <SeverityBadge severity={f.severity} />
                </Link>
              ))}
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Assets ({searchData.resources.length})</div>
              {searchData.resources.map((r) => (
                <Link key={r.id} href={`/assets/${r.id}`} className="text-xs py-1.5 flex justify-between border-b border-soc-border font-mono hover:text-cyan-300">
                  <span>{r.name}</span>
                  <span>{r.provider}</span>
                </Link>
              ))}
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Incidents ({searchData.incidents.length})</div>
              {searchData.incidents.map((i) => (
                <Link key={i.id} href={`/incidents/${i.id}`} className="text-xs py-1.5 flex justify-between border-b border-soc-border hover:text-cyan-300">
                  <span>{i.title}</span>
                  <StatusBadge status={i.status} />
                </Link>
              ))}
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Events ({searchData.events.length})</div>
              {searchData.events.map((e) => (
                <div key={e.id} className="text-xs py-1.5 flex justify-between border-b border-soc-border font-mono">
                  <span>{e.action} ({e.actor_id})</span>
                  <span>{e.source_ip || "—"}</span>
                </div>
              ))}
            </div>
          </div>
        </Card>
      )}

      <Card className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200">Ask CloudSentinel Investigator</h2>
        {err && <AlertBox tone="error">{err}</AlertBox>}
        <Textarea rows={3} value={question} onChange={(e) => setQuestion(e.target.value)} />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Input placeholder="Optional Incident UUID" value={incidentId} onChange={(e) => setIncidentId(e.target.value)} />
          <Input placeholder="Optional Finding UUID" value={findingId} onChange={(e) => setFindingId(e.target.value)} />
          <Input placeholder="Optional Resource UUID" value={resourceId} onChange={(e) => setResourceId(e.target.value)} />
        </div>
        <Button onClick={() => askMutation.mutate()} disabled={askMutation.isPending}>
          {askMutation.isPending ? "Investigating..." : "Run Evidence-Grounded Investigation"}
        </Button>
      </Card>

      {latest && (
        <Card className="space-y-4 border-cyan-500/40">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span className="font-mono">Provider: {latest.provider} / Model: {latest.model}</span>
            <span>{latest.fallback_used ? "Deterministic Fallback Used" : "Direct Evidence Grounded"}</span>
          </div>
          <div className="whitespace-pre-line rounded bg-soc-bg p-3 text-sm text-slate-200">
            {latest.summary_answer}
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="rounded border border-emerald-500/30 bg-emerald-950/20 p-3">
              <div className="text-xs font-semibold text-emerald-300 mb-2">
                Confirmed Observations ({latest.confirmed_observations.length})
              </div>
              {latest.confirmed_observations.map((c, i) => (
                <div key={i} className="mb-2 text-xs text-slate-200">
                  • {c.statement} <span className="font-mono text-[10px] text-emerald-400">[{c.source}]</span>
                </div>
              ))}
            </div>
            <div className="rounded border border-amber-500/30 bg-amber-950/20 p-3">
              <div className="text-xs font-semibold text-amber-300 mb-2">
                Suspected Threats ({latest.suspected_threats.length})
              </div>
              {latest.suspected_threats.map((s, i) => (
                <div key={i} className="mb-2 text-xs text-slate-200">• {s.statement}</div>
              ))}
            </div>
            <div className="rounded border border-cyan-500/30 bg-cyan-950/20 p-3">
              <div className="text-xs font-semibold text-cyan-300 mb-2">
                AI Hypotheses ({latest.ai_hypotheses.length})
              </div>
              {latest.ai_hypotheses.map((h, i) => (
                <div key={i} className="mb-2 text-xs text-slate-200">• {h.statement}</div>
              ))}
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold text-slate-300 mb-1">Recommended Next Steps</div>
            <ul className="list-disc pl-5 text-xs text-slate-300 space-y-1">
              {latest.recommended_next_steps.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
          </div>
        </Card>
      )}

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Investigation Audit History ({history.length})</h2>
        <div className="space-y-2">
          {history.map((item) => (
            <div key={item.id} className="rounded border border-soc-border bg-soc-bg p-3 text-xs">
              <div className="flex justify-between text-slate-400 font-mono">
                <span>{item.provider} / {item.model}</span>
                <span>{formatUtc(item.created_at)}</span>
              </div>
              <div className="mt-1 font-medium text-cyan-300">{item.question}</div>
              <div className="mt-1 text-slate-400 line-clamp-2">{item.summary_answer}</div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}

export default function InvestigationsPage() {
  return (
    <Suspense fallback={<div className="text-sm text-slate-400">Loading AI Investigator...</div>}>
      <InvestigationsContent />
    </Suspense>
  );
}
