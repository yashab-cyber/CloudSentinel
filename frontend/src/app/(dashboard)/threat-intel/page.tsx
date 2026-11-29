"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import { AlertBox, Button, Card, Input, PageHeader, Select } from "@/components/ui/primitives";
import { SeverityBadge } from "@/components/security/SeverityBadge";

interface FeedRow {
  id: string;
  name: string;
  feed_type: string;
  source_url?: string;
  last_status: string;
  indicator_count: number;
  last_synced_at?: string;
}

interface IndicatorRow {
  id: string;
  indicator_type: string;
  indicator_value: string;
  source_name: string;
  confidence: number;
  severity: string;
  expires_at?: string;
  is_false_positive: boolean;
}

export default function ThreatIntelPage() {
  const qc = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);
  const [indForm, setIndForm] = useState({
    indicator_type: "ip",
    indicator_value: "",
    source_name: "analyst-intel",
    severity: "high",
    confidence: "0.9",
  });
  const [feedForm, setFeedForm] = useState({
    name: "",
    feed_type: "json_list",
    source_url: "",
  });

  const { data: feeds = [] } = useQuery({
    queryKey: ["ti-feeds"],
    queryFn: () => apiRequest<FeedRow[]>("/threat-intel/feeds"),
  });

  const { data: indicators = [] } = useQuery({
    queryKey: ["ti-indicators"],
    queryFn: () => apiRequest<IndicatorRow[]>("/threat-intel/indicators"),
  });

  const addIndicator = useMutation({
    mutationFn: () =>
      apiRequest("/threat-intel/indicators", {
        method: "POST",
        body: JSON.stringify({
          ...indForm,
          confidence: Number(indForm.confidence),
        }),
      }),
    onSuccess: () => {
      setMsg("IOC indicator added with source attribution.");
      setIndForm({ ...indForm, indicator_value: "" });
      qc.invalidateQueries({ queryKey: ["ti-indicators"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to add indicator"),
  });

  const addFeed = useMutation({
    mutationFn: () =>
      apiRequest("/threat-intel/feeds", {
        method: "POST",
        body: JSON.stringify(feedForm),
      }),
    onSuccess: () => {
      setMsg("Threat feed registered.");
      setFeedForm({ name: "", feed_type: "json_list", source_url: "" });
      qc.invalidateQueries({ queryKey: ["ti-feeds"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to add feed"),
  });

  const syncFeed = useMutation({
    mutationFn: (id: string) => apiRequest<{ synced_indicators: number }>(`/threat-intel/feeds/${id}/sync`, { method: "POST" }),
    onSuccess: (r) => {
      setMsg(`Synced ${r.synced_indicators} indicators.`);
      qc.invalidateQueries({ queryKey: ["ti-feeds"] });
      qc.invalidateQueries({ queryKey: ["ti-indicators"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Sync failed"),
  });

  const toggleFp = useMutation({
    mutationFn: ({ id, current }: { id: string; current: boolean }) =>
      apiRequest(`/threat-intel/indicators/${id}`, {
        method: "PATCH",
        body: JSON.stringify({
          is_false_positive: !current,
          false_positive_reason: !current ? "Analyst suppressed false positive" : undefined,
        }),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ti-indicators"] }),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cloud Threat Intelligence"
        subtitle="Manage external threat feeds, IOC attribution, indicator expiration, and false-positive controls."
      />

      {msg && <AlertBox tone="info">{msg}</AlertBox>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Add Threat Indicator (IOC)</h2>
          <div className="grid grid-cols-2 gap-3">
            <Select value={indForm.indicator_type} onChange={(e) => setIndForm({ ...indForm, indicator_type: e.target.value })}>
              <option value="ip">IP Address</option>
              <option value="cidr">CIDR Range</option>
              <option value="domain">Suspicious Domain</option>
              <option value="credential_hash_prefix">Compromised Credential Hash Prefix</option>
              <option value="user_agent">Malicious User-Agent</option>
            </Select>
            <Select value={indForm.severity} onChange={(e) => setIndForm({ ...indForm, severity: e.target.value })}>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </Select>
          </div>
          <Input placeholder="Indicator value (e.g. 203.0.113.45 or bad-c2.example)" value={indForm.indicator_value} onChange={(e) => setIndForm({ ...indForm, indicator_value: e.target.value })} />
          <Input placeholder="Source attribution" value={indForm.source_name} onChange={(e) => setIndForm({ ...indForm, source_name: e.target.value })} />
          <Button size="sm" onClick={() => addIndicator.mutate()} disabled={!indForm.indicator_value}>Add Indicator</Button>
        </Card>

        <Card className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Configure External Threat Feed</h2>
          <Input placeholder="Feed name" value={feedForm.name} onChange={(e) => setFeedForm({ ...feedForm, name: e.target.value })} />
          <div className="grid grid-cols-2 gap-3">
            <Select value={feedForm.feed_type} onChange={(e) => setFeedForm({ ...feedForm, feed_type: e.target.value })}>
              <option value="json_list">JSON Feed</option>
              <option value="stix_json">STIX 2.1 JSON</option>
              <option value="csv">CSV Feed</option>
              <option value="manual">Manual Source</option>
            </Select>
            <Input placeholder="https://feeds.example/iocs.json" value={feedForm.source_url} onChange={(e) => setFeedForm({ ...feedForm, source_url: e.target.value })} />
          </div>
          <Button size="sm" onClick={() => addFeed.mutate()} disabled={!feedForm.name}>Save Threat Feed</Button>
        </Card>
      </div>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Configured Threat Feeds ({feeds.length})</h2>
        <div className="space-y-2">
          {feeds.map((f) => (
            <div key={f.id} className="flex items-center justify-between rounded border border-soc-border bg-soc-bg p-3 text-xs">
              <div>
                <div className="font-semibold text-slate-200">{f.name} <span className="font-mono text-slate-400">({f.feed_type})</span></div>
                <div className="text-slate-400">{f.source_url || "Manual"} · Indicators: {f.indicator_count} · Status: {f.last_status}</div>
              </div>
              {f.source_url && (
                <Button size="sm" variant="secondary" onClick={() => syncFeed.mutate(f.id)}>Sync Now</Button>
              )}
            </div>
          ))}
        </div>
      </Card>

      <Card className="overflow-x-auto p-0">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
            <tr>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Indicator</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Confidence</th>
              <th className="px-4 py-3">Expires</th>
              <th className="px-4 py-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border">
            {indicators.map((i) => (
              <tr key={i.id} className={i.is_false_positive ? "opacity-50" : ""}>
                <td className="px-4 py-3 font-mono">{i.indicator_type}</td>
                <td className="px-4 py-3 font-mono text-cyan-300">{i.indicator_value}</td>
                <td className="px-4 py-3">{i.source_name}</td>
                <td className="px-4 py-3"><SeverityBadge severity={i.severity} /></td>
                <td className="px-4 py-3 font-mono">{Math.round(i.confidence * 100)}%</td>
                <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(i.expires_at)}</td>
                <td className="px-4 py-3">
                  <Button size="sm" variant="ghost" onClick={() => toggleFp.mutate({ id: i.id, current: i.is_false_positive })}>
                    {i.is_false_positive ? "Restore IOC" : "Mark False Positive"}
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
