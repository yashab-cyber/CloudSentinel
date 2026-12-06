"use client";

import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { CloudEventRecord } from "@/types/api";
import { Button, Card, EmptyState, Input, PageHeader, Select } from "@/components/ui/primitives";
import { ProviderBadge, StatusBadge } from "@/components/security/SeverityBadge";

interface ThreatEventDetail extends CloudEventRecord {
  actor_type?: string;
  user_agent?: string | null;
  geo_city?: string | null;
  asn?: string | null;
  bytes_transferred?: number;
  raw_metadata?: Record<string, unknown>;
}

export default function ThreatsPage() {
  const [provider, setProvider] = useState("");
  const [actor, setActor] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [eventType, setEventType] = useState("");
  const [anomalousOnly, setAnomalousOnly] = useState(false);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  const qs = new URLSearchParams();
  if (provider) qs.set("provider", provider);
  if (actor) qs.set("actor_id", actor);
  if (sourceIp) qs.set("source_ip", sourceIp);
  if (eventType) qs.set("event_type", eventType);
  if (anomalousOnly) qs.set("anomalous_only", "true");

  const { data: events = [], isLoading } = useQuery({
    queryKey: ["cloud-events", provider, actor, sourceIp, eventType, anomalousOnly],
    queryFn: () => apiRequest<CloudEventRecord[]>(`/events?${qs.toString()}`),
  });

  const { data: detail } = useQuery({
    queryKey: ["threat-detail", selectedEventId],
    queryFn: () => apiRequest<ThreatEventDetail>(`/threats/${selectedEventId}`),
    enabled: Boolean(selectedEventId),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Monitoring & Event Explorer"
        subtitle="Normalized multi-cloud audit events with behavioural anomaly scoring and threat intelligence correlation."
      />

      <Card>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-5">
          <Select value={provider} onChange={(e) => setProvider(e.target.value)}>
            <option value="">All Providers</option>
            <option value="aws">AWS</option>
            <option value="azure">Azure</option>
            <option value="gcp">GCP</option>
            <option value="demo">Demo Sandbox</option>
          </Select>
          <Input placeholder="Filter actor / principal..." value={actor} onChange={(e) => setActor(e.target.value)} />
          <Input placeholder="Filter source IP..." value={sourceIp} onChange={(e) => setSourceIp(e.target.value)} />
          <Input placeholder="Filter event type..." value={eventType} onChange={(e) => setEventType(e.target.value)} />
          <label className="flex items-center gap-2 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-xs text-slate-300 cursor-pointer">
            <input type="checkbox" checked={anomalousOnly} onChange={(e) => setAnomalousOnly(e.target.checked)} />
            Anomalous Events Only
          </label>
        </div>
      </Card>

      {detail && (
        <Card className="space-y-3 border-cyan-500/40">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-cyan-300">
              Event Telemetry Inspector — {detail.action} ({detail.provider.toUpperCase()})
            </h2>
            <Button size="sm" variant="ghost" onClick={() => setSelectedEventId(null)}>Close</Button>
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs font-mono sm:grid-cols-4">
            <div><span className="text-slate-400">Actor:</span> {detail.actor_id}</div>
            <div><span className="text-slate-400">IP / ASN:</span> {detail.source_ip || "—"} {detail.asn ? `(${detail.asn})` : ""}</div>
            <div><span className="text-slate-400">Geo:</span> {detail.geo_city ? `${detail.geo_city}, ` : ""}{detail.geo_country || "—"}</div>
            <div><span className="text-slate-400">Bytes:</span> {detail.bytes_transferred ?? 0}</div>
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Threat Intelligence Matches</div>
              <pre className="max-h-40 overflow-auto rounded bg-soc-bg p-2 font-mono text-[11px] text-amber-200">
                {JSON.stringify(detail.threat_intel_matches, null, 2)}
              </pre>
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-1">Normalized Metadata</div>
              <pre className="max-h-40 overflow-auto rounded bg-soc-bg p-2 font-mono text-[11px] text-slate-300">
                {JSON.stringify(detail.raw_metadata || {}, null, 2)}
              </pre>
            </div>
          </div>
        </Card>
      )}

      {isLoading ? (
        <div className="text-sm text-slate-400">Querying cloud audit telemetry...</div>
      ) : events.length === 0 ? (
        <EmptyState title="No cloud events found" description="Run a cloud account scan or ingest normalized cloud audit events." />
      ) : (
        <Card className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Provider</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Source IP / Geo</th>
                <th className="px-4 py-3">Anomaly Score</th>
                <th className="px-4 py-3">Reasons & IOC Context</th>
                <th className="px-4 py-3">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-soc-panel/40">
                  <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(ev.event_time)}</td>
                  <td className="px-4 py-3"><ProviderBadge provider={ev.provider} /></td>
                  <td className="px-4 py-3 font-mono text-cyan-300">{ev.action}</td>
                  <td className="px-4 py-3 font-mono text-slate-200">{ev.actor_id}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {ev.source_ip || "—"} {ev.geo_country ? `(${ev.geo_country})` : ""}
                  </td>
                  <td className="px-4 py-3">
                    {ev.is_anomalous ? (
                      <span className="font-mono font-bold text-red-400">{ev.anomaly_score}</span>
                    ) : (
                      <StatusBadge status={ev.status} />
                    )}
                  </td>
                  <td className="px-4 py-3 max-w-md text-slate-300">
                    {ev.anomaly_reasons.length > 0 ? ev.anomaly_reasons.join(" | ") : "Baseline activity"}
                  </td>
                  <td className="px-4 py-3">
                    <Button size="sm" variant="ghost" onClick={() => setSelectedEventId(ev.id)}>
                      Inspect
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
