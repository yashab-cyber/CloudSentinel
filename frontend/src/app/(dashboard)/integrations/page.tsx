"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { notificationSchema } from "@/lib/schemas";
import { formatUtc } from "@/lib/utils";
import type { CloudAccount } from "@/types/api";
import { AlertBox, Button, Card, Input, PageHeader, Select } from "@/components/ui/primitives";
import { StatusBadge } from "@/components/security/SeverityBadge";

interface Channel {
  id: string;
  name: string;
  channel: string;
  destination_display: string;
  min_severity: string;
  suppression_minutes: number;
  enabled: boolean;
}

interface Delivery {
  id: string;
  subject: string;
  status: string;
  attempts: number;
  last_error?: string;
}

interface IntegrationItem {
  id: string;
  integration_type: string;
  name: string;
  status: string;
  config_json: Record<string, unknown>;
}

interface ScheduleItem {
  id: string;
  name: string;
  cloud_account_id?: string | null;
  job_type: string;
  cron_expression: string;
  enabled: boolean;
  last_run_at?: string | null;
}

export default function IntegrationsPage() {
  const qc = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);
  const [form, setForm] = useState({
    name: "",
    channel: "slack" as "email" | "slack" | "teams" | "webhook",
    destination: "",
    signing_secret: "",
    min_severity: "high" as "critical" | "high" | "medium" | "low" | "informational",
    suppression_minutes: 30,
  });
  const [integForm, setIntegForm] = useState({
    name: "",
    integration_type: "siem" as "opa" | "ai_provider" | "siem" | "ticketing" | "oidc" | "object_storage",
    endpoint: "",
    api_token: "",
  });
  const [schedForm, setSchedForm] = useState({
    name: "",
    job_type: "full_scan" as "full_scan" | "scheduled_report" | "threat_feed_sync",
    cron_expression: "0 * * * *",
    cloud_account_id: "",
  });

  const { data: channels = [] } = useQuery({
    queryKey: ["notification-channels"],
    queryFn: () => apiRequest<Channel[]>("/notifications"),
  });

  const { data: deliveries = [] } = useQuery({
    queryKey: ["notification-deliveries"],
    queryFn: () => apiRequest<Delivery[]>("/notifications/deliveries"),
  });

  const { data: integrations = [] } = useQuery({
    queryKey: ["platform-integrations"],
    queryFn: () => apiRequest<IntegrationItem[]>("/integrations"),
  });

  const { data: schedules = [] } = useQuery({
    queryKey: ["scheduled-scans"],
    queryFn: () => apiRequest<ScheduleItem[]>("/schedules"),
  });

  const { data: accounts = [] } = useQuery({
    queryKey: ["cloud-accounts"],
    queryFn: () => apiRequest<CloudAccount[]>("/cloud-accounts"),
  });

  const addChannel = useMutation({
    mutationFn: async () => {
      const parsed = notificationSchema.parse(form);
      return apiRequest("/notifications", {
        method: "POST",
        body: JSON.stringify(parsed),
      });
    },
    onSuccess: () => {
      setMsg("Notification channel encrypted and saved.");
      setForm({ ...form, name: "", destination: "", signing_secret: "" });
      qc.invalidateQueries({ queryKey: ["notification-channels"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to save channel"),
  });

  const addIntegration = useMutation({
    mutationFn: () =>
      apiRequest("/integrations", {
        method: "POST",
        body: JSON.stringify({
          name: integForm.name,
          integration_type: integForm.integration_type,
          config_json: integForm.endpoint ? { endpoint: integForm.endpoint } : {},
          secrets: integForm.api_token ? { api_token: integForm.api_token } : {},
        }),
      }),
    onSuccess: () => {
      setMsg("External platform integration saved with encrypted secrets.");
      setIntegForm({ ...integForm, name: "", endpoint: "", api_token: "" });
      qc.invalidateQueries({ queryKey: ["platform-integrations"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to save integration"),
  });

  const addSchedule = useMutation({
    mutationFn: () =>
      apiRequest("/schedules", {
        method: "POST",
        body: JSON.stringify({
          name: schedForm.name,
          job_type: schedForm.job_type,
          cron_expression: schedForm.cron_expression,
          cloud_account_id: schedForm.cloud_account_id || undefined,
        }),
      }),
    onSuccess: () => {
      setMsg("Recurring Celery Beat schedule created.");
      setSchedForm({ ...schedForm, name: "" });
      qc.invalidateQueries({ queryKey: ["scheduled-scans"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to create schedule"),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Integrations, Alerts & Scheduled Jobs"
        subtitle="Configure encrypted Email, Slack, Teams, Webhook alert channels, SIEM/ticketing connectors, and automated Celery scan schedules."
      />

      {msg && <AlertBox tone="info">{msg}</AlertBox>}

      <Card className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200">Add Notification Channel</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Input placeholder="Channel name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <Select value={form.channel} onChange={(e) => setForm({ ...form, channel: e.target.value as "email" | "slack" | "teams" | "webhook" })}>
            <option value="slack">Slack Webhook</option>
            <option value="teams">Microsoft Teams Webhook</option>
            <option value="webhook">Signed Generic Webhook</option>
            <option value="email">Email (SMTP)</option>
          </Select>
          <Select value={form.min_severity} onChange={(e) => setForm({ ...form, min_severity: e.target.value as "critical" | "high" | "medium" | "low" | "informational" })}>
            <option value="critical">Critical Only</option>
            <option value="high">High & Critical</option>
            <option value="medium">Medium+</option>
            <option value="low">Low+</option>
          </Select>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Input placeholder="Email or HTTPS webhook URL" value={form.destination} onChange={(e) => setForm({ ...form, destination: e.target.value })} />
          <Input type="password" placeholder="Optional HMAC signing secret" value={form.signing_secret} onChange={(e) => setForm({ ...form, signing_secret: e.target.value })} />
          <Input type="number" placeholder="Suppression window (mins)" value={form.suppression_minutes} onChange={(e) => setForm({ ...form, suppression_minutes: Number(e.target.value) })} />
        </div>
        <Button size="sm" onClick={() => addChannel.mutate()}>Save Notification Channel</Button>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Configured Channels ({channels.length})</h2>
          <div className="space-y-2">
            {channels.map((c) => (
              <div key={c.id} className="rounded border border-soc-border bg-soc-bg p-3 text-xs">
                <div className="flex justify-between">
                  <span className="font-semibold text-slate-200">{c.name} ({c.channel})</span>
                  <span className="font-mono text-cyan-400">min: {c.min_severity}</span>
                </div>
                <div className="mt-1 font-mono text-slate-400">{c.destination_display} · Dedup: {c.suppression_minutes}m</div>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Recent Delivery Attempts ({deliveries.length})</h2>
          <div className="space-y-2">
            {deliveries.map((d) => (
              <div key={d.id} className="rounded border border-soc-border bg-soc-bg p-3 text-xs">
                <div className="flex justify-between">
                  <span className="font-medium text-slate-200">{d.subject}</span>
                  <StatusBadge status={d.status} />
                </div>
                {d.last_error && <div className="mt-1 text-red-400">{d.last_error}</div>}
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">External Platform Integrations ({integrations.length})</h2>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input placeholder="Integration name" value={integForm.name} onChange={(e) => setIntegForm({ ...integForm, name: e.target.value })} />
            <Select value={integForm.integration_type} onChange={(e) => setIntegForm({ ...integForm, integration_type: e.target.value as "opa" | "ai_provider" | "siem" | "ticketing" | "oidc" | "object_storage" })}>
              <option value="siem">SIEM Forwarding</option>
              <option value="ticketing">Ticketing (Jira/ServiceNow)</option>
              <option value="opa">External OPA Cluster</option>
              <option value="ai_provider">AI Provider Gateway</option>
              <option value="oidc">OIDC Identity Provider</option>
              <option value="object_storage">S3 / MinIO Object Storage</option>
            </Select>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input placeholder="Endpoint URL" value={integForm.endpoint} onChange={(e) => setIntegForm({ ...integForm, endpoint: e.target.value })} />
            <Input type="password" placeholder="Secret / API Token" value={integForm.api_token} onChange={(e) => setIntegForm({ ...integForm, api_token: e.target.value })} />
          </div>
          <Button size="sm" onClick={() => addIntegration.mutate()} disabled={!integForm.name}>Add Integration</Button>
          <div className="space-y-2 pt-2">
            {integrations.map((i) => (
              <div key={i.id} className="rounded border border-soc-border bg-soc-bg p-2.5 text-xs flex justify-between">
                <span className="font-medium text-slate-200">{i.name} ({i.integration_type})</span>
                <StatusBadge status={i.status} />
              </div>
            ))}
          </div>
        </Card>

        <Card className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Scheduled Scans & Reports ({schedules.length})</h2>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input placeholder="Schedule name" value={schedForm.name} onChange={(e) => setSchedForm({ ...schedForm, name: e.target.value })} />
            <Select value={schedForm.job_type} onChange={(e) => setSchedForm({ ...schedForm, job_type: e.target.value as "full_scan" | "scheduled_report" | "threat_feed_sync" })}>
              <option value="full_scan">Periodic Cloud Scan</option>
              <option value="scheduled_report">Scheduled Posture Report</option>
              <option value="threat_feed_sync">Threat Feed Sync</option>
            </Select>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input placeholder="Cron (e.g. 0 * * * *)" value={schedForm.cron_expression} onChange={(e) => setSchedForm({ ...schedForm, cron_expression: e.target.value })} />
            <Select value={schedForm.cloud_account_id} onChange={(e) => setSchedForm({ ...schedForm, cloud_account_id: e.target.value })}>
              <option value="">Organization-wide / All Accounts</option>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>{a.name} ({a.provider})</option>
              ))}
            </Select>
          </div>
          <Button size="sm" onClick={() => addSchedule.mutate()} disabled={!schedForm.name}>Create Schedule</Button>
          <div className="space-y-2 pt-2">
            {schedules.map((s) => (
              <div key={s.id} className="rounded border border-soc-border bg-soc-bg p-2.5 text-xs flex justify-between">
                <div>
                  <span className="font-medium text-slate-200">{s.name}</span>{" "}
                  <span className="font-mono text-cyan-400">{s.cron_expression}</span>
                </div>
                <span className="font-mono text-slate-400">Last: {formatUtc(s.last_run_at)}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
