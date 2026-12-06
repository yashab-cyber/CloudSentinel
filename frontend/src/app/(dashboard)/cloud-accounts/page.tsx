"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import { cloudAccountSchema } from "@/lib/schemas";
import type { CloudAccount } from "@/types/api";
import {
  AlertBox,
  Button,
  Card,
  EmptyState,
  Input,
  PageHeader,
  Select,
  Textarea,
} from "@/components/ui/primitives";
import { ProviderBadge, StatusBadge } from "@/components/security/SeverityBadge";

export default function CloudAccountsPage() {
  const qc = useQueryClient();
  const [showAdd, setShowAdd] = useState(false);
  const [rotatingAccount, setRotatingAccount] = useState<CloudAccount | null>(null);
  const [rotateForm, setRotateForm] = useState({
    role_arn: "",
    external_id: "",
    tenant_id: "",
    client_id: "",
    client_secret: "",
    service_account_json: "",
  });
  const [feedback, setFeedback] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const [form, setForm] = useState({
    name: "",
    provider: "aws" as "aws" | "azure" | "gcp" | "demo",
    account_identifier: "",
    auth_mode: "iam_role",
    access_mode: "read_only" as "read_only" | "read_write",
    regions_csv: "us-east-1",
    role_arn: "",
    external_id: "",
    tenant_id: "",
    client_id: "",
    client_secret: "",
    service_account_json: "",
  });

  const { data: accounts = [], isLoading } = useQuery({
    queryKey: ["cloud-accounts"],
    queryFn: () => apiRequest<CloudAccount[]>("/cloud-accounts"),
  });

  const createMutation = useMutation({
    mutationFn: async () => {
      const parsed = cloudAccountSchema.parse(form);
      const credentials: Record<string, unknown> = { auth_mode: parsed.auth_mode };
      if (parsed.provider === "aws") {
        credentials.role_arn = parsed.role_arn;
        if (parsed.external_id) credentials.external_id = parsed.external_id;
      } else if (parsed.provider === "azure") {
        credentials.subscription_id = parsed.account_identifier;
        if (parsed.tenant_id) credentials.tenant_id = parsed.tenant_id;
        if (parsed.client_id) credentials.client_id = parsed.client_id;
        if (parsed.client_secret) credentials.client_secret = parsed.client_secret;
      } else if (parsed.provider === "gcp") {
        credentials.project_id = parsed.account_identifier;
        if (parsed.auth_mode === "service_account" && parsed.service_account_json) {
          credentials.service_account_info = JSON.parse(parsed.service_account_json);
        }
      } else if (parsed.provider === "demo") {
        credentials.sandbox = true;
      }

      return apiRequest<CloudAccount>("/cloud-accounts", {
        method: "POST",
        body: JSON.stringify({
          name: parsed.name,
          provider: parsed.provider,
          account_identifier: parsed.account_identifier,
          auth_mode: parsed.auth_mode,
          access_mode: parsed.access_mode,
          regions: parsed.regions_csv
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          credentials,
        }),
      });
    },
    onSuccess: () => {
      setFeedback({ tone: "success", text: "Cloud account connected with encrypted credentials." });
      setShowAdd(false);
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
    },
    onError: (err) => {
      setFeedback({ tone: "error", text: err instanceof Error ? err.message : "Failed to connect account" });
    },
  });

  const validateMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ valid: boolean; status: string; message: string }>(`/cloud-accounts/${id}/validate`, {
        method: "POST",
      }),
    onSuccess: (res) => {
      setFeedback({
        tone: res.valid ? "success" : "error",
        text: `${res.status}: ${res.message}`,
      });
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
    },
    onError: (err) => setFeedback({ tone: "error", text: String(err) }),
  });

  const scanMutation = useMutation({
    mutationFn: ({ id, asyncMode }: { id: string; asyncMode?: boolean }) =>
      apiRequest<{
        status: string;
        task_id?: string;
        discovered_assets?: number;
        open_findings?: number;
        posture_score?: number;
      }>(`/cloud-accounts/${id}/scan${asyncMode ? "?async_mode=true" : ""}`, { method: "POST" }),
    onSuccess: (res) => {
      setFeedback({
        tone: "success",
        text:
          res.status === "queued"
            ? `Background scan queued (task ${res.task_id || "pending"}).`
            : `Scan completed: ${res.discovered_assets ?? 0} assets discovered, ${res.open_findings ?? 0} open findings, posture ${res.posture_score ?? 100}%.`,
      });
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
      qc.invalidateQueries({ queryKey: ["dashboard-overview"] });
    },
    onError: (err) => setFeedback({ tone: "error", text: err instanceof Error ? err.message : "Scan failed" }),
  });

  const demoMutation = useMutation({
    mutationFn: () =>
      apiRequest<{
        account: CloudAccount;
        scan: {
          discovered_assets: number;
          open_findings: number;
          incidents_correlated: number;
          posture_score: number;
        };
      }>("/cloud-accounts/demo-target", { method: "POST" }),
    onSuccess: (res) => {
      setFeedback({
        tone: "success",
        text: `Demo Target scanned: ${res.scan.discovered_assets} assets, ${res.scan.open_findings} findings, ${res.scan.incidents_correlated} incident(s), posture ${res.scan.posture_score}%.`,
      });
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
      qc.invalidateQueries({ queryKey: ["dashboard-overview"] });
    },
    onError: (err) => setFeedback({ tone: "error", text: err instanceof Error ? err.message : "Demo launch failed" }),
  });

  const rotateMutation = useMutation({
    mutationFn: async (acct: CloudAccount) => {
      const credentials: Record<string, unknown> = { auth_mode: acct.auth_mode };
      if (acct.provider === "aws") {
        credentials.role_arn = rotateForm.role_arn;
        if (rotateForm.external_id) credentials.external_id = rotateForm.external_id;
      } else if (acct.provider === "azure") {
        credentials.subscription_id = acct.account_identifier;
        if (rotateForm.tenant_id) credentials.tenant_id = rotateForm.tenant_id;
        if (rotateForm.client_id) credentials.client_id = rotateForm.client_id;
        if (rotateForm.client_secret) credentials.client_secret = rotateForm.client_secret;
      } else if (acct.provider === "gcp") {
        credentials.project_id = acct.account_identifier;
        if (rotateForm.service_account_json) {
          credentials.service_account_info = JSON.parse(rotateForm.service_account_json);
        }
      }
      return apiRequest(`/cloud-accounts/${acct.id}/rotate-credentials`, {
        method: "POST",
        body: JSON.stringify({ credentials }),
      });
    },
    onSuccess: () => {
      setFeedback({ tone: "success", text: "Cloud credentials rotated and re-encrypted." });
      setRotatingAccount(null);
      setRotateForm({
        role_arn: "",
        external_id: "",
        tenant_id: "",
        client_id: "",
        client_secret: "",
        service_account_json: "",
      });
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
    },
    onError: (err) => setFeedback({ tone: "error", text: err instanceof Error ? err.message : "Rotation failed" }),
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => apiRequest(`/cloud-accounts/${id}/revoke`, { method: "POST" }),
    onSuccess: () => {
      setFeedback({ tone: "success", text: "Credentials revoked." });
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
    },
    onError: (err) => setFeedback({ tone: "error", text: err instanceof Error ? err.message : "Revocation failed" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiRequest(`/cloud-accounts/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setFeedback({ tone: "success", text: "Cloud account removed." });
      qc.invalidateQueries({ queryKey: ["cloud-accounts"] });
    },
    onError: (err) => setFeedback({ tone: "error", text: err instanceof Error ? err.message : "Delete failed" }),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cloud Accounts"
        subtitle="Connect AWS, Azure, GCP, or a built-in Demo Sandbox Target using least-privilege read-only permissions."
        actions={
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => demoMutation.mutate()} disabled={demoMutation.isPending}>
              {demoMutation.isPending ? "Scanning Demo Target..." : "Launch Demo Target"}
            </Button>
            <Button onClick={() => setShowAdd((v) => !v)}>{showAdd ? "Cancel" : "Connect Cloud Account"}</Button>
          </div>
        }
      />

      {feedback && <AlertBox tone={feedback.tone}>{feedback.text}</AlertBox>}

      {showAdd && (
        <Card className="space-y-4 border-cyan-500/30">
          <h2 className="text-sm font-semibold text-cyan-300">New Cloud Account Integration</h2>
          <AlertBox tone="info">
            CloudSentinel defaults to <strong>read-only</strong> permissions and prohibits root credentials.
          </AlertBox>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-slate-300">Cloud Provider</label>
              <Select
                value={form.provider}
                onChange={(e) => {
                  const p = e.target.value as "aws" | "azure" | "gcp" | "demo";
                  setForm({
                    ...form,
                    provider: p,
                    auth_mode:
                      p === "aws"
                        ? "iam_role"
                        : p === "azure"
                          ? "service_principal"
                          : p === "gcp"
                            ? "workload_identity"
                            : "demo_sandbox",
                    account_identifier: p === "demo" && !form.account_identifier ? "demo-sandbox-01" : form.account_identifier,
                  });
                }}
              >
                <option value="aws">Amazon Web Services (AWS)</option>
                <option value="azure">Microsoft Azure</option>
                <option value="gcp">Google Cloud Platform (GCP)</option>
                <option value="demo">Demo Sandbox Target (Simulated Cloud)</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-300">Display Name</label>
              <Input
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder={form.provider === "demo" ? "College Project Demo Target" : "Production AWS Core"}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-300">
                {form.provider === "aws"
                  ? "AWS Account ID"
                  : form.provider === "azure"
                    ? "Subscription ID"
                    : form.provider === "gcp"
                      ? "GCP Project ID"
                      : "Demo Sandbox Identifier"}
              </label>
              <Input
                value={form.account_identifier}
                onChange={(e) => setForm({ ...form, account_identifier: e.target.value })}
                placeholder={
                  form.provider === "aws"
                    ? "123456789012"
                    : form.provider === "azure"
                      ? "sub-uuid"
                      : form.provider === "gcp"
                        ? "prod-gcp-project"
                        : "demo-sandbox-01"
                }
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-300">Authentication Mode</label>
              <Select value={form.auth_mode} onChange={(e) => setForm({ ...form, auth_mode: e.target.value })}>
                {form.provider === "aws" && <option value="iam_role">IAM Cross-Account Role (Recommended)</option>}
                {form.provider === "azure" && (
                  <>
                    <option value="service_principal">Entra Service Principal</option>
                    <option value="managed_identity">Managed Identity</option>
                  </>
                )}
                {form.provider === "gcp" && (
                  <>
                    <option value="workload_identity">Workload Identity (Recommended)</option>
                    <option value="service_account">Service Account JSON</option>
                  </>
                )}
                {form.provider === "demo" && <option value="demo_sandbox">Demo Sandbox Target (Simulated)</option>}
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-300">Access Mode</label>
              <Select
                value={form.access_mode}
                onChange={(e) => setForm({ ...form, access_mode: e.target.value as "read_only" | "read_write" })}
              >
                <option value="read_only">read_only (Default / Safe)</option>
                <option value="read_write">read_write (Explicit Remediation Authorized)</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-300">Regions (comma-separated)</label>
              <Input value={form.regions_csv} onChange={(e) => setForm({ ...form, regions_csv: e.target.value })} />
            </div>
          </div>

          {form.provider === "aws" && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-slate-300">IAM Role ARN (non-root)</label>
                <Input
                  value={form.role_arn}
                  onChange={(e) => setForm({ ...form, role_arn: e.target.value })}
                  placeholder="arn:aws:iam::123456789012:role/CloudSentinelReadOnly"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">External ID (Recommended)</label>
                <Input
                  value={form.external_id}
                  onChange={(e) => setForm({ ...form, external_id: e.target.value })}
                  placeholder="cloudsentinel-ext-id"
                />
              </div>
            </div>
          )}

          {form.provider === "azure" && form.auth_mode === "service_principal" && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <Input placeholder="Tenant ID" value={form.tenant_id} onChange={(e) => setForm({ ...form, tenant_id: e.target.value })} />
              <Input placeholder="Client ID" value={form.client_id} onChange={(e) => setForm({ ...form, client_id: e.target.value })} />
              <Input type="password" placeholder="Client Secret" value={form.client_secret} onChange={(e) => setForm({ ...form, client_secret: e.target.value })} />
            </div>
          )}

          {form.provider === "gcp" && form.auth_mode === "service_account" && (
            <div>
              <label className="mb-1 block text-xs text-slate-300">Service Account JSON Key (encrypted at rest)</label>
              <Textarea
                rows={4}
                value={form.service_account_json}
                onChange={(e) => setForm({ ...form, service_account_json: e.target.value })}
                placeholder='{"type":"service_account","client_email":"...","private_key":"...","token_uri":"https://oauth2.googleapis.com/token"}'
              />
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button onClick={() => createMutation.mutate()} disabled={createMutation.isPending}>
              {createMutation.isPending ? "Saving..." : "Save & Encrypt Credentials"}
            </Button>
          </div>
        </Card>
      )}

      {rotatingAccount && (
        <Card className="space-y-4 border-amber-500/30">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-amber-300">
              Rotate Encrypted Credentials — {rotatingAccount.name} ({rotatingAccount.provider.toUpperCase()})
            </h2>
            <Button size="sm" variant="ghost" onClick={() => setRotatingAccount(null)}>Close</Button>
          </div>
          {rotatingAccount.provider === "aws" && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Input placeholder="New IAM Role ARN" value={rotateForm.role_arn} onChange={(e) => setRotateForm({ ...rotateForm, role_arn: e.target.value })} />
              <Input placeholder="External ID" value={rotateForm.external_id} onChange={(e) => setRotateForm({ ...rotateForm, external_id: e.target.value })} />
            </div>
          )}
          {rotatingAccount.provider === "azure" && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Input placeholder="Tenant ID" value={rotateForm.tenant_id} onChange={(e) => setRotateForm({ ...rotateForm, tenant_id: e.target.value })} />
              <Input placeholder="Client ID" value={rotateForm.client_id} onChange={(e) => setRotateForm({ ...rotateForm, client_id: e.target.value })} />
              <Input type="password" placeholder="New Client Secret" value={rotateForm.client_secret} onChange={(e) => setRotateForm({ ...rotateForm, client_secret: e.target.value })} />
            </div>
          )}
          {rotatingAccount.provider === "gcp" && (
            <Textarea
              rows={3}
              placeholder="Updated Service Account JSON (for service_account mode)"
              value={rotateForm.service_account_json}
              onChange={(e) => setRotateForm({ ...rotateForm, service_account_json: e.target.value })}
            />
          )}
          <Button size="sm" onClick={() => rotateMutation.mutate(rotatingAccount)} disabled={rotateMutation.isPending}>
            {rotateMutation.isPending ? "Rotating..." : "Rotate & Encrypt New Credentials"}
          </Button>
        </Card>
      )}

      {isLoading ? (
        <div className="text-sm text-slate-400">Loading connected accounts...</div>
      ) : accounts.length === 0 ? (
        <EmptyState
          title="No cloud accounts connected"
          description="Connect an AWS, Azure, or GCP account, or launch the built-in Demo Sandbox Target to explore assets, findings, threats, AI investigations, and remediations immediately."
          action={
            <div className="flex flex-wrap justify-center gap-2">
              <Button variant="secondary" onClick={() => demoMutation.mutate()} disabled={demoMutation.isPending}>
                {demoMutation.isPending ? "Scanning Demo Target..." : "Launch Demo Target"}
              </Button>
              <Button onClick={() => setShowAdd(true)}>Connect Cloud Account</Button>
            </div>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {accounts.map((acct) => (
            <Card key={acct.id} className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <ProviderBadge provider={acct.provider} />
                  <span className="font-semibold text-slate-100">{acct.name}</span>
                  <StatusBadge status={acct.status} />
                  <span className="rounded bg-soc-bg px-2 py-0.5 font-mono text-xs text-slate-400">
                    {acct.access_mode}
                  </span>
                </div>
                <div className="text-xs font-mono text-slate-400">
                  ID: {acct.account_identifier} · Auth: {acct.auth_mode} · Regions: {acct.regions.join(", ") || "default"}
                </div>
                {acct.health_message && (
                  <div className="text-xs text-slate-300">{acct.health_message}</div>
                )}
                {acct.granted_permissions.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {acct.granted_permissions.slice(0, 6).map((perm) => (
                      <span key={perm} className="rounded border border-emerald-500/20 bg-emerald-950/30 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                        {perm}
                      </span>
                    ))}
                  </div>
                )}
                <div className="text-xs text-slate-500">
                  Posture: <span className="text-cyan-400 font-mono">{acct.posture_score}%</span> · Last Scan:{" "}
                  {formatUtc(acct.last_scan_at)}
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => validateMutation.mutate(acct.id)}
                  disabled={validateMutation.isPending}
                >
                  Validate Permissions
                </Button>
                <Button
                  size="sm"
                  onClick={() => scanMutation.mutate({ id: acct.id })}
                  disabled={scanMutation.isPending}
                >
                  Run Scan
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => scanMutation.mutate({ id: acct.id, asyncMode: true })}
                  disabled={scanMutation.isPending}
                >
                  Queue Background Scan
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setRotatingAccount(acct)}
                >
                  Rotate Keys
                </Button>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={() => revokeMutation.mutate(acct.id)}
                >
                  Revoke Keys
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    if (window.confirm(`Delete cloud account "${acct.name}"?`)) {
                      deleteMutation.mutate(acct.id);
                    }
                  }}
                >
                  Delete
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
