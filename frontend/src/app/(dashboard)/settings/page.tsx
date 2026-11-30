"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import { AlertBox, Button, Card, Input, PageHeader, Select } from "@/components/ui/primitives";

interface OrgSettings {
  retention_events_days: number;
  retention_snapshots_days: number;
  retention_audit_days: number;
  ai_provider: string;
  ai_model: string;
  ai_endpoint?: string | null;
  ai_api_key_configured: boolean;
  require_mfa: boolean;
  allow_write_remediation: boolean;
  dual_control_emergency_remediation: boolean;
  oidc_configured: boolean;
}

interface MemberRow {
  member_id: string;
  email: string;
  full_name: string;
  role: string;
  mfa_enabled: boolean;
}

interface SessionRow {
  id: string;
  ip_address?: string | null;
  user_agent?: string | null;
  expires_at: string;
  revoked_at?: string | null;
  current: boolean;
}

export default function SettingsPage() {
  const qc = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; provisioning_uri: string; recovery_codes: string[] } | null>(null);
  const [mfaVerifyCode, setMfaVerifyCode] = useState("");
  const [invite, setInvite] = useState({
    email: "",
    full_name: "",
    password: "",
    role_name: "Security Analyst",
  });

  const { data: settings } = useQuery({
    queryKey: ["org-settings"],
    queryFn: () => apiRequest<OrgSettings>("/settings"),
  });

  const { data: members = [] } = useQuery({
    queryKey: ["org-members"],
    queryFn: () => apiRequest<MemberRow[]>("/organizations/members"),
  });

  const { data: sessions = [] } = useQuery({
    queryKey: ["org-sessions"],
    queryFn: () => apiRequest<SessionRow[]>("/organizations/sessions"),
  });

  const [aiProvider, setAiProvider] = useState("");
  const [aiModel, setAiModel] = useState("");
  const [aiEndpoint, setAiEndpoint] = useState("");
  const [aiApiKey, setAiApiKey] = useState("");
  const [allowWrite, setAllowWrite] = useState<boolean | null>(null);
  const [requireMfa, setRequireMfa] = useState<boolean | null>(null);
  const [dualControl, setDualControl] = useState<boolean | null>(null);
  const [retentionEvents, setRetentionEvents] = useState<string>("");
  const [retentionSnapshots, setRetentionSnapshots] = useState<string>("");
  const [retentionAudit, setRetentionAudit] = useState<string>("");

  const saveSettings = useMutation({
    mutationFn: () =>
      apiRequest("/settings", {
        method: "PATCH",
        body: JSON.stringify({
          ai_provider: aiProvider || settings?.ai_provider,
          ai_model: aiModel || undefined,
          ai_endpoint: aiEndpoint || undefined,
          ai_api_key: aiApiKey || undefined,
          allow_write_remediation: allowWrite !== null ? allowWrite : settings?.allow_write_remediation,
          require_mfa: requireMfa !== null ? requireMfa : settings?.require_mfa,
          dual_control_emergency_remediation:
            dualControl !== null ? dualControl : settings?.dual_control_emergency_remediation,
          retention_events_days: retentionEvents ? Number(retentionEvents) : undefined,
          retention_snapshots_days: retentionSnapshots ? Number(retentionSnapshots) : undefined,
          retention_audit_days: retentionAudit ? Number(retentionAudit) : undefined,
        }),
      }),
    onSuccess: () => {
      setMsg("Organization security settings saved.");
      setAiApiKey("");
      qc.invalidateQueries({ queryKey: ["org-settings"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to save settings"),
  });

  const startMfa = useMutation({
    mutationFn: () => apiRequest<{ secret: string; provisioning_uri: string; recovery_codes: string[] }>("/auth/mfa/setup", { method: "POST" }),
    onSuccess: (res) => setMfaSetup(res),
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to initialize MFA setup"),
  });

  const confirmMfa = useMutation({
    mutationFn: () => apiRequest("/auth/mfa/enable", { method: "POST", body: JSON.stringify({ code: mfaVerifyCode }) }),
    onSuccess: () => {
      setMsg("TOTP Multi-Factor Authentication enabled.");
      setMfaSetup(null);
      setMfaVerifyCode("");
      qc.invalidateQueries({ queryKey: ["org-members"] });
      qc.invalidateQueries({ queryKey: ["org-sessions"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Invalid TOTP code"),
  });

  const addMember = useMutation({
    mutationFn: () =>
      apiRequest("/organizations/members", {
        method: "POST",
        body: JSON.stringify(invite),
      }),
    onSuccess: () => {
      setMsg("Organization member added with RBAC role.");
      setInvite({ email: "", full_name: "", password: "", role_name: "Security Analyst" });
      qc.invalidateQueries({ queryKey: ["org-members"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to add member"),
  });

  const updateMemberRole = useMutation({
    mutationFn: ({ memberId, roleName }: { memberId: string; roleName: string }) =>
      apiRequest(`/organizations/members/${memberId}`, {
        method: "PATCH",
        body: JSON.stringify({ role_name: roleName }),
      }),
    onSuccess: () => {
      setMsg("Member RBAC role updated.");
      qc.invalidateQueries({ queryKey: ["org-members"] });
    },
    onError: (e) => setMsg(e instanceof Error ? e.message : "Failed to update role"),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Organization & Security Settings"
        subtitle="Manage RBAC roles, MFA enforcement, AI investigation provider, retention lifecycle, and remediation safety guardrails."
      />

      {msg && <AlertBox tone="info">{msg}</AlertBox>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Platform Guardrails, Retention & AI Provider</h2>
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-slate-400">AI Investigation Engine</label>
                <Select
                  value={aiProvider || settings?.ai_provider || "deterministic"}
                  onChange={(e) => setAiProvider(e.target.value)}
                >
                  <option value="deterministic">Deterministic Evidence-Grounded Fallback</option>
                  <option value="openai">OpenAI-Compatible API</option>
                  <option value="anthropic">Anthropic Claude API</option>
                  <option value="ollama">Self-Hosted Ollama</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-slate-400">AI Model</label>
                <Input
                  placeholder={settings?.ai_model || "gpt-4o-mini"}
                  value={aiModel}
                  onChange={(e) => setAiModel(e.target.value)}
                />
              </div>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Input
                placeholder={settings?.ai_endpoint || "Optional custom AI endpoint URL"}
                value={aiEndpoint}
                onChange={(e) => setAiEndpoint(e.target.value)}
              />
              <Input
                type="password"
                placeholder={settings?.ai_api_key_configured ? "AI API key configured (enter to replace)" : "Optional AI API key (encrypted at rest)"}
                value={aiApiKey}
                onChange={(e) => setAiApiKey(e.target.value)}
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <Input
                type="number"
                placeholder={`Events (${settings?.retention_events_days ?? 90}d)`}
                value={retentionEvents}
                onChange={(e) => setRetentionEvents(e.target.value)}
              />
              <Input
                type="number"
                placeholder={`Snapshots (${settings?.retention_snapshots_days ?? 180}d)`}
                value={retentionSnapshots}
                onChange={(e) => setRetentionSnapshots(e.target.value)}
              />
              <Input
                type="number"
                placeholder={`Audit (${settings?.retention_audit_days ?? 365}d)`}
                value={retentionAudit}
                onChange={(e) => setRetentionAudit(e.target.value)}
              />
            </div>
            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={allowWrite !== null ? allowWrite : Boolean(settings?.allow_write_remediation)}
                onChange={(e) => setAllowWrite(e.target.checked)}
              />
              Allow authorized live write remediations (default: read-only)
            </label>
            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={dualControl !== null ? dualControl : (settings?.dual_control_emergency_remediation ?? true)}
                onChange={(e) => setDualControl(e.target.checked)}
              />
              Enforce dual-control approval for emergency remediations
            </label>
            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={requireMfa !== null ? requireMfa : Boolean(settings?.require_mfa)}
                onChange={(e) => setRequireMfa(e.target.checked)}
              />
              Require TOTP MFA across organization members
            </label>
          </div>
          <Button size="sm" onClick={() => saveSettings.mutate()}>Save Organization Settings</Button>
        </Card>

        <Card className="space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Multi-Factor Authentication (TOTP) & Active Sessions</h2>
          {!mfaSetup ? (
            <Button size="sm" variant="secondary" onClick={() => startMfa.mutate()}>
              Configure TOTP Authenticator
            </Button>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="font-mono text-cyan-300">Secret: {mfaSetup.secret}</div>
              <div className="font-mono text-[11px] break-all text-slate-400">{mfaSetup.provisioning_uri}</div>
              <div className="text-amber-300">Recovery Codes: {mfaSetup.recovery_codes.join(", ")}</div>
              <div className="flex gap-2">
                <Input placeholder="Enter 6-digit TOTP" value={mfaVerifyCode} onChange={(e) => setMfaVerifyCode(e.target.value)} />
                <Button size="sm" onClick={() => confirmMfa.mutate()}>Enable MFA</Button>
              </div>
            </div>
          )}

          <div className="border-t border-soc-border pt-3">
            <div className="text-xs font-semibold text-slate-300 mb-2">Active User Sessions ({sessions.length})</div>
            <div className="space-y-1.5 max-h-40 overflow-y-auto text-xs">
              {sessions.map((s) => (
                <div key={s.id} className="rounded border border-soc-border bg-soc-bg p-2 flex justify-between font-mono">
                  <span className="truncate max-w-[220px]">
                    {s.ip_address || "unknown"} {s.current ? "(current)" : ""}
                  </span>
                  <span className="text-slate-400">{s.revoked_at ? "Revoked" : `Exp ${formatUtc(s.expires_at)}`}</span>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>

      <Card className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200">Organization Members & RBAC</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <Input placeholder="Full name" value={invite.full_name} onChange={(e) => setInvite({ ...invite, full_name: e.target.value })} />
          <Input type="email" placeholder="Work email" value={invite.email} onChange={(e) => setInvite({ ...invite, email: e.target.value })} />
          <Input type="password" placeholder="Initial password (min 10 chars)" value={invite.password} onChange={(e) => setInvite({ ...invite, password: e.target.value })} />
          <Select value={invite.role_name} onChange={(e) => setInvite({ ...invite, role_name: e.target.value })}>
            <option value="Organization Owner">Organization Owner</option>
            <option value="Security Administrator">Security Administrator</option>
            <option value="Security Analyst">Security Analyst</option>
            <option value="Auditor">Auditor</option>
            <option value="Viewer">Viewer</option>
          </Select>
        </div>
        <Button size="sm" onClick={() => addMember.mutate()}>Add Member</Button>

        <div className="overflow-x-auto pt-2">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border text-slate-400">
              <tr>
                <th className="py-2">Name</th>
                <th className="py-2">Email</th>
                <th className="py-2">Role</th>
                <th className="py-2">MFA</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {members.map((m) => (
                <tr key={m.member_id}>
                  <td className="py-2 text-slate-200">{m.full_name}</td>
                  <td className="py-2 font-mono text-slate-300">{m.email}</td>
                  <td className="py-2">
                    <Select
                      className="max-w-[200px] py-1 text-xs"
                      value={m.role}
                      onChange={(e) => updateMemberRole.mutate({ memberId: m.member_id, roleName: e.target.value })}
                    >
                      <option value="Organization Owner">Organization Owner</option>
                      <option value="Security Administrator">Security Administrator</option>
                      <option value="Security Analyst">Security Analyst</option>
                      <option value="Auditor">Auditor</option>
                      <option value="Viewer">Viewer</option>
                    </Select>
                  </td>
                  <td className="py-2">{m.mfa_enabled ? "Enabled" : "Off"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
