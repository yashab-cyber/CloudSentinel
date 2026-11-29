"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import { AlertBox, Button, Card, Input, PageHeader, Select, Textarea } from "@/components/ui/primitives";
import { SeverityBadge, StatusBadge } from "@/components/security/SeverityBadge";

interface IncidentDetail {
  id: string;
  title: string;
  description: string;
  severity: string;
  confidence: number;
  status: string;
  first_detected_at: string;
  last_observed_at: string;
  affected_asset_ids: string[];
  associated_identities: string[];
  recommended_actions: string[];
  assigned_to_id?: string | null;
  false_positive_reason?: string | null;
  resolution_history?: Array<{ from: string; to: string; actor: string; note?: string | null; timestamp: string }>;
  related_finding_ids?: string[];
  linked_incident_ids?: string[];
  timeline: Array<{ id: string; event_time: string; entry_type: string; title: string; description: string; actor?: string | null }>;
  notes: Array<{ id: string; author_email: string; content: string; created_at: string }>;
}

interface OrgMember {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
}

export default function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const qc = useQueryClient();
  const [nextStatus, setNextStatus] = useState("investigating");
  const [assignedToId, setAssignedToId] = useState("");
  const [resolutionNote, setResolutionNote] = useState("");
  const [fpReason, setFpReason] = useState("");
  const [relatedIncidentId, setRelatedIncidentId] = useState("");
  const [noteText, setNoteText] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);

  const { data: inc, isLoading } = useQuery({
    queryKey: ["incident-detail", id],
    queryFn: () => apiRequest<IncidentDetail>(`/incidents/${id}`),
  });

  const { data: members = [] } = useQuery({
    queryKey: ["org-members"],
    queryFn: () => apiRequest<OrgMember[]>("/organizations/members"),
  });

  const updateMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify({
          status: nextStatus,
          assigned_to_id: assignedToId || undefined,
          resolution_note: resolutionNote || undefined,
          false_positive_reason: nextStatus === "false_positive" ? fpReason : undefined,
        }),
      }),
    onSuccess: () => {
      setFeedback("Incident lifecycle and assignment updated in audit trail.");
      setResolutionNote("");
      qc.invalidateQueries({ queryKey: ["incident-detail", id] });
    },
    onError: (e) => setFeedback(e instanceof Error ? e.message : "Update failed"),
  });

  const linkMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/incidents/${id}/link`, {
        method: "POST",
        body: JSON.stringify({ related_incident_id: relatedIncidentId, link_type: "related" }),
      }),
    onSuccess: () => {
      setFeedback("Related incident linked.");
      setRelatedIncidentId("");
      qc.invalidateQueries({ queryKey: ["incident-detail", id] });
    },
    onError: (e) => setFeedback(e instanceof Error ? e.message : "Failed to link incident"),
  });

  const noteMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/incidents/${id}/notes`, {
        method: "POST",
        body: JSON.stringify({ content: noteText }),
      }),
    onSuccess: () => {
      setNoteText("");
      qc.invalidateQueries({ queryKey: ["incident-detail", id] });
    },
  });

  const exportMutation = useMutation({
    mutationFn: () => apiRequest(`/incidents/${id}/export?fmt=pdf`, { method: "POST" }),
    onSuccess: () => router.push("/reports"),
  });

  if (isLoading || !inc) return <div className="text-sm text-slate-400">Loading incident case...</div>;

  const assignedMember = members.find((m) => m.user_id === inc.assigned_to_id);

  return (
    <div className="space-y-6">
      <PageHeader
        title={inc.title}
        subtitle={`Incident ${inc.id} · Confidence ${Math.round(inc.confidence * 100)}%`}
        actions={
          <div className="flex flex-wrap gap-2">
            <Link href={`/investigations?incident_id=${inc.id}`}>
              <Button size="sm">Ask AI Investigator</Button>
            </Link>
            <Button size="sm" variant="secondary" onClick={() => exportMutation.mutate()}>
              Export PDF Report
            </Button>
          </div>
        }
      />

      {feedback && <AlertBox tone="info">{feedback}</AlertBox>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2 space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={inc.severity} />
            <StatusBadge status={inc.status} />
            {assignedMember && (
              <span className="rounded border border-cyan-500/30 bg-cyan-950/30 px-2 py-0.5 text-xs text-cyan-300">
                Analyst: {assignedMember.email}
              </span>
            )}
          </div>
          <p className="text-sm text-slate-300">{inc.description}</p>
          <div>
            <h3 className="text-xs font-semibold uppercase text-slate-400">Associated Identities</h3>
            <div className="mt-1 flex flex-wrap gap-2">
              {inc.associated_identities.map((idnt) => (
                <span key={idnt} className="rounded bg-soc-bg px-2 py-0.5 font-mono text-xs text-cyan-300">
                  {idnt}
                </span>
              ))}
            </div>
          </div>
          <div>
            <h3 className="text-xs font-semibold uppercase text-slate-400">Affected Assets</h3>
            <div className="mt-1 flex flex-wrap gap-2">
              {inc.affected_asset_ids.map((aid) => (
                <span key={aid} className="rounded bg-soc-bg px-2 py-0.5 font-mono text-xs text-slate-300">
                  {aid}
                </span>
              ))}
            </div>
          </div>
          {inc.related_finding_ids && inc.related_finding_ids.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-400">Related Findings</h3>
              <div className="mt-1 flex flex-wrap gap-2">
                {inc.related_finding_ids.map((fid) => (
                  <Link key={fid} href={`/findings/${fid}`} className="rounded bg-soc-bg px-2 py-0.5 font-mono text-xs text-cyan-400 hover:underline">
                    {fid.slice(0, 8)}...
                  </Link>
                ))}
              </div>
            </div>
          )}
          {inc.linked_incident_ids && inc.linked_incident_ids.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-400">Linked Incidents</h3>
              <div className="mt-1 flex flex-wrap gap-2">
                {inc.linked_incident_ids.map((lid) => (
                  <Link key={lid} href={`/incidents/${lid}`} className="rounded bg-soc-bg px-2 py-0.5 font-mono text-xs text-amber-300 hover:underline">
                    {lid.slice(0, 8)}...
                  </Link>
                ))}
              </div>
            </div>
          )}
        </Card>

        <Card className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Case Lifecycle & Assignment</h2>
          <Select value={nextStatus} onChange={(e) => setNextStatus(e.target.value)}>
            <option value="new">New</option>
            <option value="investigating">Investigating</option>
            <option value="confirmed">Confirmed</option>
            <option value="contained">Contained</option>
            <option value="false_positive">False Positive</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </Select>
          <Select value={assignedToId} onChange={(e) => setAssignedToId(e.target.value)}>
            <option value="">Keep current analyst assignment</option>
            {members.map((m) => (
              <option key={m.user_id} value={m.user_id}>
                {m.full_name} ({m.role})
              </option>
            ))}
          </Select>
          <Input
            placeholder="Resolution or status transition note..."
            value={resolutionNote}
            onChange={(e) => setResolutionNote(e.target.value)}
          />
          {nextStatus === "false_positive" && (
            <Input
              placeholder="Required false-positive justification..."
              value={fpReason}
              onChange={(e) => setFpReason(e.target.value)}
            />
          )}
          <Button className="w-full" onClick={() => updateMutation.mutate()} disabled={updateMutation.isPending}>
            Update Incident Case
          </Button>

          <div className="border-t border-soc-border pt-3 space-y-2">
            <div className="text-xs font-semibold text-slate-300">Link Related Incident</div>
            <div className="flex gap-2">
              <Input
                placeholder="Related Incident UUID"
                value={relatedIncidentId}
                onChange={(e) => setRelatedIncidentId(e.target.value)}
              />
              <Button size="sm" variant="secondary" onClick={() => linkMutation.mutate()} disabled={!relatedIncidentId.trim()}>
                Link
              </Button>
            </div>
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Correlated Event Timeline ({inc.timeline.length})</h2>
          <div className="space-y-3 border-l border-soc-border pl-4">
            {inc.timeline.map((t) => (
              <div key={t.id} className="text-xs">
                <div className="font-mono text-[11px] text-cyan-400">{formatUtc(t.event_time)} · {t.entry_type}</div>
                <div className="font-semibold text-slate-200">{t.title}</div>
                <div className="text-slate-400">{t.description}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Analyst Investigation Notes</h2>
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {inc.notes.map((n) => (
              <div key={n.id} className="rounded border border-soc-border bg-soc-bg p-3 text-xs">
                <div className="flex justify-between text-slate-400">
                  <span>{n.author_email}</span>
                  <span>{formatUtc(n.created_at)}</span>
                </div>
                <p className="mt-1 text-slate-200">{n.content}</p>
              </div>
            ))}
          </div>
          <Textarea rows={3} placeholder="Add analyst observation or containment note..." value={noteText} onChange={(e) => setNoteText(e.target.value)} />
          <Button size="sm" onClick={() => noteMutation.mutate()} disabled={!noteText.trim() || noteMutation.isPending}>
            Add Note
          </Button>
        </Card>
      </div>
    </div>
  );
}
