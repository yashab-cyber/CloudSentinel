"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api-client";
import { formatUtc } from "@/lib/utils";
import type { CloudResource } from "@/types/api";
import { Card, EmptyState, Input, PageHeader, Select } from "@/components/ui/primitives";
import { ProviderBadge, StatusBadge } from "@/components/security/SeverityBadge";

function AssetsContent() {
  const searchParams = useSearchParams();
  const [provider, setProvider] = useState(searchParams.get("provider") || "");
  const [region, setRegion] = useState(searchParams.get("region") || "");
  const [resourceType, setResourceType] = useState("");
  const [onlyPublic, setOnlyPublic] = useState(searchParams.get("is_public") === "true");
  const [search, setSearch] = useState("");

  const paramProvider = searchParams.get("provider") || "";
  const paramRegion = searchParams.get("region") || "";
  const paramPublic = searchParams.get("is_public") === "true";

  useEffect(() => {
    setProvider(paramProvider);
  }, [paramProvider]);

  useEffect(() => {
    setRegion(paramRegion);
  }, [paramRegion]);

  useEffect(() => {
    setOnlyPublic(paramPublic);
  }, [paramPublic]);

  const qs = new URLSearchParams();
  if (provider) qs.set("provider", provider);
  if (region) qs.set("region", region);
  if (resourceType) qs.set("resource_type", resourceType);
  if (onlyPublic) qs.set("is_public", "true");
  if (search) qs.set("search", search);

  const { data, isLoading } = useQuery({
    queryKey: ["assets", provider, region, resourceType, onlyPublic, search],
    queryFn: () => apiRequest<{ total: number; items: CloudResource[] }>(`/assets?${qs.toString()}`),
  });

  const items = data?.items || [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cloud Asset Inventory"
        subtitle="Multi-cloud asset discovery, exposure posture, relationship topology, and configuration change history."
      />

      <Card>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-5">
          <Input placeholder="Search name / ARN / ID..." value={search} onChange={(e) => setSearch(e.target.value)} />
          <Select value={provider} onChange={(e) => setProvider(e.target.value)}>
            <option value="">All Providers</option>
            <option value="aws">AWS</option>
            <option value="azure">Azure</option>
            <option value="gcp">GCP</option>
            <option value="demo">Demo Sandbox</option>
          </Select>
          <Select value={resourceType} onChange={(e) => setResourceType(e.target.value)}>
            <option value="">All Resource Types</option>
            <option value="storage_bucket">Storage Bucket</option>
            <option value="vm">Virtual Machine</option>
            <option value="database">Database</option>
            <option value="security_group">Security Group</option>
            <option value="firewall">Firewall</option>
            <option value="iam_user">IAM User</option>
            <option value="iam_role">IAM Role</option>
            <option value="service_account">Service Account</option>
            <option value="encryption_key">Encryption Key</option>
            <option value="kubernetes_cluster">Kubernetes Cluster</option>
            <option value="serverless_function">Serverless Function</option>
            <option value="audit_logging">Audit Logging</option>
          </Select>
          <Input placeholder="Region (e.g. us-east-1)" value={region} onChange={(e) => setRegion(e.target.value)} />
          <label className="flex items-center gap-2 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-xs text-slate-300 cursor-pointer">
            <input type="checkbox" checked={onlyPublic} onChange={(e) => setOnlyPublic(e.target.checked)} />
            Publicly Exposed Only
          </label>
        </div>
      </Card>

      {isLoading ? (
        <div className="text-sm text-slate-400">Querying discovered assets...</div>
      ) : items.length === 0 ? (
        <EmptyState
          title="No assets matched filters"
          description="Connect a cloud account and trigger a discovery scan, or adjust your search filters."
        />
      ) : (
        <Card className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Asset Name</th>
                <th className="px-4 py-3">Provider</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Region</th>
                <th className="px-4 py-3">Exposure</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Risk Score</th>
                <th className="px-4 py-3">Last Observed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {items.map((asset) => (
                <tr key={asset.id} className="hover:bg-soc-panel/40">
                  <td className="px-4 py-3">
                    <Link href={`/assets/${asset.id}`} className="font-medium text-cyan-300 hover:underline">
                      {asset.name}
                    </Link>
                    <div className="font-mono text-[11px] text-slate-500 truncate max-w-xs">{asset.external_id}</div>
                  </td>
                  <td className="px-4 py-3"><ProviderBadge provider={asset.provider} /></td>
                  <td className="px-4 py-3 font-mono text-slate-300">{asset.resource_type}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{asset.region}</td>
                  <td className="px-4 py-3">
                    {asset.is_public ? <StatusBadge status="critical" /> : <span className="text-slate-500">Private</span>}
                  </td>
                  <td className="px-4 py-3"><StatusBadge status={asset.security_status} /></td>
                  <td className="px-4 py-3 font-mono font-semibold text-slate-200">{asset.risk_score}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{formatUtc(asset.last_observed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}

export default function AssetsPage() {
  return (
    <Suspense fallback={<div className="text-sm text-slate-400">Loading inventory...</div>}>
      <AssetsContent />
    </Suspense>
  );
}
