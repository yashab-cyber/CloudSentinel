"use client";

import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { DashboardOverview } from "@/types/api";

const SEV_COLORS: Record<string, string> = {
  critical: "#EF4444",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#3B82F6",
  informational: "#64748B",
};

export function SeverityDistributionChart({
  distribution,
  onSelectSeverity,
}: {
  distribution: Record<string, number>;
  onSelectSeverity?: (sev: string) => void;
}) {
  const data = ["critical", "high", "medium", "low", "informational"].map((sev) => ({
    severity: sev,
    count: distribution[sev] || 0,
  }));

  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
          <XAxis dataKey="severity" stroke="#94A3B8" fontSize={12} />
          <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0B1220",
              borderColor: "#1E293B",
              color: "#E2E8F0",
            }}
          />
          <Bar
            dataKey="count"
            cursor={onSelectSeverity ? "pointer" : "default"}
            onClick={(_bar, index) => {
              const row = data[index];
              if (onSelectSeverity && row?.severity) {
                onSelectSeverity(String(row.severity));
              }
            }}
          >
            {data.map((entry) => (
              <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || "#06B6D4"} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function ProviderPostureChart({
  data,
  onSelectProvider,
}: {
  data: DashboardOverview["provider_posture"];
  onSelectProvider?: (provider: string) => void;
}) {
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
          <XAxis dataKey="provider" stroke="#94A3B8" fontSize={12} />
          <YAxis stroke="#94A3B8" fontSize={12} domain={[0, 100]} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0B1220",
              borderColor: "#1E293B",
              color: "#E2E8F0",
            }}
          />
          <Legend />
          <Bar
            dataKey="posture_score"
            name="Posture Score"
            fill="#06B6D4"
            cursor={onSelectProvider ? "pointer" : "default"}
            onClick={(_bar, index) => {
              const row = data[index];
              if (onSelectProvider && row?.provider) {
                onSelectProvider(String(row.provider));
              }
            }}
          />
          <Bar dataKey="open_findings" name="Open Findings" fill="#F59E0B" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function MisconfigurationTrendChart({
  data,
}: {
  data: DashboardOverview["misconfiguration_trends"];
}) {
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
          <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
          <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0B1220",
              borderColor: "#1E293B",
              color: "#E2E8F0",
            }}
          />
          <Legend />
          <Line type="monotone" dataKey="detected" name="Detected" stroke="#EF4444" strokeWidth={2} />
          <Line type="monotone" dataKey="resolved" name="Resolved" stroke="#10B981" strokeWidth={2} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
