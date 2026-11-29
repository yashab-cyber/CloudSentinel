"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shield } from "lucide-react";
import { apiRequest } from "@/lib/api-client";
import { registerSchema } from "@/lib/schemas";
import { AlertBox, Button, Card, Input } from "@/components/ui/primitives";

export default function RegisterPage() {
  const router = useRouter();
  const [form, setForm] = useState({
    full_name: "",
    organization_name: "",
    email: "",
    password: "",
  });
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const parsed = registerSchema.safeParse(form);
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message || "Invalid registration fields");
      return;
    }

    setLoading(true);
    try {
      const res = await apiRequest<{ message: string; verification_token_preview?: string }>(
        "/auth/register",
        { method: "POST", body: JSON.stringify(parsed.data) }
      );
      setSuccessMsg(
        res.verification_token_preview
          ? `${res.message} Dev verification token: ${res.verification_token_preview}`
          : res.message
      );
      setTimeout(() => router.push("/login"), 2000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-soc-bg px-4">
      <Card className="w-full max-w-md border-soc-border bg-soc-surface p-7">
        <div className="mb-6 flex items-center gap-3">
          <Shield className="h-8 w-8 text-cyan-400" />
          <div>
            <h1 className="text-lg font-bold tracking-wide text-slate-100">Create Organization</h1>
            <p className="text-xs text-slate-400">Isolated multi-tenant CloudSentinel workspace</p>
          </div>
        </div>

        {error && (
          <div className="mb-4">
            <AlertBox tone="error">{error}</AlertBox>
          </div>
        )}
        {successMsg && (
          <div className="mb-4">
            <AlertBox tone="success">{successMsg}</AlertBox>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Full Name</label>
            <Input
              value={form.full_name}
              onChange={(e) => setForm({ ...form, full_name: e.target.value })}
              placeholder="Alex Rivera"
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Organization Name</label>
            <Input
              value={form.organization_name}
              onChange={(e) => setForm({ ...form, organization_name: e.target.value })}
              placeholder="Acme Security Corp"
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Work Email</label>
            <Input
              type="email"
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
              placeholder="alex@acme.example"
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Password (min 10 chars)
            </label>
            <Input
              type="password"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              required
            />
          </div>
          <Button type="submit" className="w-full" disabled={loading}>
            {loading ? "Creating tenant..." : "Register Organization"}
          </Button>
        </form>

        <div className="mt-5 text-center text-xs text-slate-400">
          Already registered?{" "}
          <Link href="/login" className="text-cyan-400 hover:underline">
            Sign in
          </Link>
        </div>
      </Card>
    </div>
  );
}
