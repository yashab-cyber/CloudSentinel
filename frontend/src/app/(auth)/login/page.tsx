"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shield } from "lucide-react";
import { ApiError, apiRequest } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import { loginSchema } from "@/lib/schemas";
import type { AuthTokenResponse } from "@/types/api";
import { AlertBox, Button, Card, Input } from "@/components/ui/primitives";

export default function LoginPage() {
  const router = useRouter();
  const { setSession } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [needsMfa, setNeedsMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const parsed = loginSchema.safeParse({ email, password, mfa_code: mfaCode || undefined });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message || "Invalid input");
      return;
    }

    setLoading(true);
    try {
      const data = await apiRequest<AuthTokenResponse>("/auth/login", {
        method: "POST",
        body: JSON.stringify(parsed.data),
      });
      setSession(data);
      router.push("/");
    } catch (err) {
      if (err instanceof ApiError && err.mfaRequired) {
        setNeedsMfa(true);
        setError("Enter your 6-digit TOTP authenticator code or recovery code.");
      } else {
        setError(err instanceof Error ? err.message : "Authentication failed");
      }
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
            <h1 className="text-lg font-bold tracking-wide text-slate-100">CLOUDSENTINEL</h1>
            <p className="text-xs text-slate-400">Cloud Security Posture & Threat Platform</p>
          </div>
        </div>

        {error && (
          <div className="mb-4">
            <AlertBox tone={needsMfa ? "warning" : "error"}>{error}</AlertBox>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Work Email</label>
            <Input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="secops@organization.com"
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Password</label>
            <Input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          {needsMfa && (
            <div>
              <label className="mb-1 block text-xs font-medium text-cyan-300">MFA Code</label>
              <Input
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="6-digit TOTP or recovery code"
                autoFocus
              />
            </div>
          )}

          <Button type="submit" className="w-full" disabled={loading}>
            {loading ? "Signing in..." : "Sign In"}
          </Button>
        </form>

        <div className="mt-5 flex items-center justify-between text-xs text-slate-400">
          <Link href="/register" className="text-cyan-400 hover:underline">
            Create organization account
          </Link>
          <Link href="/reset-password" className="hover:text-slate-200">
            Forgot password?
          </Link>
        </div>
      </Card>
    </div>
  );
}
