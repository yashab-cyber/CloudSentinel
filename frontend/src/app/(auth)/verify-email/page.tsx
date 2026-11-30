"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { apiRequest } from "@/lib/api-client";
import { AlertBox, Button, Card, Input } from "@/components/ui/primitives";

function VerifyEmailContent() {
  const sp = useSearchParams();
  const tokenParam = sp.get("token") || "";
  const [token, setToken] = useState(tokenParam);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (tokenParam) setToken(tokenParam);
  }, [tokenParam]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      const res = await apiRequest<{ email: string }>("/auth/verify-email", {
        method: "POST",
        body: JSON.stringify({ token }),
      });
      setMsg(`Email verified for ${res.email}. You may now sign in.`);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Verification failed");
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-soc-bg px-4">
      <Card className="w-full max-w-md p-6">
        <h1 className="text-lg font-semibold text-slate-100">Verify Email Address</h1>
        <p className="mt-1 text-xs text-slate-400">Paste your verification token below.</p>
        {err && <div className="mt-3"><AlertBox tone="error">{err}</AlertBox></div>}
        {msg && <div className="mt-3"><AlertBox tone="success">{msg}</AlertBox></div>}
        <form onSubmit={submit} className="mt-4 space-y-3">
          <Input value={token} onChange={(e) => setToken(e.target.value)} placeholder="Verification token" required />
          <Button type="submit" className="w-full">Verify Email</Button>
        </form>
        <div className="mt-4 text-xs text-slate-400">
          <Link href="/login" className="text-cyan-400 hover:underline">Back to Sign In</Link>
        </div>
      </Card>
    </div>
  );
}

export default function VerifyEmailPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-soc-bg text-slate-400">
          Loading email verification...
        </div>
      }
    >
      <VerifyEmailContent />
    </Suspense>
  );
}
