"use client";

import React, { useState } from "react";
import Link from "next/link";
import { apiRequest } from "@/lib/api-client";
import { AlertBox, Button, Card, Input } from "@/components/ui/primitives";

export default function ResetPasswordPage() {
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const requestReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      const res = await apiRequest<{ message: string; reset_token_preview?: string }>(
        "/auth/password-reset/request",
        { method: "POST", body: JSON.stringify({ email }) }
      );
      setMsg(
        res.reset_token_preview
          ? `${res.message} Dev token: ${res.reset_token_preview}`
          : res.message
      );
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Failed to request reset");
    }
  };

  const confirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      await apiRequest("/auth/password-reset/confirm", {
        method: "POST",
        body: JSON.stringify({ token, new_password: newPassword }),
      });
      setMsg("Password updated and active sessions revoked. Return to login.");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Password reset failed");
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-soc-bg px-4">
      <Card className="w-full max-w-md space-y-6 p-6">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Reset Password</h1>
          <p className="mt-1 text-xs text-slate-400">Request a reset token or confirm a new password.</p>
        </div>
        {err && <AlertBox tone="error">{err}</AlertBox>}
        {msg && <AlertBox tone="success">{msg}</AlertBox>}

        <form onSubmit={requestReset} className="space-y-3 border-b border-soc-border pb-5">
          <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Work email" required />
          <Button type="submit" variant="secondary" className="w-full">Request Reset Token</Button>
        </form>

        <form onSubmit={confirmReset} className="space-y-3">
          <Input value={token} onChange={(e) => setToken(e.target.value)} placeholder="Reset token" required />
          <Input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="New password (min 10 chars)" required />
          <Button type="submit" className="w-full">Set New Password</Button>
        </form>

        <div className="text-xs text-slate-400">
          <Link href="/login" className="text-cyan-400 hover:underline">Back to Sign In</Link>
        </div>
      </Card>
    </div>
  );
}
