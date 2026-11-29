"use client";

import React, { createContext, useContext, useEffect, useMemo, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { apiRequest, loadStoredAuth, saveStoredAuth } from "@/lib/api-client";
import type { AuthTokenResponse } from "@/types/api";

interface AuthContextValue {
  auth: AuthTokenResponse | null;
  ready: boolean;
  setSession: (session: AuthTokenResponse | null) => void;
  logout: () => Promise<void>;
  canWrite: (area: "cloud" | "findings" | "incidents" | "remediation_approve" | "remediation_execute" | "org") => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 15_000,
            retry: 1,
          },
        },
      })
  );
  const [auth, setAuth] = useState<AuthTokenResponse | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setAuth(loadStoredAuth());
    setReady(true);
  }, []);

  const setSession = (session: AuthTokenResponse | null) => {
    saveStoredAuth(session);
    setAuth(session);
    if (!session) {
      queryClient.clear();
    }
  };

  const logout = async () => {
    try {
      if (auth?.access_token) {
        await apiRequest("/auth/logout", { method: "POST" });
      }
    } catch {
      // always clear local session
    } finally {
      setSession(null);
    }
  };

  const value = useMemo<AuthContextValue>(
    () => ({
      auth,
      ready,
      setSession,
      logout,
      canWrite: (area) => {
        const role = auth?.role || "";
        if (role === "Organization Owner") return true;
        if (role === "Security Administrator") return area !== "org";
        if (role === "Security Analyst") return area === "findings" || area === "incidents";
        return false;
      },
    }),
    [auth, ready]
  );

  return (
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
    </QueryClientProvider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside Providers");
  return ctx;
}
