import type { AuthTokenResponse } from "@/types/api";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

const STORAGE_KEY = "cloudsentinel_auth";

export class ApiError extends Error {
  status: number;
  mfaRequired: boolean;

  constructor(message: string, status: number, mfaRequired = false) {
    super(message);
    this.status = status;
    this.mfaRequired = mfaRequired;
  }
}

export function loadStoredAuth(): AuthTokenResponse | null {
  if (typeof window === "undefined") return null;
  const raw = window.localStorage.getItem(STORAGE_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as AuthTokenResponse;
  } catch {
    return null;
  }
}

export function saveStoredAuth(auth: AuthTokenResponse | null): void {
  if (typeof window === "undefined") return;
  if (auth === null) {
    window.localStorage.removeItem(STORAGE_KEY);
  } else {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(auth));
  }
}

let refreshPromise: Promise<AuthTokenResponse | null> | null = null;

async function refreshAccessToken(): Promise<AuthTokenResponse | null> {
  const current = loadStoredAuth();
  if (!current?.refresh_token) return null;
  if (refreshPromise) return refreshPromise;

  refreshPromise = (async () => {
    try {
      const resp = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: current.refresh_token }),
      });
      if (!resp.ok) {
        saveStoredAuth(null);
        return null;
      }
      const next = (await resp.json()) as AuthTokenResponse;
      saveStoredAuth(next);
      return next;
    } catch {
      return null;
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  retryOn401 = true
): Promise<T> {
  const auth = loadStoredAuth();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (auth?.access_token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${auth.access_token}`);
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (resp.status === 401 && retryOn401 && auth?.refresh_token && !path.startsWith("/auth/")) {
    const refreshed = await refreshAccessToken();
    if (refreshed) {
      return apiRequest<T>(path, options, false);
    }
  }

  if (!resp.ok) {
    let detail = `Request failed (${resp.status})`;
    try {
      const errBody = await resp.json();
      if (errBody?.detail) {
        if (typeof errBody.detail === "string") {
          detail = errBody.detail;
        } else if (Array.isArray(errBody.detail)) {
          detail = errBody.detail
            .map((item: { msg?: string; loc?: Array<string | number> }) =>
              item?.msg
                ? `${item.loc?.slice(1).join(".") ? `${item.loc.slice(1).join(".")}: ` : ""}${item.msg}`
                : JSON.stringify(item)
            )
            .join("; ");
        } else {
          detail = JSON.stringify(errBody.detail);
        }
      }
    } catch {
      // keep default detail
    }
    throw new ApiError(detail, resp.status, resp.headers.get("X-MFA-Required") === "true");
  }

  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export async function downloadProtectedFile(path: string, filename: string): Promise<void> {
  const auth = loadStoredAuth();
  const resp = await fetch(`${API_BASE}${path}`, {
    headers: auth?.access_token ? { Authorization: `Bearer ${auth.access_token}` } : {},
  });
  if (!resp.ok) {
    throw new ApiError(`Download failed (${resp.status})`, resp.status);
  }
  const blob = await resp.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}
