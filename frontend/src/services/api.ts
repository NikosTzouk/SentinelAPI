import type { AuthTokenResponse } from "../types/api";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api/v1";

const ACCESS_KEY = "sentinelapi_access_token";
const REFRESH_KEY = "sentinelapi_refresh_token";
const CSRF_KEY = "sentinelapi_csrf_token";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export const tokenStorage = {
  getAccess: () => sessionStorage.getItem(ACCESS_KEY),
  getRefresh: () => sessionStorage.getItem(REFRESH_KEY),
  getCsrf: () => sessionStorage.getItem(CSRF_KEY),
  setTokens: (tokens: {
    access?: string | null;
    refresh?: string | null;
    csrf?: string | null;
  }) => {
    if (tokens.access) sessionStorage.setItem(ACCESS_KEY, tokens.access);
    if (tokens.refresh) sessionStorage.setItem(REFRESH_KEY, tokens.refresh);
    if (tokens.csrf) sessionStorage.setItem(CSRF_KEY, tokens.csrf);
  },
  clear: () => {
    sessionStorage.removeItem(ACCESS_KEY);
    sessionStorage.removeItem(REFRESH_KEY);
    sessionStorage.removeItem(CSRF_KEY);
  },
};

let activeRefreshPromise: Promise<boolean> | null = null;

async function tryRefreshSession(): Promise<boolean> {
  const refresh = tokenStorage.getRefresh();
  if (!refresh) return false;
  if (activeRefreshPromise) return activeRefreshPromise;

  activeRefreshPromise = (async () => {
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const csrf = tokenStorage.getCsrf();
      if (csrf) headers["X-CSRF-Token"] = csrf;

      const resp = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        headers,
        credentials: "include",
        body: JSON.stringify({ refresh_token: refresh }),
      });
      if (!resp.ok) {
        tokenStorage.clear();
        return false;
      }
      const data = (await resp.json()) as AuthTokenResponse;
      tokenStorage.setTokens({
        access: data.access_token,
        refresh: data.refresh_token,
        csrf: data.csrf_token,
      });
      return Boolean(data.access_token);
    } catch {
      tokenStorage.clear();
      return false;
    } finally {
      activeRefreshPromise = null;
    }
  })();

  return activeRefreshPromise;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  allowRetry = true,
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body && typeof options.body === "string") {
    headers.set("Content-Type", "application/json");
  }
  const access = tokenStorage.getAccess();
  if (access && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${access}`);
  }
  const csrf = tokenStorage.getCsrf();
  if (csrf && !headers.has("X-CSRF-Token")) {
    headers.set("X-CSRF-Token", csrf);
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (resp.status === 401 && allowRetry && !path.startsWith("/auth/")) {
    const refreshed = await tryRefreshSession();
    if (refreshed) {
      return apiRequest<T>(path, options, false);
    }
  }

  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errBody = await resp.json();
      if (typeof errBody.detail === "string") {
        detail = errBody.detail;
      } else if (Array.isArray(errBody.errors) && errBody.errors.length > 0) {
        detail = `${errBody.detail || "Validation error"}: ${errBody.errors
          .map((e: { loc?: string[]; msg?: string }) => `${(e.loc || []).slice(-1)[0]} — ${e.msg}`)
          .join("; ")}`;
      }
    } catch {
      // fallback to status code
    }
    throw new ApiError(detail, resp.status);
  }

  return (await resp.json()) as T;
}

export async function downloadPdfReport(
  title: string,
  includeInformational: boolean,
): Promise<{ blob: Blob; filename: string; reportId: string | null }> {
  const headers = new Headers({ "Content-Type": "application/json" });
  const access = tokenStorage.getAccess();
  if (access) headers.set("Authorization", `Bearer ${access}`);

  const resp = await fetch(`${API_BASE}/reports/generate/pdf`, {
    method: "POST",
    headers,
    credentials: "include",
    body: JSON.stringify({
      title,
      include_informational: includeInformational,
    }),
  });

  if (!resp.ok) {
    let detail = `Failed to generate PDF report (HTTP ${resp.status})`;
    try {
      const body = await resp.json();
      if (body.detail) detail = body.detail;
    } catch {
      // ignore
    }
    throw new ApiError(detail, resp.status);
  }

  const disposition = resp.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const filename = match?.[1] || "SentinelAPI-Security-Report.pdf";
  const reportId = resp.headers.get("x-report-id");
  const blob = await resp.blob();
  return { blob, filename, reportId };
}
