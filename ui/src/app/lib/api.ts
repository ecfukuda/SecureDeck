/**
 * Cliente HTTP da API do SecureDeck Service (127.0.0.1:8000).
 *
 * Autenticação: o app Electron lê a chave local (api.key) pelo preload e a troca
 * por um JWT em POST /auth/token. O token vai em todas as chamadas e no WebSocket.
 */
export const API_URL = "http://127.0.0.1:8000";
export const WS_BASE = "ws://127.0.0.1:8000/ws";

declare global {
  interface Window {
    securedeck?: {
      getApiKey: () => Promise<string | null>;
      openExternal?: (url: string) => void;
      restoreNetwork?: () => Promise<boolean>;
      acrylic?: boolean;
      windowControl?: (action: "minimize" | "maximize" | "close") => void;
      windowState?: () => Promise<{ maximized: boolean; focused: boolean }>;
      onWindowState?: (cb: (st: { maximized: boolean; focused: boolean }) => void) => () => void;
    };
  }
}

let token: string | null = null;
let tokenExp = 0;
let pending: Promise<string> | null = null;

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function fetchToken(): Promise<string> {
  const key = (await window.securedeck?.getApiKey?.()) ?? null;
  if (!key) throw new ApiError(0, "Chave da API não encontrada — o SecureDeck Service já foi iniciado?");
  const res = await fetch(`${API_URL}/auth/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ api_key: key }),
  });
  if (!res.ok) throw new ApiError(res.status, "Falha na autenticação com o serviço");
  const data = await res.json();
  token = data.access_token;
  tokenExp = data.expires_at * 1000;
  return token!;
}

export async function getToken(force = false): Promise<string> {
  if (!force && token && Date.now() < tokenExp - 60_000) return token;
  if (!pending) pending = fetchToken().finally(() => (pending = null));
  return pending;
}

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const doFetch = async (tok: string) =>
    fetch(`${API_URL}${path}`, {
      method: opts.method ?? "GET",
      headers: {
        Authorization: `Bearer ${tok}`,
        ...(opts.body !== undefined ? { "content-type": "application/json" } : {}),
      },
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  let res = await doFetch(await getToken());
  if (res.status === 401) res = await doFetch(await getToken(true));
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const j = await res.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch {
      /* corpo vazio */
    }
    throw new ApiError(res.status, msg);
  }
  return res.json();
}

export const post = <T = any>(path: string, body: unknown = {}) => api<T>(path, { method: "POST", body });
export const put = <T = any>(path: string, body: unknown = {}) => api<T>(path, { method: "PUT", body });
export const patch = <T = any>(path: string, body: unknown = {}) => api<T>(path, { method: "PATCH", body });
export const del = <T = any>(path: string) => api<T>(path, { method: "DELETE" });

// ---------------- formatadores ----------------
export const fmtNum = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString("en-US"));

export function fmtCompact(n: number | null | undefined) {
  if (n == null) return "—";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${Math.round(n / 1000)}K`;
  return String(n);
}

export function timeAgo(ts: number | null | undefined) {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  const d = Math.floor(s / 86400);
  if (d < 7) return `${d} day${d > 1 ? "s" : ""} ago`;
  if (d < 30) return `${Math.floor(d / 7)} week${d >= 14 ? "s" : ""} ago`;
  return `${Math.floor(d / 30)} month${d >= 60 ? "s" : ""} ago`;
}

export function trendText(v: number | null | undefined, suffix = "") {
  if (v == null) return "—";
  return `${v >= 0 ? "+" : ""}${v.toFixed(0)}%${suffix}`;
}
