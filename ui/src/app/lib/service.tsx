/**
 * Estado ao vivo do SecureDeck Service compartilhado por todas as telas.
 *
 * - WebSocket autenticado com reconexão automática: métricas, consultas DNS,
 *   ameaças, Pomodoro, controles rápidos, firewall e log.
 * - Polling leve de /status e /stats/summary.
 * - Notificações do Windows para ameaças bloqueadas e fim de fases do Pomodoro (RF10).
 */
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api, getToken, post, WS_BASE } from "./api";

export interface Metrics {
  host: string;
  os: string;
  cpu_percent: number;
  cpu_model: string;
  ram_used: number;
  ram_total: number;
  disk_used: number;
  disk_total: number;
  swap_used: number;
  swap_total: number;
  up_bps: number;
  down_bps: number;
  system_uptime_s: number;
  service_uptime_s: number;
}

export interface TrafficPoint {
  t: number;
  up: number;
  down: number;
}

export interface ModuleStatus {
  name: string;
  route: string;
  status: "Active" | "Stopped" | "Pending";
  latency_ms: number | null;
  detail?: string | null;
}

export interface DnsEntry {
  time: string;
  domain: string;
  qtype: string;
  status: "ALLOWED" | "BLOCKED" | "PHISHING" | "MALWARE" | "SUSPICIOUS";
  category: string | null;
  source: string | null;
  ms: number;
}

export interface Summary {
  blocked_today: number;
  allowed_today: number;
  queries_today: number;
  blocked_trend: number | null;
  threats_today: number;
  threats_last_hour: number;
  phishing_week: number;
  phishing_trend: number | null;
  categories: Record<string, number>;
  unread_threats: number;
}

export interface QuickState {
  adblock: boolean;
  phishing: boolean;
  social: boolean;
  focus: boolean;
  killswitch: boolean;
  autoupdate: boolean;
}

export interface FocusState {
  phase: "IDLE" | "FOCUS" | "SHORT_BREAK" | "LONG_BREAK";
  display_phase: string;
  running: boolean;
  remaining: number;
  total: number;
  ends_at: number | null;
  session: number;
  sessions_per_cycle: number;
  blocking: boolean;
  task: string;
  settings: {
    focusDuration: number;
    shortBreak: number;
    longBreak: number;
    sessionsPerCycle: number;
    autoStartBreaks: boolean;
    autoStartFocus: boolean;
    soundAlerts: boolean;
    blockSocial: boolean;
  };
  event?: string;
}

export interface ServiceStatus {
  admin: boolean;
  modules: ModuleStatus[];
  profile: string;
  kill_switch: boolean;
  hosts_overrides?: { domain: string; ip: string; blocked_by: string | null }[];
  dns: {
    running: boolean;
    error: string | null;
    upstream_ms: number | null;
    cache: number;
    queries: number;
    force_doh: boolean;
    system: { applied: boolean; admin: boolean; protected_adapters: string[]; unprotected_adapters: string[]; error: string | null };
  };
  firewall: { admin: boolean; error: string | null; windows_rules: number; last_sync: number | null; syncing?: boolean };
  lists: { total: number; active: number; updating: boolean };
}

export interface ThreatEvent {
  id: number;
  domain: string;
  type: string;
  score: number;
  action: string;
  new: boolean;
  time: string;
}

type Listener = (type: string, data: any) => void;

interface ServiceState {
  connected: boolean;
  authError: string | null;
  metrics: Metrics | null;
  traffic: TrafficPoint[];
  status: ServiceStatus | null;
  modules: ModuleStatus[];
  summary: Summary | null;
  quick: QuickState | null;
  focus: FocusState | null;
  dnsLog: DnsEntry[];
  lastUpdate: number | null;
  refresh: () => void;
  /** Troca o perfil de segurança: a interface muda na hora e o Firewall é aplicado em segundo plano. */
  changeProfile: (profile: string) => Promise<void>;
  subscribe: (fn: Listener) => () => void;
}

const ServiceContext = createContext<ServiceState>(null as unknown as ServiceState);

const TRAFFIC_MAX_POINTS = 60;
const DNS_LOG_MAX = 100;

function notify(title: string, body: string) {
  try {
    if ("Notification" in window) new Notification(title, { body, silent: false });
  } catch {
    /* sem suporte */
  }
}

let audioCtx: AudioContext | null = null;
export function beep() {
  try {
    audioCtx = audioCtx ?? new AudioContext();
    const t = audioCtx.currentTime;
    [0, 0.25, 0.5].forEach((d, i) => {
      const o = audioCtx!.createOscillator();
      const g = audioCtx!.createGain();
      o.frequency.value = i === 2 ? 1046 : 784;
      g.gain.setValueAtTime(0.0001, t + d);
      g.gain.exponentialRampToValueAtTime(0.25, t + d + 0.02);
      g.gain.exponentialRampToValueAtTime(0.0001, t + d + 0.22);
      o.connect(g).connect(audioCtx!.destination);
      o.start(t + d);
      o.stop(t + d + 0.25);
    });
  } catch {
    /* sem áudio */
  }
}

export function ServiceProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [traffic, setTraffic] = useState<TrafficPoint[]>([]);
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [quick, setQuick] = useState<QuickState | null>(null);
  const [focus, setFocus] = useState<FocusState | null>(null);
  const [dnsLog, setDnsLog] = useState<DnsEntry[]>([]);
  const [lastUpdate, setLastUpdate] = useState<number | null>(null);
  const listeners = useRef(new Set<Listener>());
  const summaryTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await api<ServiceStatus>("/status"));
    } catch {
      setStatus(null);
    }
  }, []);

  const loadSummary = useCallback(async () => {
    try {
      setSummary(await api<Summary>("/stats/summary"));
    } catch {
      /* offline */
    }
  }, []);

  const scheduleSummary = useCallback(() => {
    if (summaryTimer.current) return;
    summaryTimer.current = setTimeout(() => {
      summaryTimer.current = null;
      loadSummary();
    }, 1500);
  }, [loadSummary]);

  const changeProfile = useCallback(
    async (profile: string) => {
      setStatus((s) => s && { ...s, profile, firewall: { ...s.firewall, syncing: true } });
      try {
        await post("/firewall/profile", { profile });
      } catch (e) {
        loadStatus();
        throw e;
      }
    },
    [loadStatus],
  );

  const refresh = useCallback(() => {
    loadStatus();
    loadSummary();
  }, [loadStatus, loadSummary]);

  // Polling de status e resumo
  useEffect(() => {
    refresh();
    const t1 = setInterval(() => {
      if (document.hidden) return; // janela escondida/coberta: sem consultas periódicas
      loadStatus();
      // mantém o Pomodoro da tela igual ao do serviço mesmo se algum evento se perder
      api<FocusState>("/focus/status").then(setFocus).catch(() => {});
    }, 5000);
    const t2 = setInterval(() => {
      if (!document.hidden) loadSummary();
    }, 10000);
    return () => {
      clearInterval(t1);
      clearInterval(t2);
    };
  }, [refresh, loadStatus, loadSummary]);

  useEffect(() => {
    if ("Notification" in window && Notification.permission === "default") Notification.requestPermission().catch(() => {});
  }, []);

  // WebSocket
  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let retry: ReturnType<typeof setTimeout> | null = null;
    const focusSettings = { sound: true };

    const onVisible = () => {
      if (!document.hidden && ws && ws.readyState === WebSocket.OPEN) {
        loadInitial();
        refresh();
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    const loadInitial = async () => {
      try {
        const [hist, log, q, f] = await Promise.all([
          api<{ points: { t: number; up_bps: number; down_bps: number }[] }>("/network/history"),
          api<{ entries: DnsEntry[] }>("/dns/log?limit=50"),
          api<QuickState>("/quick"),
          api<FocusState>("/focus/status"),
        ]);
        setTraffic(hist.points.slice(-TRAFFIC_MAX_POINTS).map((p) => ({ t: p.t, up: p.up_bps / 1e6, down: p.down_bps / 1e6 })));
        setDnsLog(log.entries);
        setQuick(q);
        setFocus(f);
      } catch {
        /* offline */
      }
    };

    const connect = async () => {
      let tok: string;
      try {
        tok = await getToken();
        setAuthError(null);
      } catch (e: any) {
        setAuthError(e?.message ?? "auth error");
        if (!closed) retry = setTimeout(connect, 3000);
        return;
      }
      ws = new WebSocket(`${WS_BASE}?token=${encodeURIComponent(tok)}`);
      ws.onopen = () => {
        setConnected(true);
        loadInitial();
        refresh();
      };
      ws.onmessage = (ev) => {
        let msg: { type: string; data: any };
        try {
          msg = JSON.parse(ev.data);
        } catch {
          return;
        }
        const { type, data } = msg;
        // Janela minimizada ou coberta (ex.: jogo em tela cheia): não redesenha gráficos e log em tempo
        // real — economiza CPU/GPU. Ao voltar a ficar visível, o estado é recarregado de uma vez.
        if (document.hidden && (type === "metrics" || type === "dns" || type === "traffic_minute")) return;
        switch (type) {
          case "metrics":
            setMetrics(data);
            setLastUpdate(Date.now());
            break;
          case "traffic_minute": {
            const point = { t: data.t, up: data.up_bps / 1e6, down: data.down_bps / 1e6 };
            setTraffic((s) => {
              const base = s.length && s[s.length - 1].t === point.t ? s.slice(0, -1) : s;
              return [...base, point].slice(-TRAFFIC_MAX_POINTS);
            });
            break;
          }
          case "dns":
            setDnsLog((s) => [data, ...s].slice(0, DNS_LOG_MAX));
            scheduleSummary();
            break;
          case "threat":
            scheduleSummary();
            if (data.new && data.action === "BLOCKED") {
              notify(`SecureDeck — ${data.type.toLowerCase()} blocked`, `${data.domain} (risk ${data.score}/100)`);
            }
            break;
          case "quick":
            setQuick(data);
            break;
          case "focus":
            setFocus(data);
            focusSettings.sound = data.settings?.soundAlerts ?? true;
            if (data.event === "phase_complete") {
              const msgText =
                data.phase === "FOCUS" ? "Break is over — time to focus." : "Focus session complete — take a break!";
              notify("SecureDeck Focus Mode", msgText);
              if (focusSettings.sound) beep();
            }
            break;
          case "firewall":
            setStatus(
              (s) =>
                s && {
                  ...s,
                  profile: data.profile ?? s.profile,
                  kill_switch: data.kill_switch ?? s.kill_switch,
                  firewall: {
                    ...s.firewall,
                    syncing: !!data.syncing,
                    error: data.error ?? null,
                    windows_rules: data.windows_rules ?? s.firewall.windows_rules,
                    last_sync: data.last_sync ?? s.firewall.last_sync,
                  },
                },
            );
            if (!data.syncing) loadStatus();
            break;
        }
        listeners.current.forEach((fn) => fn(type, data));
      };
      ws.onclose = (ev) => {
        setConnected(false);
        if (ev.code === 4401) getToken(true).catch(() => {});
        if (!closed) retry = setTimeout(connect, 2000);
      };
      ws.onerror = () => ws?.close();
    };

    connect();
    return () => {
      closed = true;
      document.removeEventListener("visibilitychange", onVisible);
      if (retry) clearTimeout(retry);
      ws?.close();
    };
  }, [refresh, scheduleSummary, loadStatus]);

  const subscribe = useCallback((fn: Listener) => {
    listeners.current.add(fn);
    return () => {
      listeners.current.delete(fn);
    };
  }, []);

  return (
    <ServiceContext.Provider
      value={{
        connected,
        authError,
        metrics,
        traffic,
        status,
        modules: status?.modules ?? [],
        summary,
        quick,
        focus,
        dnsLog,
        lastUpdate,
        refresh,
        changeProfile,
        subscribe,
      }}
    >
      {children}
    </ServiceContext.Provider>
  );
}

export function useService() {
  return useContext(ServiceContext);
}

/** Carrega um endpoint e recarrega quando eventos relevantes chegam pelo WebSocket. */
export function useApi<T>(path: string | null, reloadOn: string[] = [], intervalMs = 0) {
  const { subscribe, connected } = useService();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    if (!path) return;
    try {
      setData(await api<T>(path));
      setError(null);
    } catch (e: any) {
      setError(e?.message ?? "error");
    }
  }, [path]);

  useEffect(() => {
    load();
  }, [load, connected]);

  useEffect(() => {
    if (!reloadOn.length) return;
    return subscribe((type) => {
      if (!reloadOn.includes(type) || timer.current) return;
      timer.current = setTimeout(() => {
        timer.current = null;
        load();
      }, 800);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subscribe, load, reloadOn.join(",")]);

  useEffect(() => {
    if (!intervalMs) return;
    const t = setInterval(load, intervalMs);
    return () => clearInterval(t);
  }, [load, intervalMs]);

  return { data, error, reload: load, setData };
}

// ---------- formatadores ----------
export const GB = 1024 ** 3;

export function fmtGB(used: number, total: number) {
  return `${(used / GB).toFixed(1)}/${(total / GB).toFixed(0)} GB`;
}

export function pct(used: number, total: number) {
  return total > 0 ? (used / total) * 100 : 0;
}

export function fmtMBs(bps: number) {
  return (bps / 1_000_000).toFixed(bps < 100_000 ? 2 : 1);
}

export function fmtUptime(seconds: number, withMinutes = false) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return withMinutes ? `${d}d ${h}h ${m}m` : `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
