import { Outlet, useNavigate, useLocation } from "react-router";
import { useEffect, useRef, useState } from "react";
import {
  Shield, Eye, Layers, Clock, Terminal, LayoutDashboard,
  Bell, Monitor, HardDrive, Activity,
} from "lucide-react";
import { useService, pct, fmtGB, fmtMBs } from "../lib/service";
import { fmtCompact, fmtNum, post, put } from "../lib/api";
import { motion } from "motion/react";
import { run, ToastHost } from "./kit";

// No Electron a janela não tem barra de título nativa: os botões ficam nos "semáforos"
// (estilo macOS) no topo da barra lateral.
const IS_ELECTRON = typeof window !== "undefined" && !!window.securedeck?.windowControl;
const ACRYLIC = typeof window !== "undefined" && !!window.securedeck?.acrylic;
if (ACRYLIC) document.documentElement.classList.add("acrylic");

const barColor = (v: number) => (v > 85 ? "#F85149" : v > 65 ? "#D29922" : "#3FB950");

export function Layout() {
  const navigate = useNavigate();
  const location = useLocation();
  const { metrics, summary, status, connected } = useService();
  const alertCount = summary?.unread_threats ?? 0;
  const scrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0 });
  }, [location.pathname]);
  const NAV_ITEMS = [
    { path: "/", label: "Dashboard", icon: LayoutDashboard },
    { path: "/dns", label: "DNS & AdBlock", icon: Shield, badge: summary ? fmtCompact(summary.blocked_today) : undefined },
    {
      path: "/threats",
      label: "Threat Intelligence",
      icon: Eye,
      badge: summary && summary.threats_today > 0 ? String(summary.threats_today) : undefined,
      badgeDanger: true,
    },
    { path: "/firewall", label: "Firewall & Profiles", icon: Layers },
    { path: "/focus", label: "Focus Mode", icon: Clock },
    { path: "/system", label: "System Logs", icon: Terminal },
  ];

  const cpu = metrics?.cpu_percent ?? 0;
  const ram = metrics ? pct(metrics.ram_used, metrics.ram_total) : 0;
  const disk = metrics ? pct(metrics.disk_used, metrics.disk_total) : 0;

  return (
    <div className="flex h-full overflow-hidden" style={{ fontFamily: "Inter, sans-serif" }}>
      {/* Sidebar */}
      <aside
        className="flex flex-col flex-shrink-0 h-full overflow-hidden"
        style={{
          width: "240px",
          background: ACRYLIC ? "rgba(22, 27, 34, 0.62)" : "#161B22",
          borderRight: "1px solid #30363D",
        }}
      >
        {/* Logo */}
        <div
          className={`flex flex-col px-4 pb-4 app-drag ${IS_ELECTRON ? "pt-3" : "pt-5"}`}
          style={{ borderBottom: "1px solid #30363D" }}
        >
          {IS_ELECTRON && <TrafficLights />}
          <div className="flex items-center gap-2">
            <BrandMark size={24} />
            <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "20px", fontWeight: 700 }}>
              SecureDeck
            </span>
          </div>
          <span className="mt-1" style={{ color: "#6E7681", fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}>
            v1.0.0-mvp
          </span>
        </div>

        {/* Nav */}
        <nav className="flex-1 px-3 py-4 overflow-y-auto" style={{ scrollbarWidth: "none" }}>
          <div className="flex flex-col gap-1">
            {NAV_ITEMS.map((item) => {
              const active = location.pathname === item.path;
              const Icon = item.icon;
              return (
                <button
                  key={item.path}
                  onClick={() => navigate(item.path)}
                  className="flex items-center gap-3 px-3 rounded-lg transition-all duration-150 text-left w-full"
                  style={{
                    height: "40px",
                    background: active ? "rgba(56, 139, 253, 0.18)" : "transparent",
                    color: active ? "#58A6FF" : "#8B949E",
                    fontSize: "14px",
                    fontWeight: active ? 600 : 400,
                  }}
                  onMouseEnter={(e) => {
                    if (!active) (e.currentTarget as HTMLElement).style.background = "#21262D";
                  }}
                  onMouseLeave={(e) => {
                    if (!active) (e.currentTarget as HTMLElement).style.background = "transparent";
                  }}
                >
                  <Icon size={16} />
                  <span className="flex-1">{item.label}</span>
                  {item.badge && (
                    <span
                      className="text-[11px] px-1.5 py-0.5 rounded-full"
                      style={{
                        background: item.badgeDanger ? "#3D0000" : "#0C2444",
                        color: item.badgeDanger ? "#F85149" : "#58A6FF",
                        fontFamily: "JetBrains Mono, monospace",
                        fontWeight: 700,
                      }}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>

        {/* Computer status card */}
        <div
          className="mx-3 mb-3 p-3 rounded-lg"
          style={{ background: "#0D1117", border: "1px solid #21262D" }}
        >
          <div className="flex items-center gap-2 mb-3">
            <Monitor size={12} color="#8B949E" />
            <span
              className="truncate"
              style={{ color: "#8B949E", fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}
            >
              {metrics ? metrics.host : "Service offline"}
            </span>
          </div>
          <MiniBar label="CPU" value={cpu} color={barColor(cpu)} extra={metrics ? `${Math.round(cpu)}%` : "—"} />
          <MiniBar
            label="RAM"
            value={ram}
            color={barColor(ram)}
            extra={metrics ? fmtGB(metrics.ram_used, metrics.ram_total) : "—"}
          />
          <MiniBar label="DISK" value={disk} color={barColor(disk)} extra={metrics ? `${Math.round(disk)}%` : "—"} />
          <div className="flex items-center gap-2 mt-2">
            <HardDrive size={10} color="#6E7681" />
            <span style={{ color: "#6E7681", fontSize: "10px" }}>
              {metrics ? fmtGB(metrics.disk_used, metrics.disk_total) : "—"}
            </span>
            <Activity size={10} color="#3FB950" className="ml-auto" />
            <span style={{ color: "#3FB950", fontSize: "10px" }}>
              {metrics ? `↓ ${fmtMBs(metrics.down_bps)} MB/s` : "—"}
            </span>
          </div>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 flex flex-col h-full overflow-hidden" style={{ background: "#0D1117" }}>
        {/* Top header */}
        <TopHeader alertCount={alertCount} />
        <ServiceBanner connected={connected} admin={status?.admin} dnsApplied={status?.dns.system.applied} dnsError={status?.dns.system.error} killSwitch={status?.kill_switch} hostsOverrides={status?.hosts_overrides} />
        {/* Page content */}
        <div ref={scrollRef} className="flex-1 overflow-y-auto p-6" style={{ scrollbarWidth: "thin", scrollbarColor: "#30363D transparent" }}>
          <Outlet />
        </div>
      </main>
      <ToastHost />
    </div>
  );
}

function ServiceBanner({ connected, admin, dnsApplied, dnsError, killSwitch, hostsOverrides }: { connected: boolean; admin?: boolean; dnsApplied?: boolean; dnsError?: string | null; killSwitch?: boolean; hostsOverrides?: { domain: string; ip: string }[] }) {
  const [busy, setBusy] = useState(false);
  let text: string | null = null;
  let color = "#D29922";
  let action: { label: string; fn: () => void } | null = null;
  if (!connected) {
    text = "SecureDeck Service is not running — protection is OFF. If you lost internet access, restore the network settings.";
    color = "#F85149";
    if (window.securedeck?.restoreNetwork) {
      action = {
        label: busy ? "Restoring…" : "Restore network",
        fn: async () => {
          setBusy(true);
          await window.securedeck!.restoreNetwork!();
          setBusy(false);
        },
      };
    }
  } else if (killSwitch) {
    text = "KILL SWITCH ACTIVE — all network traffic from this computer is blocked.";
    color = "#F85149";
    action = { label: "Deactivate", fn: () => run(() => post("/quick/killswitch", { enabled: false })) };
  } else if (admin === false) {
    text = "Service running without administrator rights — Windows DNS and Firewall cannot be changed. Reinstall SecureDeck (or run instalar-servico.bat in development).";
  } else if (admin && dnsApplied === false) {
    text = dnsError
      ? `DNS protection paused to keep your internet working — ${dnsError}. Retrying automatically every minute.`
      : "Windows DNS is not pointing to SecureDeck — DNS filtering is not protecting this computer.";
    action = { label: "Enable", fn: () => run(() => put("/dns/settings", { system_dns_enabled: true })) };
  } else if (hostsOverrides && hostsOverrides.length > 0) {
    const names = hostsOverrides.slice(0, 3).map((h) => h.domain).join(", ");
    text = `The Windows hosts file is bypassing a SecureDeck block (${names}${hostsOverrides.length > 3 ? "…" : ""}). Remove these lines from C:\\Windows\\System32\\drivers\\etc\\hosts.`;
  }
  if (!text) return null;
  return (
    <div
      className="flex items-center gap-3 px-6 py-2 flex-shrink-0"
      style={{ background: color === "#F85149" ? "#2D0A0A" : "#1A1500", borderBottom: `1px solid ${color}55` }}
    >
      <span className="w-2 h-2 rounded-full flex-shrink-0 animate-pulse" style={{ background: color }} />
      <span className="flex-1" style={{ color, fontSize: "12px", fontFamily: "Inter, sans-serif" }}>{text}</span>
      {action && (
        <button
          onClick={action.fn}
          className="px-3 py-1 rounded-lg text-xs font-semibold hover:opacity-90"
          style={{ background: color, color: "#fff" }}
        >
          {action.label}
        </button>
      )}
    </div>
  );
}

function MiniBar({ label, value, color, extra, maxVal = 100 }: { label: string; value: number; color: string; extra?: string; maxVal?: number }) {
  return (
    <div className="flex items-center gap-2 mb-1">
      <span style={{ color: "#6E7681", fontSize: "9px", width: "28px", fontFamily: "JetBrains Mono, monospace" }}>{label}</span>
      <div className="flex-1 rounded-full overflow-hidden" style={{ height: "4px", background: "#21262D" }}>
        <div
          style={{
            width: `${Math.min(100, (value / maxVal) * 100)}%`,
            height: "100%",
            background: color,
            borderRadius: "999px",
            transition: "width 0.6s ease",
          }}
        />
      </div>
      <span style={{ color: "#6E7681", fontSize: "9px", fontFamily: "JetBrains Mono, monospace" }}>
        {extra ?? `${value}%`}
      </span>
    </div>
  );
}

function TopHeader({ alertCount }: { alertCount: number }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { connected, lastUpdate, summary, status, changeProfile } = useService();
  const syncing = !!status?.firewall.syncing;

  const pageInfo: Record<string, { title: string; subtitle: string }> = {
    "/": { title: "Dashboard", subtitle: "Real-time security overview" },
    "/dns": { title: "DNS & AdBlock", subtitle: `${fmtNum(summary?.blocked_today ?? 0)} queries blocked today` },
    "/threats": { title: "Threat Intelligence", subtitle: "Detection and analysis" },
    "/focus": { title: "Focus Mode", subtitle: "Block distractions. Stay productive." },
    "/firewall": { title: "Firewall & Profiles", subtitle: "Manage firewall rules and security presets" },
    "/system": { title: "System Logs", subtitle: "Services, hardware and system log" },
  };

  const info = pageInfo[location.pathname] || pageInfo["/"];
  const profile = status?.profile ?? "HOME";
  const setProfile = (p: string) => {
    if (p !== profile) run(() => changeProfile(p));
  };

  // Atualiza o texto "Last updated" a cada segundo
  const [, forceTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => forceTick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);
  const ago = lastUpdate ? Math.round((Date.now() - lastUpdate) / 1000) : null;
  const updatedText = !connected
    ? "Service offline"
    : ago === null || ago < 3
      ? "Last updated: just now"
      : `Last updated: ${ago}s ago`;

  return (
    <header
      className="flex items-center justify-between flex-shrink-0 px-6 app-drag"
      style={{
        height: "64px",
        background: "#0D1117",
        borderBottom: "1px solid #21262D",
      }}
    >
      <div>
        <h1 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "20px", fontWeight: 600, lineHeight: 1.2 }}>
          {info.title}
        </h1>
        <p style={{ color: location.pathname === "/dns" ? "#3FB950" : "#8B949E", fontSize: "12px", fontFamily: "Inter, sans-serif" }}>
          {info.subtitle}
        </p>
      </div>
      <div className="flex items-center gap-3">
        {/* Perfis: controle segmentado (estilo macOS) */}
        <div
          className="relative flex items-center p-0.5 rounded-lg"
          style={{ background: "#161B22", border: "1px solid #30363D" }}
          title={syncing ? "Applying to Windows Firewall…" : undefined}
        >
          {(["HOME", "PUBLIC", "FOCUS", "LOCKDOWN"] as const).map((p) => (
            <button
              key={p}
              onClick={() => setProfile(p)}
              className="relative px-3 rounded-md text-xs"
              style={{
                height: "28px",
                color: profile === p ? "#fff" : "#8B949E",
                fontFamily: "JetBrains Mono, monospace",
                fontSize: "11px",
                fontWeight: profile === p ? 600 : 400,
              }}
            >
              {profile === p && (
                <motion.span
                  layoutId="profile-segment"
                  className="absolute inset-0 rounded-md"
                  style={{ background: "#1F6FEB", boxShadow: "0 1px 3px rgba(0,0,0,0.4)" }}
                  transition={{ type: "spring", stiffness: 500, damping: 38 }}
                />
              )}
              <span className="relative flex items-center gap-1.5">
                {p}
                {profile === p && syncing && (
                  <span className="w-1.5 h-1.5 rounded-full animate-pulse" style={{ background: "#fff" }} />
                )}
              </span>
            </button>
          ))}
        </div>
        {/* Bell */}
        <button
          className="relative p-2 rounded-lg transition-colors hover:bg-[#21262D]"
          title={alertCount ? `${alertCount} unread threat alerts` : "No new alerts"}
          onClick={() => navigate("/threats")}
        >
          <Bell size={16} color="#8B949E" />
          {alertCount > 0 && (
            <span
              className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full flex items-center justify-center text-[9px]"
              style={{ background: "#F85149", color: "#fff", fontWeight: 700 }}
            >
              {alertCount}
            </span>
          )}
        </button>
        <span
          style={{
            color: connected ? "#6E7681" : "#F85149",
            fontSize: "11px",
            fontFamily: "JetBrains Mono, monospace",
            minWidth: "150px",
          }}
        >
          {updatedText}
        </span>
      </div>
    </header>
  );
}

/** Botões da janela no estilo macOS: fechar (vermelho), minimizar (amarelo), maximizar (verde). */
function TrafficLights() {
  const [st, setSt] = useState({ maximized: false, focused: true });
  useEffect(() => {
    window.securedeck?.windowState?.().then(setSt).catch(() => {});
    return window.securedeck?.onWindowState?.(setSt);
  }, []);
  const ctl = window.securedeck?.windowControl;
  const lights = [
    { action: "close" as const, color: "#FF5F57", title: "Close (keeps running in the tray)",
      icon: <path d="M3 3l4 4M7 3l-4 4" /> },
    { action: "minimize" as const, color: "#FEBC2E", title: "Minimize", icon: <path d="M2.5 5h5" /> },
    { action: "maximize" as const, color: "#28C840", title: st.maximized ? "Restore" : "Maximize",
      icon: st.maximized ? <path d="M2.5 5.5H4.5V7.5M7.5 4.5H5.5V2.5" /> : <path d="M3 5.5V7h1.5M7 4.5V3H5.5" /> },
  ];
  return (
    <div className="traffic-lights flex items-center gap-2 mb-4" style={{ height: "14px" }}>
      {lights.map((l) => (
        <button
          key={l.action}
          title={l.title}
          onClick={() => ctl?.(l.action)}
          className="flex items-center justify-center rounded-full"
          style={{
            width: "12px",
            height: "12px",
            background: st.focused ? l.color : "#4B5058",
            boxShadow: "inset 0 0 0 0.5px rgba(0,0,0,0.25)",
          }}
        >
          <svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="rgba(0,0,0,0.6)" strokeWidth="1.2" strokeLinecap="round">
            {l.icon}
          </svg>
        </button>
      ))}
    </div>
  );
}


/** Marca do SecureDeck (mesmo desenho do ícone do app): escudo com camadas empilhadas. */
function BrandMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <defs>
        <linearGradient id="sdMark" x1="0.2" y1="0" x2="0.8" y2="1">
          <stop offset="0" stopColor="#6CB6FF" />
          <stop offset="0.55" stopColor="#2F81F7" />
          <stop offset="1" stopColor="#1A4FB8" />
        </linearGradient>
      </defs>
      <path d="M32 3 L56 11.5 Q58 12.2 58 14.3 L58 31 Q58 48 33 60.5 Q32 61 31 60.5 Q6 48 6 31 L6 14.3 Q6 12.2 8 11.5 Z" fill="url(#sdMark)" />
      <rect x="18" y="21" width="28" height="7" rx="3.5" fill="#fff" />
      <rect x="22" y="33" width="20" height="7" rx="3.5" fill="#fff" fillOpacity="0.75" />
    </svg>
  );
}
