import { useState, useEffect } from "react";
import { Activity, Shield, Eye, Layers, Clock, Globe, Terminal, Wifi, Server, User } from "lucide-react";
import { motion } from "motion/react";
import { useService, pct, fmtUptime, GB, type ModuleStatus } from "../lib/service";
import { api, fmtNum } from "../lib/api";

interface LogLine {
  time: string;
  level: string;
  svc: string;
  msg: string;
}

const levelColor = (level: string) => {
  if (level === "CRIT") return "#F85149";
  if (level === "WARN") return "#D29922";
  return "#6E7681";
};

const statusColor = (s: ModuleStatus["status"]) =>
  s === "Active" ? "#3FB950" : s === "Pending" ? "#D29922" : "#F85149";

export function SystemStatus() {
  const { connected, metrics, modules, status, subscribe } = useService();
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [liveLogs, setLiveLogs] = useState(true);
  const moduleState = (route: string) => modules.find((m) => m.route === route)?.status;

  // Log do sistema: histórico via REST (SQLite) + novas linhas via WebSocket
  useEffect(() => {
    if (!liveLogs) return;
    let alive = true;
    api<{ logs: LogLine[] }>("/logs?limit=50")
      .then((d) => alive && setLogs(d.logs))
      .catch(() => {});
    const unsub = subscribe((type, data) => {
      if (type === "log") setLogs((p) => [data, ...p.slice(0, 49)]);
    });
    return () => {
      alive = false;
      unsub();
    };
  }, [liveLogs, connected, subscribe]);

  const cpu = metrics?.cpu_percent ?? 0;
  const ram = metrics ? pct(metrics.ram_used, metrics.ram_total) : 0;
  const disk = metrics ? pct(metrics.disk_used, metrics.disk_total) : 0;
  const swap = metrics ? pct(metrics.swap_used, metrics.swap_total) : 0;
  const color = (v: number) => (v > 85 ? "#F85149" : v > 65 ? "#D29922" : "#3FB950");

  return (
    <div className="space-y-4">
      {/* Architecture diagram */}
      <div
        className="p-6 rounded-xl"
        style={{ background: "#0D1117", border: "1px solid #30363D", minHeight: "260px" }}
      >
        <h3
          className="mb-4"
          style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}
        >
          Service Architecture
        </h3>
        <div className="flex items-center justify-between px-4" style={{ minHeight: "190px" }}>
          {/* Internet → Router */}
          <ArchNode label="Internet" icon={Globe} color="#8B949E" />
          <Arrow color="#8B949E" />
          <ArchNode label="Router" icon={Activity} color="#8B949E" />
          <Arrow color="#58A6FF" />

          {/* SecureDeck boundary */}
          <div
            className="flex flex-col items-center px-5 py-4 rounded-xl relative"
            style={{ border: "1px dashed #58A6FF", minWidth: "420px" }}
          >
            <span
              className="absolute -top-2.5 left-3 px-2 text-xs"
              style={{ background: "#0D1117", color: "#58A6FF", fontFamily: "JetBrains Mono, monospace" }}
            >
              {metrics ? `${metrics.host} — SecureDeck Service` : "Windows PC — SecureDeck Service"}
            </span>

            {/* Interception row */}
            <div className="flex items-center gap-2 mb-4">
              <ArchNode label="Network Adapter" icon={Wifi} color="#2DD4BF" small />
              <Arrow color="#2DD4BF" short />
              <ArchNode label="DNS 127.0.0.1:53" icon={Server} color="#58A6FF" small />
              <Arrow color="#2DD4BF" short />
              <ArchNode label="Windows Firewall" icon={Layers} color="#2DD4BF" small />
            </div>

            {/* Modules row */}
            <div className="flex gap-2 mb-3">
              {[
                { label: "Network /network", route: "/network", icon: Activity },
                { label: "AdBlock /adblock", route: "/adblock", icon: Shield },
                { label: "Firewall /firewall", route: "/firewall", icon: Layers },
                { label: "Threat /threat", route: "/threat", icon: Eye },
                { label: "Focus /focus", route: "/focus", icon: Clock },
              ].map((s, i) => (
                <div
                  key={i}
                  className="flex flex-col items-center gap-1 px-2 py-1.5 rounded-lg"
                  style={{ background: "#161B22", border: "1px solid #1F4A8A", minWidth: "72px" }}
                >
                  <s.icon size={12} color="#58A6FF" />
                  <span style={{ color: "#58A6FF", fontSize: "9px", fontFamily: "JetBrains Mono, monospace", textAlign: "center" }}>
                    {s.label}
                  </span>
                  <div
                    className="w-1.5 h-1.5 rounded-full"
                    style={{ background: statusColor(moduleState(s.route) ?? "Stopped") }}
                  />
                </div>
              ))}
            </div>

            {/* API Gateway */}
            <div
              className="px-4 py-2 rounded-lg flex items-center gap-2"
              style={{ background: "#0D2D0D", border: "1px solid #238636" }}
            >
              <Globe size={14} color="#3FB950" />
              <span style={{ color: "#3FB950", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>
                API Gateway 127.0.0.1:8000
              </span>
              <div className="w-1.5 h-1.5 rounded-full" style={{ background: connected ? "#3FB950" : "#F85149" }} />
            </div>
          </div>

          <Arrow color="#D29922" />
          <ArchNode label="UI Tray App" icon={Terminal} color="#D29922" />
          <Arrow color="#8B949E" />
          <ArchNode label="User" icon={User} color="#8B949E" />
        </div>
      </div>

      {/* System health */}
      <div className="grid grid-cols-3 gap-4">
        {/* Hardware */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
          <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "16px" }}>
            Hardware
          </h3>
          <div className="space-y-3">
            <HardwareBar label="CPU" value={cpu} max={100} color={color(cpu)} extra={metrics ? `${Math.round(cpu)}%` : "—"} />
            <HardwareBar
              label="RAM"
              value={ram}
              max={100}
              color={color(ram)}
              extra={metrics ? `${(metrics.ram_used / GB).toFixed(1)} / ${(metrics.ram_total / GB).toFixed(0)} GB` : "—"}
            />
            <HardwareBar
              label="Storage"
              value={disk}
              max={100}
              color={color(disk)}
              extra={metrics ? `${(metrics.disk_used / GB).toFixed(0)} / ${(metrics.disk_total / GB).toFixed(0)} GB` : "—"}
            />
            <HardwareBar
              label="Page file"
              value={swap}
              max={100}
              color={color(swap)}
              extra={metrics ? `${(metrics.swap_used / GB).toFixed(1)} / ${(metrics.swap_total / GB).toFixed(0)} GB` : "—"}
            />
          </div>
          <div className="mt-4 pt-3 space-y-1" style={{ borderTop: "1px solid #21262D" }}>
            <div className="flex justify-between">
              <span style={{ color: "#6E7681", fontSize: "12px" }}>Uptime</span>
              <span style={{ color: "#E6EDF3", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>
                {metrics ? fmtUptime(metrics.system_uptime_s, true) : "—"}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span style={{ color: "#6E7681", fontSize: "12px" }}>Model</span>
              <span
                className="truncate"
                title={metrics?.cpu_model}
                style={{ color: "#E6EDF3", fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}
              >
                {metrics ? metrics.cpu_model : "—"}
              </span>
            </div>
          </div>
        </div>

        {/* Services health */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
          <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "16px" }}>
            Services
          </h3>
          {status && (
            <div className="mb-3 pb-3 space-y-1" style={{ borderBottom: "1px solid #21262D" }}>
              {[
                ["DNS queries (since start)", fmtNum(status.dns.queries)],
                ["Upstream latency", status.dns.upstream_ms != null ? `${status.dns.upstream_ms} ms${status.dns.force_doh ? " (DoH forced)" : ""}` : "—"],
                ["DNS cache entries", fmtNum(status.dns.cache)],
                ["Blocklist domains", `${fmtNum(status.lists.total)}${status.lists.updating ? " (updating…)" : ""}`],
                ["Windows DNS", status.dns.system.applied ? `protected (${status.dns.system.protected_adapters.length} adapters)` : "not applied"],
                ["Firewall rules (Windows)", status.firewall.admin ? fmtNum(status.firewall.windows_rules) : "no admin rights"],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between">
                  <span style={{ color: "#6E7681", fontSize: "11px" }}>{k}</span>
                  <span style={{ color: "#E6EDF3", fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}>{v}</span>
                </div>
              ))}
            </div>
          )}
          {modules.length === 0 ? (
            <p style={{ color: "#F85149", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>
              ● SecureDeck Service is not running
            </p>
          ) : (
            <div className="space-y-2">
              {modules.map((svc, i) => (
                <div key={svc.name} className="flex items-center gap-2 py-1">
                  <motion.div
                    className="w-2 h-2 rounded-full flex-shrink-0"
                    style={{ background: statusColor(svc.status) }}
                    animate={{ opacity: [1, 0.4, 1] }}
                    transition={{ duration: 2, repeat: Infinity, delay: i * 0.3 }}
                  />
                  <span className="flex-1 text-xs truncate" style={{ color: "#E6EDF3" }} title={svc.detail ?? ""}>{svc.name}</span>
                  <span
                    className="text-xs px-1.5 py-0.5 rounded"
                    style={{
                      background: statusColor(svc.status) + "1A",
                      color: statusColor(svc.status),
                      fontFamily: "JetBrains Mono, monospace",
                    }}
                  >
                    {svc.status}
                  </span>
                  <span style={{ color: "#6E7681", fontSize: "11px", fontFamily: "JetBrains Mono, monospace", minWidth: "30px", textAlign: "right" }}>
                    {svc.latency_ms !== null ? `${svc.latency_ms < 1 ? svc.latency_ms.toFixed(2) : Math.round(svc.latency_ms)}ms` : "—"}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Live logs */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
          <div className="flex items-center justify-between mb-3">
            <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600 }}>
              System Log
            </h3>
            <div className="flex items-center gap-1.5">
              <motion.div
                className="w-2 h-2 rounded-full"
                style={{ background: liveLogs ? "#3FB950" : "#6E7681" }}
                animate={{ opacity: liveLogs ? [1, 0.3, 1] : 1 }}
                transition={{ duration: 1.5, repeat: Infinity }}
              />
              <button
                onClick={() => setLiveLogs((p) => !p)}
                style={{ color: liveLogs ? "#3FB950" : "#6E7681", fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}
              >
                {liveLogs ? "LIVE" : "PAUSED"}
              </button>
            </div>
          </div>
          <div
            className="overflow-y-auto space-y-1"
            style={{ maxHeight: "280px", scrollbarWidth: "thin", scrollbarColor: "#30363D transparent" }}
          >
            {logs.length === 0 && (
              <p style={{ color: "#6E7681", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>
                {connected ? "No log entries yet" : "Waiting for SecureDeck Service…"}
              </p>
            )}
            {logs.map((line, i) => (
              <div key={i} className="text-xs leading-relaxed mb-1.5" style={{ fontFamily: "JetBrains Mono, monospace" }}>
                <div className="flex gap-2">
                  <span style={{ color: "#6E7681" }}>[{line.time}]</span>
                  <span style={{ color: levelColor(line.level), fontWeight: line.level !== "INFO" ? 700 : 400 }}>{line.level}</span>
                  <span style={{ color: "#8B949E" }}>{line.svc}</span>
                </div>
                <div style={{ color: levelColor(line.level) === "#6E7681" ? "#E6EDF3" : levelColor(line.level), wordBreak: "break-word" }}>
                  {line.msg}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function HardwareBar({ label, value, max, color, extra }: { label: string; value: number; max: number; color: string; extra: string }) {
  return (
    <div>
      <div className="flex justify-between mb-1">
        <span style={{ color: "#8B949E", fontSize: "12px" }}>{label}</span>
        <span style={{ color, fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>{extra}</span>
      </div>
      <div className="rounded-full overflow-hidden" style={{ height: "6px", background: "#21262D" }}>
        <motion.div
          style={{ height: "100%", background: color, borderRadius: "999px" }}
          initial={{ width: 0 }}
          animate={{ width: `${Math.min(100, (value / max) * 100)}%` }}
          transition={{ duration: 1, ease: "easeOut" }}
        />
      </div>
    </div>
  );
}

function ArchNode({ label, icon: Icon, color, small }: { label: string; icon: any; color: string; small?: boolean }) {
  return (
    <div className="flex flex-col items-center gap-1">
      <div
        className="flex flex-col items-center justify-center rounded-lg p-2"
        style={{
          background: color + "15",
          border: `1px solid ${color}50`,
          minWidth: small ? "64px" : "72px",
        }}
      >
        <Icon size={small ? 14 : 18} color={color} />
        <div className="w-1.5 h-1.5 rounded-full mt-1" style={{ background: "#3FB950" }} />
      </div>
      <span
        className="text-center"
        style={{ color, fontSize: small ? "9px" : "10px", fontFamily: "JetBrains Mono, monospace", maxWidth: "70px" }}
      >
        {label}
      </span>
    </div>
  );
}

function Arrow({ color, short }: { color: string; short?: boolean }) {
  return (
    <div className="flex items-center flex-shrink-0" style={{ width: short ? "20px" : "32px" }}>
      <div style={{ flex: 1, height: "1px", background: color, opacity: 0.5 }} />
      <div
        style={{
          width: 0,
          height: 0,
          borderTop: "4px solid transparent",
          borderBottom: "4px solid transparent",
          borderLeft: `6px solid ${color}`,
          opacity: 0.8,
        }}
      />
    </div>
  );
}
