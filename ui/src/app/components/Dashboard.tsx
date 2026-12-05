import { useState } from "react";
import {
  Shield, AlertTriangle, XCircle, Cpu, Activity, RefreshCw,
  RotateCcw, X, Eye
} from "lucide-react";
import { ThreatModal } from "./ThreatModal";
import { useService, fmtMBs, fmtUptime, type TrafficPoint, type DnsEntry, type QuickState } from "../lib/service";
import { fmtNum, post, trendText } from "../lib/api";
import { Empty, KillSwitchConfirm, run } from "./kit";

const DONUT_COLORS = {
  Ads: "#58A6FF", Trackers: "#D29922", Phishing: "#BC8CFF", Malware: "#F85149",
  Focus: "#DB61A2", "Social/Streaming": "#3FB950", Other: "#6E7681",
};

// Bloqueios do dia por categoria. Foco e redes sociais/streaming têm fatia própria; antes caíam em "Other",
// que chegava a 97% do gráfico quando o Focus Mode estava ativo.
function donutData(categories: Record<string, number> = {}) {
  const get = (k: string) => categories[k] ?? 0;
  const known = ["ads", "trackers", "phishing", "malware", "focus", "social", "streaming"];
  const other = Object.entries(categories)
    .filter(([k]) => !known.includes(k))
    .reduce((s, [, v]) => s + v, 0);
  const social = get("social") + get("streaming");
  return [
    { name: "Ads", value: get("ads"), color: DONUT_COLORS.Ads },
    { name: "Trackers", value: get("trackers"), color: DONUT_COLORS.Trackers },
    { name: "Phishing", value: get("phishing"), color: DONUT_COLORS.Phishing },
    { name: "Malware", value: get("malware"), color: DONUT_COLORS.Malware },
    ...(get("focus") ? [{ name: "Focus", value: get("focus"), color: DONUT_COLORS.Focus }] : []),
    ...(social ? [{ name: "Social/Streaming", value: social, color: DONUT_COLORS["Social/Streaming"] }] : []),
    ...(other ? [{ name: "Other", value: other, color: DONUT_COLORS.Other }] : []),
  ];
}

// Percentual da legenda: uma categoria com bloqueios nunca aparece como 0%
function pctText(value: number, total: number): string {
  if (!total || !value) return "0%";
  const pct = (value / total) * 100;
  return pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}

// Módulos do SecureDeck Service (um único processo em segundo plano, roteado pela API Gateway)
const SERVICES = [
  { name: "Network Monitor", route: "/network" },
  { name: "AdBlock Service", route: "/adblock" },
  { name: "Threat Detection", route: "/threat" },
  { name: "Firewall Service", route: "/firewall" },
  { name: "Focus Service", route: "/focus" },
  { name: "API Gateway", route: ":8000" },
];

const MODULE_COLORS = { Active: "#3FB950", Pending: "#D29922", Stopped: "#F85149" } as const;

type BadgeType = "ALLOWED" | "BLOCKED" | "PHISHING" | "THREAT";
const badgeOf = (st: DnsEntry["status"]): BadgeType =>
  st === "ALLOWED" ? "ALLOWED" : st === "BLOCKED" ? "BLOCKED" : st === "PHISHING" ? "PHISHING" : "THREAT";
const BADGE_STYLES: Record<BadgeType, { bg: string; color: string }> = {
  ALLOWED: { bg: "#0D1A0D", color: "#3FB950" },
  BLOCKED: { bg: "#1A0D0D", color: "#F85149" },
  PHISHING: { bg: "#1A0D1A", color: "#BC8CFF" },
  THREAT: { bg: "#3D0000", color: "#F85149" },
};

function SparklineChart({ data }: { data: TrafficPoint[] }) {
  const W = 300, H = 100;
  if (data.length < 2) {
    return (
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} style={{ display: "block" }}>
        <line x1="0" y1={H - 4} x2={W} y2={H - 4} stroke="#21262D" strokeWidth="1.5" />
        <text x={W / 2} y={H / 2} textAnchor="middle" fill="#6E7681" fontSize="10">
          Collecting traffic data…
        </text>
      </svg>
    );
  }
  const upMax = Math.max(0.001, ...data.map(d => d.up));
  const downMax = Math.max(0.001, ...data.map(d => d.down));
  const toPoints = (key: "up" | "down", max: number) =>
    data.map((d, i) => `${(i / (data.length - 1)) * W},${H - (d[key] / max) * (H - 8) - 4}`).join(" ");
  const toArea = (key: "up" | "down", max: number) => {
    const pts = data.map((d, i) => `${(i / (data.length - 1)) * W},${H - (d[key] / max) * (H - 8) - 4}`);
    return `M${pts[0]} L${pts.join(" L")} L${W},${H} L0,${H} Z`;
  };
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} style={{ display: "block" }}>
      <path d={toArea("down", downMax)} fill="#3FB950" fillOpacity={0.12} />
      <path d={toArea("up", upMax)} fill="#58A6FF" fillOpacity={0.12} />
      <polyline points={toPoints("down", downMax)} fill="none" stroke="#3FB950" strokeWidth="1.5" strokeLinejoin="round" />
      <polyline points={toPoints("up", upMax)} fill="none" stroke="#58A6FF" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

function DonutChart({ data }: { data: { name: string; value: number; color: string }[] }) {
  const cx = 70, cy = 70, r = 50, ir = 32;
  const total = data.reduce((s, d) => s + d.value, 0);
  if (total === 0) {
    return (
      <svg viewBox="0 0 140 140" width="100%" height={140} style={{ display: "block" }}>
        <circle cx={cx} cy={cy} r={(r + ir) / 2} stroke="#21262D" strokeWidth={r - ir} fill="none" />
        <text x={cx} y={cy - 6} textAnchor="middle" fill="#8B949E" fontSize="10">TOTAL</text>
        <text x={cx} y={cy + 10} textAnchor="middle" fill="#E6EDF3" fontSize="14" fontWeight="700" fontFamily="JetBrains Mono, monospace">0</text>
      </svg>
    );
  }
  data = data.filter((d) => d.value > 0);
  const gap = 3;
  let angle = -90;
  const arcs = data.map(d => {
    const sweep = Math.max(0.5, (d.value / total) * 360 - (data.length > 1 ? gap : 0));
    const start = angle + gap / 2;
    const end = start + sweep;
    angle += (d.value / total) * 360;
    const toXY = (deg: number, rad: number) => ({
      x: cx + rad * Math.cos((deg * Math.PI) / 180),
      y: cy + rad * Math.sin((deg * Math.PI) / 180),
    });
    const s1 = toXY(start, r), e1 = toXY(end, r);
    const s2 = toXY(end, ir), e2 = toXY(start, ir);
    const large = sweep > 180 ? 1 : 0;
    if (data.length === 1) {
      return { ...d, path: `M${cx - r},${cy} a${r},${r} 0 1,0 ${2 * r},0 a${r},${r} 0 1,0 ${-2 * r},0 M${cx - ir},${cy} a${ir},${ir} 0 1,1 ${2 * ir},0 a${ir},${ir} 0 1,1 ${-2 * ir},0` };
    }
    return {
      ...d,
      path: `M${s1.x},${s1.y} A${r},${r} 0 ${large} 1 ${e1.x},${e1.y} L${s2.x},${s2.y} A${ir},${ir} 0 ${large} 0 ${e2.x},${e2.y} Z`,
    };
  });
  return (
    <svg viewBox="0 0 140 140" width="100%" height={140} style={{ display: "block" }}>
      {arcs.map(a => <path key={a.name} d={a.path} fill={a.color} fillRule="evenodd" />)}
      <text x={cx} y={cy - 6} textAnchor="middle" fill="#8B949E" fontSize="10">TOTAL</text>
      <text x={cx} y={cy + 10} textAnchor="middle" fill="#E6EDF3" fontSize="14" fontWeight="700" fontFamily="JetBrains Mono, monospace">{fmtNum(total)}</text>
    </svg>
  );
}

export function Dashboard() {
  const { connected, metrics, traffic, modules, summary, quick, dnsLog, refresh } = useService();
  const moduleStatus = (route: string) =>
    (connected ? modules.find((m) => m.route === route)?.status : undefined) ?? "Stopped";
  const runningCount = SERVICES.filter((s) => moduleStatus(s.route) === "Active").length;
  const [liveLog, setLiveLog] = useState(true);
  const [frozenLog, setFrozenLog] = useState<DnsEntry[]>([]);
  const [threatDomain, setThreatDomain] = useState<string | null>(null);
  const [killConfirm, setKillConfirm] = useState(false);
  const [optimistic, setOptimistic] = useState<Partial<QuickState>>({});
  const toggles: QuickState = { adblock: false, phishing: false, social: false, focus: false, killswitch: false, autoupdate: false, ...quick, ...optimistic };
  const logRows = liveLog ? dnsLog : frozenLog;
  const donut = donutData(summary?.categories);
  const donutTotal = donut.reduce((s, d) => s + d.value, 0);

  const setToggle = async (key: keyof QuickState, value: boolean) => {
    setOptimistic((o) => ({ ...o, [key]: value }));
    await run(() => post(`/quick/${key}`, { enabled: value }));
    setOptimistic((o) => {
      const n = { ...o };
      delete n[key];
      return n;
    });
    refresh();
  };

  const toggle = (key: keyof QuickState) => {
    if (key === "killswitch" && !toggles.killswitch) {
      setKillConfirm(true);
      return;
    }
    setToggle(key, !toggles[key]);
  };

  const restartModule = async (route: string) => {
    const name = route === ":8000" ? "gateway" : route.slice(1);
    await run(() => post(`/modules/${name}/restart`));
    refresh();
  };

  const uploadSpeed = metrics ? fmtMBs(metrics.up_bps) : "—";
  const downloadSpeed = metrics ? fmtMBs(metrics.down_bps) : "—";
  const serviceUptime = metrics ? fmtUptime(metrics.service_uptime_s) : "—";

  return (
    <div className="space-y-4">
      {/* Stats row */}
      <div className="grid grid-cols-4 gap-4">
        {[
          {
            icon: Shield, label: "Blocked Today", value: fmtNum(summary?.blocked_today),
            trend: summary?.blocked_trend != null ? `${trendText(summary.blocked_trend)} vs yesterday` : `${fmtNum(summary?.queries_today ?? 0)} queries`,
            trendColor: "#3FB950", iconColor: "#3FB950",
          },
          {
            icon: AlertTriangle, label: "Threats Detected", value: fmtNum(summary?.threats_today),
            trend: `${summary?.threats_last_hour ?? 0} in last hour`,
            trendColor: (summary?.threats_last_hour ?? 0) > 0 ? "#F85149" : "#D29922", iconColor: "#D29922",
          },
          {
            icon: XCircle, label: "Phishing Blocked", value: fmtNum(summary?.phishing_week),
            trend: summary?.phishing_trend != null ? `${trendText(summary.phishing_trend)} this week` : "last 7 days",
            trendColor: "#3FB950", iconColor: "#BC8CFF",
          },
          {
            icon: Cpu,
            label: "System Uptime",
            value: metrics ? fmtUptime(metrics.system_uptime_s) : "—",
            trend: connected ? "Service online" : "Service offline",
            trendColor: connected ? "#3FB950" : "#F85149",
            iconColor: "#58A6FF",
          },
        ].map((stat, i) => (
          <div
            key={i}
            className="p-4 rounded-xl flex flex-col gap-2"
            style={{ background: "#161B22", border: "1px solid #30363D" }}
          >
            <div className="flex items-center justify-between">
              <stat.icon size={20} color={stat.iconColor} />
              <span style={{ color: stat.trendColor, fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}>
                {stat.trend}
              </span>
            </div>
            <p style={{ color: "#8B949E", fontSize: "12px" }}>{stat.label}</p>
            <p style={{ color: "#E6EDF3", fontSize: "40px", fontWeight: 700, fontFamily: "JetBrains Mono, monospace", lineHeight: 1 }}>
              {stat.value}
            </p>
          </div>
        ))}
      </div>

      {/* Main row */}
      <div className="flex gap-4">
        {/* Left: Services + DNS Log */}
        <div className="flex flex-col gap-4" style={{ flex: 2 }}>
          {/* Services */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <div className="flex items-center justify-between mb-4">
              <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
                Services
              </span>
              <span
                className="px-2 py-0.5 rounded-full text-xs"
                style={{
                  background: !connected ? "#3D0000" : runningCount === SERVICES.length ? "#0D1A0D" : "#3D2400",
                  color: !connected ? "#F85149" : runningCount === SERVICES.length ? "#3FB950" : "#D29922",
                  fontFamily: "JetBrains Mono, monospace",
                }}
              >
                {!connected
                  ? "● Offline"
                  : runningCount === SERVICES.length
                    ? "● All running"
                    : `● ${runningCount} of ${SERVICES.length} running`}
              </span>
            </div>
            <div className="space-y-1">
              {SERVICES.map((svc) => {
                const st = moduleStatus(svc.route);
                const c = MODULE_COLORS[st];
                return (
                  <div
                    key={svc.name}
                    className="flex items-center gap-3 py-2 px-2 rounded-lg hover:bg-[#21262D] transition-colors"
                  >
                    <div className="w-2 h-2 rounded-full" style={{ background: c, flexShrink: 0 }} />
                    <span className="flex-1" style={{ color: "#E6EDF3", fontSize: "13px" }}>{svc.name}</span>
                    <span style={{ color: c, fontSize: "11px" }}>{st}</span>
                    <span style={{ color: "#6E7681", fontSize: "12px", fontFamily: "JetBrains Mono, monospace", width: "64px", textAlign: "right" }}>
                      {svc.route}
                    </span>
                    <span style={{ color: "#8B949E", fontSize: "11px", width: "60px", textAlign: "right" }}>
                      {st === "Active" ? serviceUptime : "—"}
                    </span>
                    <button className="p-1 rounded hover:bg-[#2D333B]" title={`Restart ${svc.name}`} onClick={() => restartModule(svc.route)}>
                      <RotateCcw size={12} color="#6E7681" />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          {/* DNS Log */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <div className="flex items-center justify-between mb-4">
              <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
                Live DNS Log
              </span>
              <button
                onClick={() => { setFrozenLog(dnsLog); setLiveLog((p) => !p); }}
                className="flex items-center gap-2 px-3 py-1 rounded-lg text-xs transition-all"
                style={{
                  background: liveLog ? "#0D1A0D" : "#21262D",
                  color: liveLog ? "#3FB950" : "#8B949E",
                  border: `1px solid ${liveLog ? "#238636" : "#30363D"}`,
                  fontFamily: "JetBrains Mono, monospace",
                }}
              >
                {liveLog ? "● LIVE" : "⏸ PAUSED"}
              </button>
            </div>
            {/* Table header */}
            <div
              className="grid gap-3 px-3 py-2 rounded-lg mb-1"
              style={{ gridTemplateColumns: "20px 1fr 90px 70px 60px", background: "#0D1117" }}
            >
              {["", "DOMAIN", "TYPE", "TIME", ""].map((h, i) => (
                <span
                  key={i}
                  style={{ color: "#6E7681", fontSize: "11px", fontWeight: 600, fontFamily: "Inter, sans-serif", letterSpacing: "0.05em" }}
                >
                  {h}
                </span>
              ))}
            </div>
            <div className="overflow-y-auto" style={{ maxHeight: "260px", scrollbarWidth: "thin", scrollbarColor: "#30363D transparent" }}>
              {logRows.length === 0 && <Empty text={connected ? "Waiting for DNS queries…" : "SecureDeck Service offline"} />}
              {logRows.map((row, i) => {
                const isEven = i % 2 === 0;
                const type = badgeOf(row.status);
                const badgeStyle = BADGE_STYLES[type];
                return (
                  <div
                    key={`${row.time}-${row.domain}-${i}`}
                    title={row.source ? `${row.qtype} · ${row.source} · ${row.ms} ms` : `${row.qtype} · ${row.ms} ms`}
                    className="grid gap-3 px-3 items-center hover:bg-[#21262D] transition-colors rounded cursor-pointer"
                    style={{
                      gridTemplateColumns: "20px 1fr 90px 70px 60px",
                      height: "44px",
                      background: isEven ? "#161B22" : "#0D1117",
                    }}
                    onClick={() => (type === "PHISHING" || type === "THREAT" ? setThreatDomain(row.domain) : null)}
                  >
                    <div
                      className="w-2 h-2 rounded-full"
                      style={{ background: row.status === "ALLOWED" ? "#3FB950" : "#F85149" }}
                    />
                    <span
                      style={{
                        color: "#E6EDF3",
                        fontSize: "13px",
                        fontFamily: "JetBrains Mono, monospace",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {row.domain}
                    </span>
                    <span
                      className="text-xs px-2 py-0.5 rounded-full text-center"
                      style={{ background: badgeStyle.bg, color: badgeStyle.color, fontSize: "10px", fontFamily: "Inter, sans-serif", fontWeight: 600 }}
                    >
                      {type}
                    </span>
                    <span style={{ color: "#6E7681", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>
                      {row.time}
                    </span>
                    {row.status !== "ALLOWED" ? (
                      <button
                        onClick={(e) => { e.stopPropagation(); setThreatDomain(row.domain); }}
                        className="flex items-center gap-1 px-2 py-0.5 rounded text-xs hover:bg-[#2D333B] transition-colors"
                        style={{ color: "#58A6FF", fontSize: "11px" }}
                      >
                        <Eye size={10} />
                        view
                      </button>
                    ) : (
                      <span />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right: Traffic, Threats, Toggles */}
        <div className="flex flex-col gap-4" style={{ flex: 1, minWidth: 0 }}>
          {/* Traffic chart */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <div className="flex items-center justify-between mb-3">
              <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
                Traffic
              </span>
              <span style={{ color: "#6E7681", fontSize: "11px" }}>Last 60 min</span>
            </div>
            <SparklineChart data={traffic} />
            <div className="flex justify-between mt-2">
              <div>
                <p style={{ color: "#8B949E", fontSize: "11px" }}>↑ Upload</p>
                <p style={{ color: "#58A6FF", fontSize: "20px", fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
                  {uploadSpeed} MB/s
                </p>
              </div>
              <div className="text-right">
                <p style={{ color: "#8B949E", fontSize: "11px" }}>↓ Download</p>
                <p style={{ color: "#3FB950", fontSize: "20px", fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
                  {downloadSpeed} MB/s
                </p>
              </div>
            </div>
          </div>

          {/* Threat donut */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <div className="flex items-center justify-between mb-2">
              <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
                Blocked Today
              </span>
              <span
                className="px-2 py-0.5 rounded-full text-xs"
                style={{ background: "#0C2444", color: "#58A6FF", fontFamily: "JetBrains Mono, monospace" }}
                title="Domains blocked today, by category"
              >
                {fmtNum(donutTotal)}
              </span>
            </div>
            <DonutChart data={donut} />
            <div className="grid grid-cols-2 gap-x-2 gap-y-1 mt-1">
              {donut.map((item) => (
                <div key={item.name} className="flex items-center gap-1.5">
                  <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: item.color }} />
                  <span style={{ color: "#8B949E", fontSize: "11px" }}>{item.name}</span>
                  <span style={{ color: "#E6EDF3", fontSize: "11px", marginLeft: "auto", fontFamily: "JetBrains Mono, monospace" }}>
                    {pctText(item.value, donutTotal)}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Quick controls */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <div className="mb-3">
              <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
                Quick Controls
              </span>
            </div>
            <div className="space-y-3">
              {[
                { key: "adblock", label: "AdBlock", icon: Shield },
                { key: "phishing", label: "Phishing Detection", icon: XCircle },
                { key: "social", label: "Social Media Block", icon: X },
                { key: "focus", label: "Focus Mode", icon: Activity },
                { key: "killswitch", label: "Kill Switch", icon: AlertTriangle, danger: true },
                { key: "autoupdate", label: "Auto-update Lists", icon: RefreshCw },
              ].map((item) => (
                <div key={item.key} className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <item.icon size={14} color={item.danger ? "#F85149" : "#8B949E"} />
                    <span style={{ color: item.danger ? "#F85149" : "#E6EDF3", fontSize: "13px" }}>
                      {item.label}
                    </span>
                  </div>
                  <ToggleSwitch
                    checked={toggles[item.key as keyof QuickState]}
                    onChange={() => toggle(item.key as keyof QuickState)}
                    danger={item.danger}
                  />
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Threat Modal */}
      {threatDomain && <ThreatModal domain={threatDomain} onClose={() => setThreatDomain(null)} />}
      <KillSwitchConfirm
        open={killConfirm}
        onCancel={() => setKillConfirm(false)}
        onConfirm={() => { setKillConfirm(false); setToggle("killswitch", true); }}
      />
    </div>
  );
}

export function ToggleSwitch({ checked, onChange, danger }: { checked: boolean; onChange: () => void; danger?: boolean }) {
  const activeColor = danger ? "#DA3633" : "#238636";
  return (
    <button
      onClick={onChange}
      className="relative flex-shrink-0 rounded-full transition-all duration-200"
      style={{
        width: "44px",
        height: "24px",
        background: checked ? activeColor : "#21262D",
        border: `1px solid ${checked ? activeColor : "#484F58"}`,
      }}
    >
      <div
        className="absolute top-0.5 rounded-full transition-all duration-200"
        style={{
          width: "18px",
          height: "18px",
          background: "#fff",
          left: checked ? "22px" : "2px",
          boxShadow: "0 1px 3px rgba(0,0,0,0.3)",
        }}
      />
    </button>
  );
}
