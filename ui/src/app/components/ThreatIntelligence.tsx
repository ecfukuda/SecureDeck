import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Database, Cpu, Eye, Shield, Activity, Search, X, CheckCircle } from "lucide-react";
import { ThreatModal } from "./ThreatModal";
import { motion } from "motion/react";
import { fmtNum, post, timeAgo } from "../lib/api";
import { useApi, useService } from "../lib/service";
import { Empty, run, toast } from "./kit";

const TYPE_STYLE: Record<string, { color: string; bg: string }> = {
  PHISHING: { color: "#BC8CFF", bg: "#1A0D1A" },
  MALWARE: { color: "#F85149", bg: "#1A0D0D" },
  SUSPICIOUS: { color: "#D29922", bg: "#1A1500" },
};

interface ThreatRow {
  id: number;
  time: string;
  date: string;
  type: string;
  domain: string;
  tags: string[];
  score: number;
  action: string;
  attempts: number;
  last_seen: number;
}

interface ThreatStats {
  phishing: number;
  malware: number;
  suspicious: number;
  blocked_last_hour: number;
  feeds_updated: number | null;
  brands: { name: string; attempts: number }[];
  methods: {
    reputation_domains: number;
    heuristic_rules: number;
    threshold: number;
    brand_patterns: number;
    enabled: boolean;
    feeds: { id: number; name: string; category: string; enabled: boolean; domains: number; updated: number | null; error: string | null }[];
  };
}

interface CheckResult {
  domain: string;
  score: number;
  verdict: "THREAT" | "SUSPICIOUS" | "SAFE";
  type: string | null;
  tags: string[];
  currently: string;
  decided_by: string | null;
  rdap: { registered?: string | null; age_days?: number | null; error?: string | null };
}

function HBarChart({ data }: { data: { name: string; attempts: number }[] }) {
  if (data.length === 0) return <Empty text="No brand impersonation detected yet" />;
  const max = Math.max(...data.map(d => d.attempts));
  const ROW_H = 22, LABEL_W = 82, GAP = 4;
  const H = data.length * (ROW_H + GAP);
  return (
    <svg viewBox={`0 0 300 ${H}`} width="100%" height={H} style={{ display: "block" }}>
      {data.map((d, i) => {
        const barW = ((d.attempts / max) * (300 - LABEL_W - 36));
        const y = i * (ROW_H + GAP);
        const opacity = 1 - i * 0.12;
        return (
          <g key={d.name}>
            <text x={LABEL_W - 4} y={y + ROW_H / 2 + 4} textAnchor="end" fill="#8B949E" fontSize="11">{d.name}</text>
            <rect x={LABEL_W} y={y + 3} width={barW} height={ROW_H - 6} rx="3" fill="#BC8CFF" fillOpacity={opacity} />
            <text x={LABEL_W + barW + 5} y={y + ROW_H / 2 + 4} fill="#8B949E" fontSize="11">{d.attempts}</text>
          </g>
        );
      })}
    </svg>
  );
}

export function ThreatIntelligence() {
  const { refresh } = useService();
  const [modal, setModal] = useState<number | null>(null);
  const [checkInput, setCheckInput] = useState("");
  const [checking, setChecking] = useState(false);
  const [checked, setChecked] = useState<CheckResult | null>(null);
  const [filterType, setFilterType] = useState("All types");
  const [onlyLastHour, setOnlyLastHour] = useState(false);
  const [flash, setFlash] = useState(false);
  const cardRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const eventsApi = useApi<{ events: ThreatRow[] }>(
    filterType === "All types" ? "/threat/events?limit=500" : `/threat/events?type=${filterType}&limit=500`, ["threat"]);
  const statsApi = useApi<ThreatStats>("/threat/stats", ["threat"], 30000);
  const st = statsApi.data;
  const allEvents = eventsApi.data?.events ?? [];
  const filtered = onlyLastHour
    ? allEvents.filter((e) => e.action === "BLOCKED" && e.last_seen >= Date.now() / 1000 - 3600)
    : allEvents;

  // "View all" do aviso: mostra as ameaças bloqueadas na última hora (ou todas, se não houver nenhuma),
  // rola até a lista e destaca o quadro por um instante
  const viewAll = () => {
    setFilterType("All types");
    setOnlyLastHour((st?.blocked_last_hour ?? 0) > 0);
    listRef.current?.scrollTo({ top: 0, behavior: "smooth" });
    cardRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    setFlash(true);
    window.setTimeout(() => setFlash(false), 1200);
  };

  // Abrir esta tela marca os alertas como vistos (zera o sino)
  useEffect(() => {
    post("/threat/ack-all").then(refresh).catch(() => {});
  }, [refresh]);

  const handleCheck = async () => {
    if (!checkInput.trim()) return;
    setChecking(true);
    const r = await run(() => post<CheckResult>("/threat/check", { domain: checkInput.trim() }));
    setChecking(false);
    if (r) setChecked(r);
  };

  const blockChecked = async () => {
    if (!checked) return;
    if (await run(() => post("/adblock/custom", { domain: checked.domain, kind: "block" }))) {
      toast(`${checked.domain} blocked`, "info");
      setChecked({ ...checked, currently: "blocked" });
    }
  };

  const feedName = (cat: string) => st?.methods.feeds.find((f) => f.category === cat);
  const phishFeed = feedName("phishing");
  const malwareFeed = feedName("malware");
  const DETECTION_METHODS = [
    { icon: Database, name: "Reputation Lists", status: st?.methods.enabled ? "Active" : "Off",
      detail: `${fmtNum(st?.methods.reputation_domains ?? 0)} known malicious domains`, color: st?.methods.enabled ? "#3FB950" : "#6E7681" },
    { icon: Cpu, name: "Heuristic Analysis", status: st?.methods.enabled ? "Active" : "Off",
      detail: `${st?.methods.heuristic_rules ?? 0} rules · block at score ≥ ${st?.methods.threshold ?? 60}`, color: st?.methods.enabled ? "#3FB950" : "#6E7681" },
    { icon: Eye, name: "Homoglyph Detection", status: st?.methods.enabled ? "Active" : "Off",
      detail: `${st?.methods.brand_patterns ?? 0} brand patterns · Levenshtein`, color: st?.methods.enabled ? "#3FB950" : "#6E7681" },
    { icon: Shield, name: phishFeed?.name ?? "Phishing feed", status: phishFeed?.error ? "Error" : phishFeed?.enabled ? "Live" : "Off",
      detail: phishFeed ? `${fmtNum(phishFeed.domains)} domains · updated ${timeAgo(phishFeed.updated)}` : "not configured",
      color: phishFeed?.error ? "#F85149" : phishFeed?.enabled ? "#58A6FF" : "#6E7681" },
    { icon: Activity, name: malwareFeed?.name ?? "Malware feed", status: malwareFeed?.error ? "Error" : malwareFeed?.enabled ? "Live" : "Off",
      detail: malwareFeed ? `${fmtNum(malwareFeed.domains)} domains · updated ${timeAgo(malwareFeed.updated)}` : "not configured",
      color: malwareFeed?.error ? "#F85149" : malwareFeed?.enabled ? "#58A6FF" : "#6E7681" },
  ];
  const lastHour = st?.blocked_last_hour ?? 0;
  const verdictColor = checked?.verdict === "THREAT" ? "#F85149" : checked?.verdict === "SUSPICIOUS" ? "#D29922" : "#3FB950";

  return (
    <div className="space-y-4">
      {/* Alert banner */}
      <motion.div
        initial={{ opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex items-center gap-3 p-4 rounded-xl"
        style={lastHour > 0 ? { background: "#2D0A0A", border: "1px solid #F85149" } : { background: "#0D1A0D", border: "1px solid #238636" }}
      >
        <div className="relative flex-shrink-0">
          {lastHour > 0 ? <AlertTriangle size={24} color="#F85149" /> : <CheckCircle size={24} color="#3FB950" />}
          {lastHour > 0 && <span className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-[#F85149] animate-pulse" />}
        </div>
        <span style={{ color: lastHour > 0 ? "#F85149" : "#3FB950", fontSize: "14px", fontFamily: "Inter, sans-serif" }}>
          {lastHour > 0 ? (
            <><strong>{lastHour} active threat{lastHour > 1 ? "s" : ""}</strong> blocked in the last hour</>
          ) : (
            <><strong>No threats</strong> blocked in the last hour</>
          )}
        </span>
        <button
          className="ml-auto text-sm hover:underline"
          style={{ color: lastHour > 0 ? "#F85149" : "#3FB950" }}
          onClick={viewAll}
        >
          View all →
        </button>
      </motion.div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-4">
        {[
          { label: "Phishing Domains", value: fmtNum(st?.phishing), color: "#BC8CFF", icon: X },
          { label: "Malware Domains", value: fmtNum(st?.malware), color: "#F85149", icon: AlertTriangle },
          { label: "Suspicious Domains", value: fmtNum(st?.suspicious), color: "#D29922", icon: Eye },
          { label: "Threat Feed Updates", value: st?.feeds_updated ? timeAgo(st.feeds_updated) : "never", color: "#58A6FF", icon: Activity },
        ].map((s, i) => (
          <div key={i} className="p-4 rounded-xl" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <s.icon size={20} color={s.color} className="mb-2" />
            <p style={{ color: "#8B949E", fontSize: "12px" }}>{s.label}</p>
            <p style={{ color: s.color, fontSize: "32px", fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
              {s.value}
            </p>
          </div>
        ))}
      </div>

      <div className="flex gap-4">
        {/* Threat Timeline */}
        <div
          ref={cardRef}
          className="rounded-xl p-5 flex flex-col"
          style={{
            background: "#161B22", flex: 2, minWidth: 0, scrollMarginTop: "16px",
            border: `1px solid ${flash ? "#58A6FF" : "#30363D"}`,
            boxShadow: flash ? "0 0 0 3px #58A6FF33" : "none", transition: "border-color .3s, box-shadow .3s",
          }}
        >
          <div className="flex items-center justify-between mb-4 gap-3">
            <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
              Recent Threat Events
            </span>
            {onlyLastHour && (
              <button
                onClick={() => setOnlyLastHour(false)}
                className="px-2 py-1 rounded-full text-xs flex items-center gap-1"
                style={{ background: "#2D0A0A", border: "1px solid #F8514966", color: "#F85149" }}
                title="Show all events"
              >
                Blocked in the last hour <X size={12} />
              </button>
            )}
            <span className="ml-auto" style={{ color: "#6E7681", fontSize: "11px" }}>{filtered.length} event{filtered.length === 1 ? "" : "s"}</span>
            <select
              value={filterType}
              onChange={(e) => { setFilterType(e.target.value); setOnlyLastHour(false); }}
              className="px-3 py-1.5 rounded-lg text-xs outline-none"
              style={{ background: "#21262D", border: "1px solid #30363D", color: "#8B949E" }}
            >
              {["All types", "PHISHING", "MALWARE", "SUSPICIOUS"].map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </div>

          {/* A lista ocupa a altura disponível da janela (mínimo 400 px) e rola com o mouse depois disso */}
          <div
            ref={listRef}
            className="overflow-y-auto space-y-1 pr-1"
            style={{ height: "max(400px, calc(100vh - 420px))", scrollbarWidth: "thin", scrollbarColor: "#30363D transparent" }}
          >
            {filtered.length === 0 && <Empty text={onlyLastHour ? "No threats blocked in the last hour" : "No threats detected yet — SecureDeck is watching every DNS query"} />}
            {filtered.map((row, i) => {
              const t = { ...row, ...(TYPE_STYLE[row.type] ?? TYPE_STYLE.SUSPICIOUS), confidence: row.score };
              return (
              <div
                key={row.id}
                className="flex gap-4 p-4 rounded-xl hover:bg-[#21262D] transition-colors group cursor-pointer"
                style={{ background: t.bg, border: `1px solid ${t.color}30` }}
                onClick={() => setModal(row.id)}
              >
                {/* Timeline dot */}
                <div className="flex flex-col items-center flex-shrink-0">
                  <div className="w-3 h-3 rounded-full flex-shrink-0" style={{ background: t.color }} />
                  {i < filtered.length - 1 && (
                    <div className="w-px flex-1 mt-1" style={{ background: t.color, opacity: 0.3, minHeight: "20px" }} />
                  )}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-2">
                    <span style={{ color: "#6E7681", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }} title={t.date}>
                      [{t.time}]
                    </span>
                    <span
                      className="px-2 py-0.5 rounded-full text-xs"
                      style={{ background: t.color + "22", color: t.color, fontWeight: 700, fontFamily: "Inter, sans-serif" }}
                    >
                      {t.type}
                    </span>
                    {t.action !== "BLOCKED" && (
                      <span className="px-2 py-0.5 rounded-full text-xs" style={{ background: "#21262D", color: "#8B949E" }}>allowed</span>
                    )}
                    {t.attempts > 1 && (
                      <span style={{ color: "#6E7681", fontSize: "11px" }}>×{t.attempts}</span>
                    )}
                    <span
                      className="ml-auto px-2 py-0.5 rounded text-xs"
                      style={{ background: "#21262D", color: t.color, fontFamily: "JetBrains Mono, monospace" }}
                    >
                      {t.confidence}% confidence
                    </span>
                  </div>
                  <p
                    className="mb-2 truncate"
                    style={{ color: "#E6EDF3", fontSize: "14px", fontFamily: "JetBrains Mono, monospace" }}
                  >
                    {t.domain}
                  </p>
                  <div className="flex flex-wrap gap-1">
                    {t.tags.slice(0, 4).map((tag) => (
                      <span
                        key={tag}
                        className="px-2 py-0.5 rounded text-xs"
                        style={{ background: "#21262D", color: "#8B949E", fontFamily: "Inter, sans-serif" }}
                      >
                        {tag}
                      </span>
                    ))}
                    <button
                      className="ml-auto text-xs px-2 py-0.5 rounded opacity-0 group-hover:opacity-100 transition-opacity"
                      style={{ color: "#58A6FF", border: "1px solid #30363D" }}
                      onClick={(e) => { e.stopPropagation(); setModal(row.id); }}
                    >
                      View details
                    </button>
                  </div>
                </div>
              </div>
              );
            })}
          </div>
        </div>

        {/* Right column */}
        <div className="flex flex-col gap-4" style={{ flex: 1 }}>
          {/* Detection Methods */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "12px" }}>
              Detection Methods
            </h3>
            <div className="space-y-3">
              {DETECTION_METHODS.map((m, i) => (
                <div key={i} className="flex items-center gap-3">
                  <m.icon size={16} color={m.color} className="flex-shrink-0" />
                  <div className="flex-1 min-w-0">
                    <p style={{ color: "#E6EDF3", fontSize: "13px" }}>{m.name}</p>
                    <p style={{ color: "#6E7681", fontSize: "11px" }}>{m.detail}</p>
                  </div>
                  <span
                    className="text-xs px-2 py-0.5 rounded-full flex-shrink-0"
                    style={{ background: m.color + "22", color: m.color, fontFamily: "JetBrains Mono, monospace" }}
                  >
                    {m.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Top Blocked Brands */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "12px" }}>
              Top Blocked Brands
            </h3>
            <HBarChart data={(st?.brands ?? []).map((b) => ({ name: b.name.charAt(0).toUpperCase() + b.name.slice(1), attempts: b.attempts }))} />
          </div>

          {/* Manual Domain Check */}
          <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "12px" }}>
              Manual Domain Check
            </h3>
            <div className="flex gap-2 mb-4">
              <input
                value={checkInput}
                onChange={(e) => { setCheckInput(e.target.value); setChecked(null); }}
                onKeyDown={(e) => e.key === "Enter" && handleCheck()}
                placeholder="Check if a domain is safe..."
                className="flex-1 px-3 py-2 rounded-lg text-sm outline-none"
                style={{
                  background: "#21262D",
                  border: "1px solid #30363D",
                  color: "#E6EDF3",
                  fontFamily: "JetBrains Mono, monospace",
                  fontSize: "12px",
                }}
              />
              <button
                onClick={handleCheck}
                className="px-3 py-2 rounded-lg text-sm font-semibold transition-all hover:opacity-90"
                style={{ background: "#1F6FEB", color: "#fff" }}
              >
                <Search size={14} className={checking ? "animate-pulse" : ""} />
              </button>
            </div>

            {checked && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                className="p-4 rounded-xl"
                style={{ background: checked.verdict === "SAFE" ? "#0D1A0D" : checked.verdict === "SUSPICIOUS" ? "#1A1500" : "#2D0A0A", border: `1px solid ${verdictColor}` }}
              >
                <div className="flex items-center gap-2 mb-2">
                  {checked.verdict === "SAFE" ? <CheckCircle size={20} color={verdictColor} /> : <X size={20} color={verdictColor} />}
                  <span style={{ color: verdictColor, fontSize: "14px", fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
                    {checked.verdict === "THREAT" ? "THREAT DETECTED" : checked.verdict === "SUSPICIOUS" ? "SUSPICIOUS DOMAIN" : "NO THREAT FOUND"}
                  </span>
                </div>
                <div className="mb-2">
                  <span style={{ color: "#8B949E", fontSize: "11px" }}>Risk score:</span>
                  <div className="flex items-center gap-2 mt-1">
                    <div className="flex-1 rounded-full" style={{ height: "6px", background: "#21262D" }}>
                      <div style={{ width: `${Math.max(2, checked.score)}%`, height: "100%", background: verdictColor, borderRadius: "999px" }} />
                    </div>
                    <span style={{ color: verdictColor, fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>{(checked.score / 100).toFixed(2)}</span>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1 mb-2">
                  {checked.tags.map((t) => (
                    <span key={t} className="text-xs px-2 py-0.5 rounded-full" style={{ background: "#21262D", color: verdictColor }}>
                      {t}
                    </span>
                  ))}
                  {checked.rdap?.age_days != null && (
                    <span className="text-xs px-2 py-0.5 rounded-full" style={{ background: "#21262D", color: "#8B949E" }}>
                      registered {checked.rdap.registered} ({checked.rdap.age_days}d)
                    </span>
                  )}
                </div>
                <p style={{ color: "#8B949E", fontSize: "12px", marginBottom: "6px" }}>
                  Currently <strong style={{ color: checked.currently === "blocked" ? "#F85149" : "#3FB950" }}>{checked.currently}</strong>
                  {checked.decided_by ? ` · ${checked.decided_by}` : ""}
                </p>
                {checked.verdict !== "SAFE" && checked.currently !== "blocked" && (
                  <button onClick={blockChecked} className="text-xs px-3 py-1 rounded-lg font-semibold" style={{ background: "#DA3633", color: "#fff" }}>
                    ⚠ Block this domain now
                  </button>
                )}
                {checked.verdict !== "SAFE" && checked.currently === "blocked" && (
                  <p style={{ color: "#3FB950", fontSize: "12px" }}>✓ Already blocked by SecureDeck</p>
                )}
              </motion.div>
            )}
          </div>
        </div>
      </div>

      {modal != null && <ThreatModal threatId={modal} onClose={() => { setModal(null); eventsApi.reload(); statsApi.reload(); }} />}
    </div>
  );
}
