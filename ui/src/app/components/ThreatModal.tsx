import { useEffect, useState } from "react";
import { X, XCircle, CheckCircle, ShieldCheck } from "lucide-react";
import { motion } from "motion/react";
import { api, post } from "../lib/api";
import { run, toast } from "./kit";

interface ThreatModalProps {
  onClose: () => void;
  domain?: string;
  threatId?: number;
}

interface Detail {
  id: number | null;
  domain: string;
  type: string;
  category?: string | null;
  score: number;
  tags: string[];
  brand: string | null;
  sources: string[];
  analysis: { entropy: number; tld: string; subdomain_depth: number; suspicious_tld: boolean; registrable: string; tags: string[] };
  action: string;
  attempts: number;
  client?: string | null;
  time: string;
  date: string;
  first_seen_text: string;
  rdap: { registered?: string | null; age_days?: number | null; error?: string | null };
  block_mode: string;
}

const TYPE_LABEL: Record<string, string> = {
  PHISHING: "PHISHING",
  MALWARE: "MALWARE",
  SUSPICIOUS: "SUSPICIOUS DOMAIN",
  BLOCKED: "BLOCKED BY FILTER",
  ALLOWED: "ALLOWED",
};

export function ThreatModal({ onClose, domain, threatId }: ThreatModalProps) {
  const [d, setD] = useState<Detail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const path = threatId != null ? `/threat/${threatId}` : `/threat/lookup?domain=${encodeURIComponent(domain ?? "")}`;
    api<Detail>(path).then(setD).catch((e) => setError(e.message));
  }, [domain, threatId]);

  const isThreat = d && ["PHISHING", "MALWARE", "SUSPICIOUS"].includes(d.type);
  const blocked = d?.action === "BLOCKED";
  const color = !d ? "#F85149" : blocked ? (isThreat ? "#F85149" : "#D29922") : "#3FB950";
  const score = d ? d.score / 100 : 0;
  const confidence = !d ? "" : d.score >= 85 ? "HIGH CONFIDENCE" : d.score >= 60 ? "MEDIUM CONFIDENCE" : d.score >= 40 ? "LOW CONFIDENCE" : "NO HEURISTIC RISK";
  const blockMode = d?.block_mode === "nxdomain" ? "DNS blocked (NXDOMAIN)" : d?.block_mode === "custom" ? "DNS blocked (custom IP)" : "DNS blocked (0.0.0.0)";

  const keep = async () => {
    if (d?.id != null) await run(() => post(`/threat/${d.id}/ack`));
    onClose();
  };
  const whitelist = async (falsePositive = false) => {
    if (!d) return;
    const ok = d.id != null
      ? await run(() => post(`/threat/${d.id}/whitelist`, { false_positive: falsePositive }))
      : await run(() => post("/adblock/custom", { domain: d.domain, kind: "allow" }));
    if (ok) toast(`${d.domain} added to whitelist`, "info");
    onClose();
  };
  const block = async () => {
    if (!d) return;
    const ok = await run(() => post("/adblock/custom", { domain: d.domain, kind: "block" }));
    if (ok) toast(`${d.domain} added to blocklist`, "info");
    onClose();
  };

  const ageText = (() => {
    if (!d) return "";
    if (d.rdap?.age_days != null) return `${d.rdap.age_days} days (registered ${d.rdap.registered})`;
    if (d.rdap?.error) return `Unknown — ${d.rdap.error}`;
    return "Not checked";
  })();
  const ageWarn = d?.rdap?.age_days != null && d.rdap.age_days < 30;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: "rgba(0,0,0,0.75)", backdropFilter: "blur(4px)" }}
      onClick={onClose}
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.95, y: 20 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.95 }}
        transition={{ duration: 0.25, ease: "easeOut" }}
        className="relative rounded-2xl p-8 w-full max-w-2xl overflow-y-auto"
        style={{
          background: "#161B22",
          border: `1px solid ${color}`,
          boxShadow: `0 0 0 1px ${color}33, 0 20px 60px rgba(0,0,0,0.8)`,
          maxHeight: "90vh",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Close */}
        <button
          onClick={onClose}
          className="absolute top-4 right-4 p-1 rounded-lg hover:bg-[#21262D] transition-colors"
        >
          <X size={18} color="#8B949E" />
        </button>

        {!d && (
          <p style={{ color: error ? "#F85149" : "#8B949E", fontFamily: "JetBrains Mono, monospace", fontSize: "13px" }}>
            {error ?? "Loading analysis…"}
          </p>
        )}

        {d && (
          <>
            {/* Header */}
            <div className="flex items-start gap-3 mb-5">
              {blocked ? (
                <XCircle size={32} color={color} className="flex-shrink-0 mt-1" />
              ) : (
                <ShieldCheck size={32} color={color} className="flex-shrink-0 mt-1" />
              )}
              <div className="min-w-0">
                <span
                  className="text-xs tracking-widest uppercase"
                  style={{ color, fontFamily: "Inter, sans-serif", fontWeight: 700, letterSpacing: "0.1em" }}
                >
                  {isThreat ? (blocked ? "THREAT DETECTED" : "SUSPICIOUS — ALLOWED") : blocked ? "DOMAIN BLOCKED" : "DOMAIN ALLOWED"}
                </span>
                <h2
                  className="break-all"
                  style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "22px", fontWeight: 700, marginTop: "2px" }}
                >
                  {d.domain}
                </h2>
              </div>
            </div>

            {/* Risk score */}
            <div
              className="rounded-xl p-5 mb-5 text-center"
              style={{ background: blocked ? "#2D0A0A" : "#0D1A0D", border: `1px solid ${color}4D` }}
            >
              <p style={{ fontFamily: "JetBrains Mono, monospace", color, fontSize: "48px", fontWeight: 700, lineHeight: 1 }}>
                {score.toFixed(2)}
              </p>
              <p
                className="mt-1"
                style={{ color, fontSize: "12px", fontFamily: "Inter, sans-serif", fontWeight: 700, letterSpacing: "0.1em" }}
              >
                {TYPE_LABEL[d.type] ?? d.type}
                {d.category && !isThreat ? ` — ${d.category.toUpperCase()}` : ` — ${confidence}`}
              </p>
              <div className="mt-3 rounded-full overflow-hidden" style={{ height: "8px", background: "#21262D" }}>
                <div style={{ width: `${Math.max(2, d.score)}%`, height: "100%", background: color, borderRadius: "999px" }} />
              </div>
            </div>

            {/* Detail grid */}
            <div className="grid grid-cols-2 gap-4 mb-5">
              {/* Left */}
              <div>
                <p style={{ color: "#8B949E", fontSize: "12px", fontWeight: 600, marginBottom: "10px", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                  Domain Analysis
                </p>
                <div className="space-y-2">
                  {[
                    { label: "Queried domain", value: d.domain, mono: true },
                    { label: "Registration age (RDAP)", value: ageText, warn: ageWarn },
                    { label: "TLD", value: `.${d.analysis.tld} — ${d.analysis.suspicious_tld ? "suspicious" : "normal"}`, warn: d.analysis.suspicious_tld },
                    { label: "Entropy score", value: `${d.analysis.entropy} — ${d.analysis.entropy > 3.5 ? "elevated" : "normal"}`, amber: d.analysis.entropy > 3.5 },
                    { label: "Subdomain depth", value: `${d.analysis.subdomain_depth} level${d.analysis.subdomain_depth === 1 ? "" : "s"} — ${d.analysis.subdomain_depth >= 4 ? "deep" : "normal"}` },
                  ].map((item, i) => (
                    <div key={i}>
                      <span style={{ color: "#6E7681", fontSize: "11px" }}>{item.label}</span>
                      <p
                        className="break-all"
                        style={{
                          color: item.warn ? "#F85149" : item.amber ? "#D29922" : "#E6EDF3",
                          fontSize: "13px",
                          fontFamily: item.mono ? "JetBrains Mono, monospace" : "Inter, sans-serif",
                        }}
                      >
                        {item.value}
                      </p>
                    </div>
                  ))}
                </div>

                <p style={{ color: "#8B949E", fontSize: "12px", fontWeight: 600, marginTop: "16px", marginBottom: "8px", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                  Detection Triggers
                </p>
                <div className="flex flex-wrap gap-2">
                  {d.tags.length === 0 && (
                    <span style={{ color: "#6E7681", fontSize: "12px" }}>No heuristic triggers</span>
                  )}
                  {d.tags.map((tag, i) => {
                    const danger = /homoglyph|typosquatting|impersonation|subdomain:|URLhaus|Phishing Army|high entropy|new domain/i.test(tag);
                    return (
                      <span
                        key={i}
                        className="text-xs px-2 py-1 rounded-full"
                        style={{
                          background: danger ? "#3D0000" : "#3D2400",
                          color: danger ? "#F85149" : "#D29922",
                          fontFamily: "JetBrains Mono, monospace",
                          fontSize: "10px",
                        }}
                      >
                        {tag}
                      </span>
                    );
                  })}
                </div>
              </div>

              {/* Right */}
              <div>
                <p style={{ color: "#8B949E", fontSize: "12px", fontWeight: 600, marginBottom: "10px", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                  Action History
                </p>
                <div className="space-y-2">
                  {[
                    { label: "First seen", value: d.first_seen_text },
                    { label: "Last seen", value: `${d.date}, ${d.time}` },
                    { label: "Action taken", value: blocked ? blockMode : "Allowed (below block threshold)", green: blocked },
                    { label: "Block method", value: blocked ? "DNS Sinkhole — SecureDeck resolver" : "—" },
                    { label: "Client", value: d.client ? `${d.client}${["127.0.0.1", "::1"].includes(d.client) ? " (this computer)" : ""}` : "—", mono: true },
                    { label: "Times attempted", value: `${d.attempts} quer${d.attempts === 1 ? "y" : "ies"}` },
                  ].map((item, i) => (
                    <div key={i}>
                      <span style={{ color: "#6E7681", fontSize: "11px" }}>{item.label}</span>
                      <p
                        style={{
                          color: item.green ? "#3FB950" : "#E6EDF3",
                          fontSize: "13px",
                          fontFamily: item.mono ? "JetBrains Mono, monospace" : "Inter, sans-serif",
                        }}
                      >
                        {item.value}
                      </p>
                    </div>
                  ))}
                </div>

                <p style={{ color: "#8B949E", fontSize: "12px", fontWeight: 600, marginTop: "16px", marginBottom: "8px", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                  Intelligence Sources
                </p>
                <div className="space-y-2">
                  {d.sources.map((s, i) => {
                    const name = s.startsWith("feed:") ? s.slice(5) : s === "heuristic" ? "Heuristic engine" : s;
                    const label = s.startsWith("feed:") ? "Listed — known threat" : s === "heuristic" ? `Score ${score.toFixed(2)}` : "Matched";
                    const c = s.startsWith("feed:") ? "#F85149" : "#D29922";
                    return (
                      <div key={i} className="flex items-center gap-2">
                        <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: c }} />
                        <span style={{ color: "#E6EDF3", fontSize: "13px" }}>{name}:</span>
                        <span style={{ color: c, fontSize: "12px" }}>{label}</span>
                      </div>
                    );
                  })}
                  {!d.sources.includes("heuristic") && (
                    <div className="flex items-center gap-2">
                      <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: d.score >= 40 ? "#D29922" : "#3FB950" }} />
                      <span style={{ color: "#E6EDF3", fontSize: "13px" }}>Heuristic engine:</span>
                      <span style={{ color: d.score >= 40 ? "#D29922" : "#3FB950", fontSize: "12px" }}>Score {score.toFixed(2)}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Actions */}
            <div className="flex items-center gap-3 pt-4" style={{ borderTop: "1px solid #30363D" }}>
              {blocked ? (
                <button
                  onClick={keep}
                  className="px-6 py-2.5 rounded-lg transition-all hover:opacity-90"
                  style={{ background: "#238636", color: "#E6EDF3", fontSize: "14px", fontWeight: 600 }}
                >
                  <CheckCircle size={14} className="inline mr-2" />
                  Keep Blocked
                </button>
              ) : (
                <button
                  onClick={block}
                  className="px-6 py-2.5 rounded-lg transition-all hover:opacity-90"
                  style={{ background: "#DA3633", color: "#fff", fontSize: "14px", fontWeight: 600 }}
                >
                  Block Domain
                </button>
              )}
              {blocked && (
                <button
                  onClick={() => whitelist(false)}
                  className="px-6 py-2.5 rounded-lg transition-all"
                  style={{ background: "#21262D", color: "#8B949E", border: "1px solid #30363D", fontSize: "14px" }}
                >
                  Add to Whitelist
                </button>
              )}
              {isThreat && (
                <button onClick={() => whitelist(true)} className="ml-auto text-xs hover:underline" style={{ color: "#6E7681" }}>
                  Report False Positive
                </button>
              )}
            </div>
            <p className="mt-2 text-xs" style={{ color: "#6E7681", fontFamily: "Inter, sans-serif" }}>
              {blocked
                ? "This domain has been automatically blocked. No action required."
                : "This domain is currently allowed by SecureDeck."}
            </p>
          </>
        )}
      </motion.div>
    </div>
  );
}
