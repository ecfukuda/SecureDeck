import { useState, useEffect } from "react";
import { Zap, Home, Wifi, Cpu, Lock, Plus, Edit2, AlertTriangle, Check, X, Trash2 } from "lucide-react";
import { ToggleSwitch } from "./Dashboard";
import { del, post, put, timeAgo } from "../lib/api";
import { useApi, useService } from "../lib/service";
import { INPUT, KillSwitchConfirm, Modal, run } from "./kit";

const PROFILES = [
  {
    id: "HOME",
    icon: Home,
    color: "#58A6FF",
    title: "Home",
    desc: "Daily use. Blocks ads and trackers. Social media and streaming allowed.",
    badges: [
      { label: "Ads ✕", color: "#3FB950" },
      { label: "Trackers ✕", color: "#3FB950" },
      { label: "Social ✓", color: "#6E7681" },
      { label: "P2P ✓", color: "#6E7681" },
    ],
  },
  {
    id: "PUBLIC",
    icon: Wifi,
    color: "#D29922",
    title: "Public",
    desc: "Restrictive mode for public networks. Blocks most traffic categories.",
    badges: [
      { label: "Ads ✕", color: "#3FB950" },
      { label: "Trackers ✕", color: "#3FB950" },
      { label: "Social ✕", color: "#F85149" },
      { label: "P2P ✕", color: "#F85149" },
    ],
  },
  {
    id: "FOCUS",
    icon: Cpu,
    color: "#58A6FF",
    title: "Focus",
    desc: "Work mode. Blocks all distractions. Integrates with Pomodoro timer.",
    badges: [
      { label: "Ads ✕", color: "#3FB950" },
      { label: "Trackers ✕", color: "#3FB950" },
      { label: "Social ✕", color: "#F85149" },
      { label: "Streaming ✕", color: "#F85149" },
    ],
  },
  {
    id: "LOCKDOWN",
    icon: Lock,
    color: "#F85149",
    title: "Lockdown",
    desc: "Maximum security. Only HTTPS allowed. All other traffic blocked.",
    badges: [
      { label: "HTTPS Only ✓", color: "#3FB950" },
      { label: "Everything ✕", color: "#F85149" },
    ],
  },
];

interface Rule {
  id: number;
  name: string;
  protocol: string;
  ports: string;
  direction: string;
  action: string;
  kind: string;
  priority: number;
  builtin: boolean;
  danger: boolean;
  enabled: boolean;
}

type RuleForm = { id?: number; name: string; protocol: string; ports: string; direction: string; action: string; priority: number; kind?: string };
const EMPTY_FORM: RuleForm = { name: "", protocol: "TCP", ports: "", direction: "OUT", action: "BLOCK", priority: 50 };

const displayAction = (r: Rule) =>
  r.kind === "log_dropped" ? "LOG" : r.kind === "force_dns" ? "FORCE" : r.action === "ALLOW" ? "ACCEPT" : "DROP";

export function Firewall() {
  const { status, quick, refresh, changeProfile } = useService();
  const rulesApi = useApi<{ profile: string; rules: Rule[]; admin: boolean; error: string | null; windows_rules: number; last_sync: number | null }>(
    "/firewall/rules", ["firewall", "quick"]);
  const profilesApi = useApi<{ active: string; comparison: Record<string, any>[] }>("/firewall/profiles", ["firewall"]);
  const [killConfirm, setKillConfirm] = useState(false);
  const [form, setForm] = useState<RuleForm | null>(null);
  const [busy, setBusy] = useState(false);
  const activeProfile = status?.profile ?? rulesApi.data?.profile ?? "HOME";
  const syncing = busy || !!status?.firewall.syncing;
  const rules = rulesApi.data?.rules ?? [];
  const killActive = quick?.killswitch ?? status?.kill_switch ?? false;
  const admin = rulesApi.data?.admin ?? status?.admin;

  // Ao trocar de perfil, recarrega as regras na hora (antes esperava o Firewall terminar de aplicar
  // e, por ~1 s, a lista mostrava os interruptores do perfil anterior)
  const rulesProfile = rulesApi.data?.profile;
  useEffect(() => {
    if (rulesProfile && rulesProfile !== activeProfile) rulesApi.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProfile, rulesProfile]);

  const reloadAll = () => {
    rulesApi.reload();
    profilesApi.reload();
    refresh();
  };

  const setActiveProfile = async (p: string) => {
    await run(() => changeProfile(p));
    reloadAll();
  };

  const toggleRule = async (id: number) => {
    const r = rules.find((x) => x.id === id);
    if (!r) return;
    rulesApi.setData((d) => d && { ...d, rules: d.rules.map((x) => (x.id === id ? { ...x, enabled: !x.enabled } : x)) });
    await run(() => post(`/firewall/rules/${id}/toggle`, { enabled: !r.enabled }));
    reloadAll();
  };

  const setKill = async (on: boolean) => {
    await run(() => post(on ? "/firewall/killswitch/enable" : "/firewall/killswitch/disable"));
    reloadAll();
  };

  const saveRule = async () => {
    if (!form) return;
    const body = { name: form.name, protocol: form.protocol, ports: form.ports || "*", direction: form.direction, action: form.action, priority: form.priority };
    const ok = form.id ? await run(() => put(`/firewall/rules/${form.id}`, body)) : await run(() => post("/firewall/rules", body));
    if (ok) {
      setForm(null);
      reloadAll();
    }
  };

  const deleteRule = async () => {
    if (!form?.id) return;
    if (await run(() => del(`/firewall/rules/${form.id}`))) {
      setForm(null);
      reloadAll();
    }
  };

  const resetRules = async () => {
    await run(() => post("/firewall/reset"));
    reloadAll();
  };

  const actionColor = (action: string) => {
    if (action === "ACCEPT") return "#3FB950";
    if (action === "DROP") return "#F85149";
    if (action === "LOG") return "#D29922";
    if (action === "FORCE") return "#BC8CFF";
    return "#8B949E";
  };
  const comparison = profilesApi.data?.comparison ?? [];
  const editingSpecial = !!form?.kind && form.kind !== "standard";

  return (
    <div className="space-y-4">
      {/* Kill switch header button */}
      <div className="flex justify-end items-center gap-3">
        <span style={{ color: rulesApi.data?.error ? "#F85149" : admin === false ? "#D29922" : "#6E7681", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>
          {syncing
            ? "Applying to Windows Firewall…"
            : rulesApi.data?.error
            ? `⚠ ${rulesApi.data.error}`
            : admin === false
              ? "⚠ Read-only — service needs administrator rights"
              : rulesApi.data?.last_sync
                ? `Windows Firewall: ${rulesApi.data.windows_rules} SecureDeck rules · synced ${timeAgo(rulesApi.data.last_sync)}`
                : ""}
        </span>
        <button
          onClick={() => killActive ? setKill(false) : setKillConfirm(true)}
          className="flex items-center gap-2 px-5 py-2.5 rounded-xl transition-all font-semibold"
          style={{
            background: killActive ? "#DA3633" : "transparent",
            border: `2px solid #F85149`,
            color: killActive ? "#fff" : "#F85149",
            fontSize: "14px",
          }}
        >
          <Zap size={16} />
          Kill Switch: {killActive ? "ON" : "OFF"}
        </button>
      </div>

      {/* Profile selector */}
      <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
        <div className="flex items-center gap-3 mb-4">
          <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
            Active Profile
          </span>
          <span
            className="px-2 py-0.5 rounded-full text-xs"
            style={{ background: "#1F2D4A", color: "#58A6FF", fontFamily: "JetBrains Mono, monospace" }}
          >
            {activeProfile}
          </span>
        </div>
        <div className="grid grid-cols-4 gap-3">
          {PROFILES.map((p) => {
            const Icon = p.icon;
            const active = activeProfile === p.id;
            return (
              <button
                key={p.id}
                onClick={() => setActiveProfile(p.id)}
                disabled={busy}
                className="relative flex flex-col p-4 rounded-xl text-left transition-all disabled:opacity-70"
                style={{
                  background: active ? (p.id === "LOCKDOWN" ? "#1A0505" : "#0C1A2E") : "#0D1117",
                  border: active ? `2px solid ${p.color}` : "1px solid #30363D",
                  boxShadow: active ? `0 0 0 1px ${p.color}30` : "none",
                }}
              >
                {active && (
                  <span
                    className="absolute top-2 right-2 text-xs px-1.5 py-0.5 rounded-full"
                    style={{ background: "#0D1A0D", color: "#3FB950", fontSize: "9px", fontFamily: "Inter, sans-serif", fontWeight: 700 }}
                  >
                    ● Active
                  </span>
                )}
                <Icon size={28} color={p.color} className="mb-2" />
                <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "15px", fontWeight: 600 }}>
                  {p.title}
                </span>
                <p style={{ color: "#8B949E", fontSize: "12px", marginTop: "4px", lineHeight: 1.5 }}>
                  {p.desc}
                </p>
                <div className="flex flex-wrap gap-1 mt-3">
                  {p.badges.map((b, i) => (
                    <span
                      key={i}
                      className="text-xs px-1.5 py-0.5 rounded"
                      style={{
                        background: b.color + "22",
                        color: b.color,
                        fontSize: "10px",
                        fontFamily: "Inter, sans-serif",
                        fontWeight: 600,
                      }}
                    >
                      {b.label}
                    </span>
                  ))}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Two columns */}
      <div className="flex gap-4">
        {/* Firewall rules */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D", flex: 2 }}>
          <div className="flex items-center justify-between mb-4">
            <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
              Firewall Rules — {activeProfile} profile
            </span>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setForm({ ...EMPTY_FORM })}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs transition-all hover:opacity-90"
                style={{ background: "#1F6FEB", color: "#fff", fontWeight: 600 }}
              >
                <Plus size={12} /> Add rule
              </button>
              <button onClick={resetRules} className="text-xs hover:underline" style={{ color: "#6E7681" }}>
                Reset to default
              </button>
            </div>
          </div>

          {/* Table header */}
          <div
            className="grid px-3 py-2 rounded-lg mb-1 text-xs"
            style={{
              gridTemplateColumns: "56px 1fr 70px 110px 55px 65px 55px 35px",
              background: "#0D1117",
              color: "#6E7681",
              letterSpacing: "0.05em",
            }}
          >
            {["", "RULE NAME", "PROTOCOL", "PORT", "DIR", "ACTION", "PRIO", ""].map((h, i) => (
              <span key={i} style={{ fontFamily: "Inter, sans-serif", fontWeight: 600, fontSize: "10px" }}>{h}</span>
            ))}
          </div>

          <div className="space-y-0.5">
            {rules.map((rule) => (
              <div
                key={rule.id}
                title={rule.kind === "force_dns" ? "Blocks DNS (53) and DoT (853) to anything except SecureDeck — applied only while Windows DNS points to SecureDeck"
                  : rule.kind === "https_only" ? "Blocks every outbound port except 443 (HTTPS/QUIC) and DHCP; blocks new inbound connections"
                  : rule.kind === "log_dropped" ? "Windows Firewall logs dropped packets to %windir%\\system32\\LogFiles\\Firewall\\pfirewall.log" : undefined}
                className="grid px-3 items-center rounded-lg hover:bg-[#21262D] transition-colors"
                style={{
                  gridTemplateColumns: "56px 1fr 70px 110px 55px 65px 55px 35px",
                  height: "44px",
                }}
              >
                <ToggleSwitch checked={rule.enabled} onChange={() => toggleRule(rule.id)} />
                <span
                  style={{
                    color: rule.danger ? "#F85149" : "#E6EDF3",
                    fontSize: "13px",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {rule.name}
                </span>
                <span style={{ color: "#8B949E", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>{rule.protocol}</span>
                <span className="truncate pr-2" title={rule.ports} style={{ color: "#8B949E", fontSize: "12px", fontFamily: "JetBrains Mono, monospace" }}>{rule.ports}</span>
                <span style={{ color: "#6E7681", fontSize: "11px" }}>{rule.direction}</span>
                <span
                  className="text-xs px-2 py-0.5 rounded text-center"
                  style={{
                    background: actionColor(displayAction(rule)) + "22",
                    color: actionColor(displayAction(rule)),
                    fontFamily: "JetBrains Mono, monospace",
                    fontWeight: 700,
                  }}
                >
                  {displayAction(rule)}
                </span>
                <span style={{ color: "#6E7681", fontSize: "12px", fontFamily: "JetBrains Mono, monospace", textAlign: "right" }}>
                  {rule.priority}
                </span>
                <button
                  className="p-1 rounded hover:bg-[#2D333B] transition-colors"
                  title="Edit rule"
                  onClick={() => setForm({ id: rule.id, name: rule.name, protocol: rule.protocol, ports: rule.ports, direction: rule.direction, action: rule.action, priority: rule.priority, kind: rule.kind })}
                >
                  <Edit2 size={12} color="#6E7681" />
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Profile comparison */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D", flex: 1 }}>
          <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "12px" }}>
            Rule Comparison by Profile
          </h3>
          {/* Table */}
          <div className="text-xs">
            <div className="grid mb-2" style={{ gridTemplateColumns: "1fr repeat(4, 50px)" }}>
              <span style={{ color: "#6E7681" }}>Rule</span>
              {[["HOME", "HOME"], ["PUB", "PUBLIC"], ["FOCUS", "FOCUS"], ["LOCK", "LOCKDOWN"]].map(([p, full]) => (
                <span key={p} className="text-center" style={{ color: full === activeProfile ? "#58A6FF" : "#6E7681", fontSize: "10px" }}>
                  {p}
                </span>
              ))}
            </div>
            {comparison.map((row, i) => (
              <div
                key={i}
                className="grid py-2 border-t"
                style={{ gridTemplateColumns: "1fr repeat(4, 50px)", borderColor: "#21262D" }}
              >
                <span style={{ color: "#E6EDF3", fontSize: "12px" }}>{row.rule}</span>
                {[row.HOME, row.PUBLIC, row.FOCUS, row.LOCKDOWN].map((v, j) => (
                  <div key={j} className="flex justify-center items-center">
                    {v ? (
                      <Check size={12} color="#3FB950" />
                    ) : (
                      <X size={12} color="#F85149" />
                    )}
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Kill Switch card */}
      <div
        className="flex items-center justify-between p-5 rounded-xl"
        style={{ background: "#1A0505", border: "2px solid #F85149" }}
      >
        <div className="flex items-center gap-4">
          <Zap size={48} color="#F85149" className="flex-shrink-0" />
          <div>
            <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#F85149", fontSize: "18px", fontWeight: 700 }}>
              Kill Switch — Emergency Network Block
            </h3>
            <p style={{ color: "#8B949E", fontSize: "14px", marginTop: "4px", maxWidth: "500px", fontFamily: "Inter, sans-serif", lineHeight: 1.6 }}>
              {killActive
                ? "ACTIVE — all network traffic from this computer is blocked. The SecureDeck interface keeps working (loopback)."
                : "Immediately blocks ALL network traffic from this computer. Use only in emergencies."}
            </p>
          </div>
        </div>
        <div className="text-right flex-shrink-0">
          <button
            onClick={() => (killActive ? setKill(false) : setKillConfirm(true))}
            className="flex items-center gap-2 px-8 py-3 rounded-xl font-bold transition-all hover:opacity-90"
            style={{ background: killActive ? "#238636" : "#DA3633", color: "#fff", fontSize: "14px" }}
          >
            <AlertTriangle size={16} />
            {killActive ? "DEACTIVATE KILL SWITCH" : "ACTIVATE KILL SWITCH"}
          </button>
          <p className="mt-2 text-xs" style={{ color: "#D29922" }}>
            ⚠ This will disconnect your computer immediately
          </p>
        </div>
      </div>

      {/* Kill switch confirmation */}
      <KillSwitchConfirm
        open={killConfirm}
        onCancel={() => setKillConfirm(false)}
        onConfirm={() => { setKillConfirm(false); setKill(true); }}
      />

      {/* Add / edit rule */}
      <Modal open={!!form} onClose={() => setForm(null)}>
        {form && (
          <>
            <h3 className="mb-4" style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
              {form.id ? "Edit firewall rule" : "Add firewall rule"}
            </h3>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Rule name" full>
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg outline-none" style={INPUT} placeholder="Block Telnet" />
              </Field>
              {!editingSpecial && (
                <>
                  <Field label="Protocol">
                    <Select value={form.protocol} onChange={(v) => setForm({ ...form, protocol: v, ports: v === "ANY" ? "*" : form.ports })}
                      options={[["TCP", "TCP"], ["UDP", "UDP"], ["TCP/UDP", "TCP/UDP"], ["ANY", "Any"]]} />
                  </Field>
                  <Field label="Ports (e.g. 23, 8000-8080 or *)">
                    <input value={form.ports} disabled={form.protocol === "ANY"} onChange={(e) => setForm({ ...form, ports: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg outline-none disabled:opacity-50" style={INPUT} placeholder="*" />
                  </Field>
                  <Field label="Direction">
                    <Select value={form.direction} onChange={(v) => setForm({ ...form, direction: v })}
                      options={[["OUT", "Outbound"], ["IN", "Inbound"], ["BOTH", "Both"]]} />
                  </Field>
                  <Field label="Action">
                    <Select value={form.action} onChange={(v) => setForm({ ...form, action: v })}
                      options={[["BLOCK", "Block (DROP)"], ["ALLOW", "Allow (ACCEPT)"]]} />
                  </Field>
                </>
              )}
              <Field label="Priority (display order)">
                <input type="number" value={form.priority} onChange={(e) => setForm({ ...form, priority: +e.target.value })}
                  className="w-full px-3 py-2 rounded-lg outline-none" style={INPUT} />
              </Field>
            </div>
            <p className="mt-3" style={{ color: "#6E7681", fontSize: "11px", lineHeight: 1.5 }}>
              Rules are created in the Windows Defender Firewall group "SecureDeck". In Windows, block rules always take precedence over allow rules.
              {form.id ? "" : ` The new rule starts enabled in the ${activeProfile} profile.`}
            </p>
            <div className="flex gap-3 mt-5">
              <button onClick={saveRule} className="px-5 py-2 rounded-lg font-semibold hover:opacity-90" style={{ background: "#1F6FEB", color: "#fff", fontSize: "14px" }}>
                {form.id ? "Save rule" : "Add rule"}
              </button>
              <button onClick={() => setForm(null)} className="px-5 py-2 rounded-lg" style={{ background: "#21262D", color: "#8B949E", border: "1px solid #30363D", fontSize: "14px" }}>
                Cancel
              </button>
              {form.id && !rules.find((r) => r.id === form.id)?.builtin && (
                <button onClick={deleteRule} className="ml-auto flex items-center gap-1.5 px-4 py-2 rounded-lg" style={{ color: "#F85149", border: "1px solid #F8514955", fontSize: "13px" }}>
                  <Trash2 size={13} /> Delete
                </button>
              )}
            </div>
          </>
        )}
      </Modal>
    </div>
  );
}

function Field({ label, children, full }: { label: string; children: React.ReactNode; full?: boolean }) {
  return (
    <div className={full ? "col-span-2" : ""}>
      <p style={{ color: "#8B949E", fontSize: "12px", marginBottom: "6px" }}>{label}</p>
      {children}
    </div>
  );
}

function Select({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} className="w-full px-3 py-2 rounded-lg text-sm outline-none"
      style={{ background: "#21262D", border: "1px solid #30363D", color: "#E6EDF3" }}>
      {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
}
