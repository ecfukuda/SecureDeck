import { useEffect, useState } from "react";
import { Database, Shield, Check, Layers, RefreshCw, Trash2, Plus, X } from "lucide-react";
import { ToggleSwitch } from "./Dashboard";
import { del, fmtNum, patch, post, put, timeAgo, trendText } from "../lib/api";
import { useApi, useService } from "../lib/service";
import { Empty, INPUT, Modal, run, toast } from "./kit";

interface ListRow {
  id: number;
  name: string;
  url: string;
  category: string;
  enabled: number;
  builtin: number;
  domains: number;
  updated: number | null;
  error: string | null;
}

interface DnsSettings {
  upstream: string;
  upstream_custom: string;
  doh: boolean;
  cache_size: number;
  cache_ttl: number;
  block_mode: "zero" | "nxdomain" | "custom";
  block_ip: string;
  log_queries: boolean;
  log_retention_days: number;
  system_dns_enabled: boolean;
}

const BLOCK_MODES: { key: DnsSettings["block_mode"]; label: string }[] = [
  { key: "zero", label: "Return 0.0.0.0" },
  { key: "nxdomain", label: "Return NXDOMAIN" },
  { key: "custom", label: "Custom IP" },
];
const RETENTION = [1, 3, 7, 14, 30];

export function DNSAdBlock() {
  const { status, summary, refresh } = useService();
  const listsApi = useApi<{ lists: ListRow[]; total: number; updating: boolean }>("/adblock/lists", [], 5000);
  const customApi = useApi<{ block: { domain: string; added: number }[]; allow: { domain: string; added: number }[] }>("/adblock/custom");
  const settingsApi = useApi<{ settings: DnsSettings; upstreams: Record<string, string>; force_doh: boolean; cache_entries: number }>("/dns/settings");
  const [blockInput, setBlockInput] = useState("");
  const [allowInput, setAllowInput] = useState("");
  const [dnsSettings, setDnsSettings] = useState<DnsSettings | null>(null);
  const [dirty, setDirty] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [newList, setNewList] = useState({ name: "", url: "", category: "ads" });

  useEffect(() => {
    if (settingsApi.data && !dirty) setDnsSettings(settingsApi.data.settings);
  }, [settingsApi.data, dirty]);

  // A proteção do DNS do Windows também muda fora deste formulário (botão "Enable" do aviso,
  // proteção automática que pausa/religa): recarrega a configuração quando o estado real muda.
  const systemApplied = status?.dns.system.applied;
  useEffect(() => {
    if (systemApplied !== undefined) settingsApi.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [systemApplied]);

  const lists = listsApi.data?.lists ?? [];
  const updating = listsApi.data?.updating || reloading;
  const blocked = customApi.data?.block ?? [];
  const whitelist = customApi.data?.allow ?? [];

  const editSetting = <K extends keyof DnsSettings>(k: K, v: DnsSettings[K]) => {
    setDnsSettings((p) => (p ? { ...p, [k]: v } : p));
    setDirty(true);
  };

  const addCustom = async (kind: "block" | "allow", value: string, clear: () => void) => {
    if (!value.trim()) return;
    if (await run(() => post("/adblock/custom", { domain: value.trim(), kind }))) {
      clear();
      customApi.reload();
    }
  };
  const removeCustom = async (domain: string, kind: "block" | "allow") => {
    await run(() => del(`/adblock/custom?domain=${encodeURIComponent(domain)}&kind=${kind}`));
    customApi.reload();
  };

  const toggleList = async (l: ListRow) => {
    listsApi.setData((d) => d && { ...d, lists: d.lists.map((x) => (x.id === l.id ? { ...x, enabled: l.enabled ? 0 : 1 } : x)) });
    await run(() => patch(`/adblock/lists/${l.id}`, { enabled: !l.enabled }));
    listsApi.reload();
    refresh();
  };
  const removeList = async (l: ListRow) => {
    await run(() => del(`/adblock/lists/${l.id}`));
    listsApi.reload();
    refresh();
  };
  const reloadAll = async () => {
    setReloading(true);
    const r = await run(() => post<{ updated: number; total: number }>("/adblock/lists/reload", { force: true }));
    setReloading(false);
    if (r) toast(`${r.updated} lists downloaded · ${fmtNum(r.total)} unique domains`, "info");
    listsApi.reload();
    refresh();
  };
  const addList = async () => {
    const r = await run(() => post("/adblock/lists", newList));
    if (r) {
      setAddOpen(false);
      setNewList({ name: "", url: "", category: "ads" });
      toast("Source added — downloading in background", "info");
      listsApi.reload();
    }
  };

  const save = async () => {
    if (!dnsSettings) return;
    const r = await run(() => put("/dns/settings", dnsSettings));
    if (r) {
      setDirty(false);
      settingsApi.reload();
      refresh();
      toast("DNS settings saved", "info");
    }
  };
  const reset = async () => {
    const r = await run(() => post("/dns/settings/reset"));
    if (r) {
      setDirty(false);
      settingsApi.reload();
    }
  };

  const sys = status?.dns.system;
  const totalDomains = listsApi.data?.total ?? status?.lists.total ?? 0;

  return (
    <div className="space-y-4">
      {/* Stats */}
      <div className="grid grid-cols-4 gap-4">
        {[
          { icon: Database, label: "Total in Blocklist", value: fmtNum(totalDomains), color: "#58A6FF" },
          {
            icon: Shield, label: "Blocked Today", value: fmtNum(summary?.blocked_today), color: "#3FB950",
            trend: summary?.blocked_trend != null ? `${trendText(summary.blocked_trend)} vs yesterday` : undefined,
          },
          { icon: Check, label: "Allowed Through", value: fmtNum(summary?.allowed_today), color: "#8B949E" },
          { icon: Layers, label: "Active Lists", value: String(lists.filter((l) => l.enabled).length), color: "#58A6FF" },
        ].map((s, i) => (
          <div key={i} className="p-4 rounded-xl" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <s.icon size={20} color={s.color} className="mb-2" />
            <p style={{ color: "#8B949E", fontSize: "12px" }}>{s.label}</p>
            <p style={{ color: "#E6EDF3", fontSize: "28px", fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
              {s.value}
            </p>
            {s.trend && <span style={{ color: "#3FB950", fontSize: "11px" }}>{s.trend}</span>}
          </div>
        ))}
      </div>

      {/* Blocklist Manager */}
      <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
        <div className="flex items-center justify-between mb-4">
          <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
            Active Blocklists
          </span>
          <button
            onClick={() => setAddOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs transition-all hover:opacity-90"
            style={{ background: "#1F6FEB", color: "#fff", fontWeight: 600 }}
          >
            <Plus size={12} /> Add source
          </button>
        </div>

        {/* Table header */}
        <div
          className="grid px-3 py-2 rounded-lg mb-1"
          style={{ gridTemplateColumns: "48px 1fr 90px 80px 80px 40px", background: "#0D1117" }}
        >
          {["", "NAME", "DOMAINS", "UPDATED", "STATUS", ""].map((h, i) => (
            <span key={i} style={{ color: "#6E7681", fontSize: "11px", fontWeight: 600, letterSpacing: "0.05em" }}>
              {h}
            </span>
          ))}
        </div>

        {lists.map((list) => (
          <div
            key={list.id}
            className="grid px-3 items-center rounded-lg hover:bg-[#21262D] transition-colors"
            style={{ gridTemplateColumns: "48px 1fr 90px 80px 80px 40px", height: "52px" }}
            title={list.error ? `Last error: ${list.error}` : list.url}
          >
            <ToggleSwitch checked={!!list.enabled} onChange={() => toggleList(list)} />
            <span className="truncate pr-2" style={{ color: "#E6EDF3", fontSize: "14px" }}>
              {list.name}
              <span style={{ color: "#6E7681", fontSize: "11px", marginLeft: "8px" }}>{list.category}</span>
            </span>
            <span style={{ color: "#8B949E", fontSize: "13px", fontFamily: "JetBrains Mono, monospace" }}>
              {list.domains ? fmtNum(list.domains) : "—"}
            </span>
            <span style={{ color: list.error ? "#F85149" : "#6E7681", fontSize: "12px" }}>
              {list.error ? "error" : timeAgo(list.updated)}
            </span>
            <span
              className="text-xs px-2 py-0.5 rounded-full inline-block text-center"
              style={{
                background: list.enabled ? "#0D1A0D" : "#21262D",
                color: list.enabled ? "#3FB950" : "#6E7681",
                fontSize: "10px",
                fontFamily: "Inter, sans-serif",
                fontWeight: 600,
              }}
            >
              {list.enabled ? "● Active" : "○ Inactive"}
            </span>
            <button onClick={() => removeList(list)} className="p-1 rounded hover:bg-[#2D333B] transition-colors" title="Remove source">
              <Trash2 size={13} color="#F85149" />
            </button>
          </div>
        ))}
        {lists.length === 0 && <Empty text="No blocklist sources" />}

        <div
          className="flex items-center justify-between mt-4 pt-4"
          style={{ borderTop: "1px solid #21262D" }}
        >
          <span style={{ color: "#8B949E", fontSize: "13px" }}>Total: {fmtNum(totalDomains)} unique domains</span>
          <button
            onClick={reloadAll}
            disabled={updating}
            className="px-4 py-2 rounded-lg text-sm font-semibold transition-all hover:opacity-90 disabled:opacity-60"
            style={{ background: "#1F6FEB", color: "#fff" }}
          >
            <RefreshCw size={12} className={`inline mr-1.5 ${updating ? "animate-spin" : ""}`} />
            {updating ? "Updating lists…" : "Consolidate & Reload DNS"}
          </button>
        </div>
      </div>

      {/* Custom lists */}
      <div className="grid grid-cols-2 gap-4">
        {(
          [
            { kind: "block", title: "Custom Blocked Domains", items: blocked, input: blockInput, setInput: setBlockInput,
              placeholder: "Enter domain... e.g. evil-site.com", btn: "Block", btnColor: "#DA3633", addColor: "#58A6FF", dot: "#F85149" },
            { kind: "allow", title: "Whitelist — Always Allow", items: whitelist, input: allowInput, setInput: setAllowInput,
              placeholder: "Enter domain to always allow...", btn: "Allow", btnColor: "#238636", addColor: "#3FB950", dot: "#3FB950" },
          ] as const
        ).map((box) => (
          <div key={box.kind} className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
            <div className="flex items-center justify-between mb-4">
              <span style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600 }}>
                {box.title}
              </span>
              <button
                onClick={() => document.getElementById(`input-${box.kind}`)?.focus()}
                className="text-xs px-2 py-1 rounded"
                style={{ color: box.addColor, border: "1px solid #30363D" }}
              >
                + Add
              </button>
            </div>
            <div className="flex gap-2 mb-3">
              <input
                id={`input-${box.kind}`}
                value={box.input}
                onChange={(e) => box.setInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && addCustom(box.kind, box.input, () => box.setInput(""))}
                placeholder={box.placeholder}
                className="flex-1 px-3 py-2 rounded-lg text-sm outline-none"
                style={INPUT}
              />
              <button
                onClick={() => addCustom(box.kind, box.input, () => box.setInput(""))}
                className="px-3 py-2 rounded-lg text-sm transition-all hover:opacity-90"
                style={{ background: box.btnColor, color: "#fff" }}
              >
                {box.btn}
              </button>
            </div>
            <div className="space-y-1 overflow-y-auto" style={{ maxHeight: "180px" }}>
              {box.items.length === 0 && <Empty text="Empty list" />}
              {box.items.map((item) => (
                <div key={item.domain} className="flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-[#21262D] group">
                  <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: box.dot }} />
                  <span className="flex-1 truncate" style={{ color: "#E6EDF3", fontSize: "13px", fontFamily: "JetBrains Mono, monospace" }}>
                    {item.domain}
                  </span>
                  <span style={{ color: "#6E7681", fontSize: "11px" }}>{timeAgo(item.added)}</span>
                  <button
                    onClick={() => removeCustom(item.domain, box.kind)}
                    className="opacity-0 group-hover:opacity-100 transition-opacity"
                  >
                    <X size={12} color="#F85149" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* DNS Settings */}
      <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
        <div className="flex items-center justify-between mb-4">
          <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
            DNS Configuration
          </h3>
          {sys && (
            <span
              className="px-2 py-0.5 rounded-full text-xs"
              style={{
                background: sys.applied ? "#0D1A0D" : "#3D2400",
                color: sys.applied ? "#3FB950" : "#D29922",
                fontFamily: "JetBrains Mono, monospace",
              }}
              title={sys.error ?? ""}
            >
              {sys.applied
                ? `● Windows DNS → 127.0.0.1 (${sys.protected_adapters.join(", ") || "no adapters"})`
                : "○ Windows DNS not using SecureDeck"}
            </span>
          )}
        </div>
        {!dnsSettings ? (
          <Empty text="Loading settings…" />
        ) : (
          <div className="grid grid-cols-2 gap-8">
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <p style={{ color: "#E6EDF3", fontSize: "14px" }}>Protect Windows DNS</p>
                  <p style={{ color: "#8B949E", fontSize: "12px" }}>Point all network adapters to SecureDeck</p>
                </div>
                <ToggleSwitch
                  checked={dnsSettings.system_dns_enabled}
                  onChange={() => editSetting("system_dns_enabled", !dnsSettings.system_dns_enabled)}
                />
              </div>
              <FormField label="Upstream DNS Server">
                <select
                  value={dnsSettings.upstream}
                  onChange={(e) => editSetting("upstream", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg text-sm outline-none"
                  style={{ background: "#21262D", border: "1px solid #30363D", color: "#E6EDF3" }}
                >
                  {Object.entries(settingsApi.data?.upstreams ?? {}).map(([k, label]) => (
                    <option key={k} value={k}>{label}</option>
                  ))}
                  <option value="custom">Custom</option>
                </select>
                {dnsSettings.upstream === "custom" && (
                  <input
                    value={dnsSettings.upstream_custom}
                    onChange={(e) => editSetting("upstream_custom", e.target.value)}
                    placeholder="IP (e.g. 9.9.9.9) or https://.../dns-query"
                    className="w-full mt-2 px-3 py-2 rounded-lg text-sm outline-none"
                    style={INPUT}
                  />
                )}
              </FormField>
              <div className="flex items-center justify-between">
                <div>
                  <p style={{ color: "#E6EDF3", fontSize: "14px" }}>DNS over HTTPS</p>
                  <p style={{ color: "#8B949E", fontSize: "12px" }}>
                    {settingsApi.data?.force_doh ? "Required by firewall rule \"Force DNS\"" : "Encrypted DNS queries"}
                  </p>
                </div>
                <ToggleSwitch
                  checked={dnsSettings.doh || !!settingsApi.data?.force_doh}
                  onChange={() => editSetting("doh", !dnsSettings.doh)}
                />
              </div>
              <FormField label={`DNS Cache Size: ${dnsSettings.cache_size.toLocaleString("en-US")} entries (${fmtNum(settingsApi.data?.cache_entries ?? 0)} in use)`}>
                <input
                  type="range"
                  min={0}
                  max={50000}
                  step={1000}
                  value={dnsSettings.cache_size}
                  onChange={(e) => editSetting("cache_size", +e.target.value)}
                  className="w-full accent-[#58A6FF]"
                  style={{ accentColor: "#58A6FF" }}
                />
              </FormField>
              <FormField label="Cache TTL (seconds)">
                <input
                  type="number"
                  min={5}
                  value={dnsSettings.cache_ttl}
                  onChange={(e) => editSetting("cache_ttl", +e.target.value)}
                  className="w-full px-3 py-2 rounded-lg text-sm outline-none"
                  style={{ background: "#21262D", border: "1px solid #30363D", color: "#E6EDF3", fontFamily: "JetBrains Mono, monospace" }}
                />
              </FormField>
            </div>

            <div className="space-y-4">
              <FormField label="Block mode">
                <div className="space-y-2">
                  {BLOCK_MODES.map((opt) => (
                    <label key={opt.key} className="flex items-center gap-2 cursor-pointer" onClick={() => editSetting("block_mode", opt.key)}>
                      <div
                        className="w-4 h-4 rounded-full border-2 flex items-center justify-center flex-shrink-0"
                        style={{
                          borderColor: dnsSettings.block_mode === opt.key ? "#58A6FF" : "#484F58",
                          background: dnsSettings.block_mode === opt.key ? "#58A6FF" : "transparent",
                        }}
                      >
                        {dnsSettings.block_mode === opt.key && <div className="w-1.5 h-1.5 rounded-full bg-white" />}
                      </div>
                      <span style={{ color: "#E6EDF3", fontSize: "14px" }}>{opt.label}</span>
                    </label>
                  ))}
                  {dnsSettings.block_mode === "custom" && (
                    <input
                      value={dnsSettings.block_ip}
                      onChange={(e) => editSetting("block_ip", e.target.value)}
                      placeholder="IPv4 to answer for blocked domains"
                      className="w-full px-3 py-2 rounded-lg text-sm outline-none"
                      style={INPUT}
                    />
                  )}
                </div>
              </FormField>
              <div className="flex items-center justify-between">
                <p style={{ color: "#E6EDF3", fontSize: "14px" }}>Log all queries</p>
                <ToggleSwitch
                  checked={dnsSettings.log_queries}
                  onChange={() => editSetting("log_queries", !dnsSettings.log_queries)}
                />
              </div>
              <FormField label="Log retention">
                <select
                  className="w-full px-3 py-2 rounded-lg text-sm outline-none"
                  style={{ background: "#21262D", border: "1px solid #30363D", color: "#E6EDF3" }}
                  value={dnsSettings.log_retention_days}
                  onChange={(e) => editSetting("log_retention_days", +e.target.value)}
                >
                  {RETENTION.map((o) => (
                    <option key={o} value={o}>{o} day{o > 1 ? "s" : ""}</option>
                  ))}
                </select>
              </FormField>
              <div>
                <p style={{ color: "#8B949E", fontSize: "12px" }}>Port</p>
                <div className="flex items-center gap-2 mt-1">
                  <input
                    value="53"
                    readOnly
                    className="w-24 px-3 py-2 rounded-lg text-sm"
                    style={{ background: "#21262D", border: "1px solid #30363D", color: "#6E7681", fontFamily: "JetBrains Mono, monospace" }}
                  />
                  <span style={{ color: "#D29922", fontSize: "12px" }}>⚠ Cannot change — system critical</span>
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="flex items-center gap-4 mt-6 pt-4" style={{ borderTop: "1px solid #21262D" }}>
          <button
            onClick={save}
            disabled={!dirty}
            className="px-6 py-2.5 rounded-lg font-semibold transition-all hover:opacity-90 disabled:opacity-50"
            style={{ background: "#1F6FEB", color: "#fff", fontSize: "14px" }}
          >
            Save Settings
          </button>
          <button onClick={reset} className="text-sm hover:underline" style={{ color: "#6E7681" }}>
            Reset to Defaults
          </button>
          {dirty && <span style={{ color: "#D29922", fontSize: "12px" }}>Unsaved changes</span>}
        </div>
      </div>

      {/* Add source modal */}
      <Modal open={addOpen} onClose={() => setAddOpen(false)}>
        <h3 className="mb-4" style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "16px", fontWeight: 600 }}>
          Add blocklist source
        </h3>
        <div className="space-y-3">
          <FormField label="Name">
            <input value={newList.name} onChange={(e) => setNewList({ ...newList, name: e.target.value })}
              className="w-full px-3 py-2 rounded-lg outline-none" style={INPUT} placeholder="My blocklist" />
          </FormField>
          <FormField label="URL (hosts, domains, wildcard or Adblock format)">
            <input value={newList.url} onChange={(e) => setNewList({ ...newList, url: e.target.value })}
              className="w-full px-3 py-2 rounded-lg outline-none" style={INPUT} placeholder="https://..." />
          </FormField>
          <FormField label="Category">
            <select value={newList.category} onChange={(e) => setNewList({ ...newList, category: e.target.value })}
              className="w-full px-3 py-2 rounded-lg text-sm outline-none" style={{ background: "#21262D", border: "1px solid #30363D", color: "#E6EDF3" }}>
              <option value="ads">Ads</option>
              <option value="trackers">Trackers</option>
              <option value="phishing">Phishing (threat feed)</option>
              <option value="malware">Malware (threat feed)</option>
            </select>
          </FormField>
        </div>
        <div className="flex gap-3 mt-5">
          <button onClick={addList} className="px-5 py-2 rounded-lg font-semibold hover:opacity-90" style={{ background: "#1F6FEB", color: "#fff", fontSize: "14px" }}>
            Add & download
          </button>
          <button onClick={() => setAddOpen(false)} className="px-5 py-2 rounded-lg" style={{ background: "#21262D", color: "#8B949E", border: "1px solid #30363D", fontSize: "14px" }}>
            Cancel
          </button>
        </div>
      </Modal>
    </div>
  );
}

function FormField({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p style={{ color: "#8B949E", fontSize: "12px", marginBottom: "6px" }}>{label}</p>
      {children}
    </div>
  );
}
