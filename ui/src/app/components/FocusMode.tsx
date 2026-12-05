import { useState, useEffect, useRef } from "react";
import { Play, Pause, RotateCcw, SkipForward, X, Plus, Square } from "lucide-react";
import { ToggleSwitch } from "./Dashboard";
import { motion } from "motion/react";
import { del, post, put } from "../lib/api";
import { useApi, useService, type FocusState } from "../lib/service";
import { run } from "./kit";

// minutos de foco na célula -> intensidade 0..4
const level = (mins: number) => (mins <= 0 ? 0 : mins < 15 ? 1 : mins < 45 ? 2 : mins < 90 ? 3 : 4);
const fmtDur = (secs: number) => {
  const h = Math.floor(secs / 3600);
  const m = Math.round((secs % 3600) / 60);
  return h ? `${h}h ${m}min` : `${m}min`;
};

const heatColor = (v: number) => {
  if (v === 0) return "#21262D";
  if (v === 1) return "#0C2444";
  if (v === 2) return "#1F4A8A";
  if (v === 3) return "#2D6FCA";
  return "#58A6FF";
};

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export function FocusMode() {
  const { focus } = useService();
  const [historyTab, setHistoryTab] = useState("Week");
  const domainsApi = useApi<{ domains: string[] }>("/focus/domains", ["focus"]);
  const statsApi = useApi<{ focus_seconds_today: number; completed_today: number; running_now: boolean; streak_days: number }>(
    "/focus/stats", ["focus"], 30000);
  const historyApi = useApi<{ rows: string[]; grid: number[][]; best_day: { day: string; sessions: number; minutes: number } | null }>(
    `/focus/history?period=${historyTab.toLowerCase()}`, ["focus"]);
  const [timerSettings, setTimerSettings] = useState<FocusState["settings"] | null>(null);
  const [task, setTask] = useState("");
  const [addDomain, setAddDomain] = useState("");
  const [, tick] = useState(0);
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const editing = useRef(false);

  useEffect(() => {
    if (focus && !editing.current) {
      setTimerSettings(focus.settings);
      setTask(focus.task);
    }
  }, [focus]);

  // contagem regressiva local a partir de ends_at (o serviço é a fonte da verdade)
  useEffect(() => {
    const t = setInterval(() => tick((n) => n + 1), 250);
    return () => clearInterval(t);
  }, []);

  const running = !!focus?.running;
  const phase = (focus?.display_phase ?? "FOCUS") as "FOCUS" | "SHORT BREAK" | "LONG BREAK";
  const total = focus?.total ?? 25 * 60;
  const timeLeft = focus
    ? running && focus.ends_at
      ? Math.max(0, Math.round(focus.ends_at - Date.now() / 1000))
      : focus.remaining
    : total;
  const session = focus?.session ?? 1;
  const perCycle = focus?.sessions_per_cycle ?? 4;
  const blockedList = domainsApi.data?.domains ?? [];

  const action = (a: string) => run(() => post(`/focus/${a}`));
  const updateSetting = (patch: Partial<FocusState["settings"]>) => {
    setTimerSettings((p) => (p ? { ...p, ...patch } : p));
    editing.current = true;
    if (saveTimer.current) clearTimeout(saveTimer.current);
    saveTimer.current = setTimeout(async () => {
      await run(() => put("/focus/settings", patch));
      editing.current = false;
    }, 350);
  };
  const saveTask = () => run(() => put("/focus/task", { task }));
  const addFocusDomain = async () => {
    if (!addDomain.trim()) return;
    if (await run(() => post("/focus/domains", { domain: addDomain.trim() }))) {
      setAddDomain("");
      domainsApi.reload();
    }
  };
  const removeFocusDomain = async (d: string) => {
    await run(() => del(`/focus/domains?domain=${encodeURIComponent(d)}`));
    domainsApi.reload();
  };
  const st = statsApi.data;
  const grid = historyApi.data?.grid ?? Array.from({ length: 8 }, () => Array(7).fill(0));
  const rows = historyApi.data?.rows ?? ["00h", "03h", "06h", "09h", "12h", "15h", "18h", "21h"];
  const best = historyApi.data?.best_day;
  const blocking = !!focus?.blocking;
  if (!timerSettings) {
    return <p style={{ color: "#6E7681", fontFamily: "JetBrains Mono, monospace", fontSize: "12px" }}>Connecting to Focus Service…</p>;
  }

  const minutes = Math.floor(timeLeft / 60).toString().padStart(2, "0");
  const seconds = (timeLeft % 60).toString().padStart(2, "0");
  const progress = timeLeft / total;
  const radius = 130;
  const circumference = 2 * Math.PI * radius;
  const strokeDash = circumference * (1 - progress);
  const progressColor = phase === "FOCUS" ? "#58A6FF" : "#3FB950";

  return (
    <div className="space-y-4">
      {/* Hero timer card */}
      <div
        className="p-8 rounded-xl"
        style={{ background: "#161B22", border: "1px solid #30363D", minHeight: "360px" }}
      >
        {/* Session dots */}
        <div className="flex flex-col items-center mb-6">
          <div className="flex items-center gap-2 mb-1">
            {Array.from({ length: perCycle }, (_, i) => (
              <div
                key={i}
                className="w-3 h-3 rounded-full transition-all"
                style={{
                  background: i < session - 1 ? "#58A6FF"
                    : i === session - 1 ? "#58A6FF"
                    : "#21262D",
                  boxShadow: i === session - 1 && running ? "0 0 8px #58A6FF" : "none",
                  animation: i === session - 1 && running ? "pulse 2s infinite" : "none",
                }}
              />
            ))}
          </div>
          <p style={{ color: "#8B949E", fontSize: "12px", fontFamily: "Inter, sans-serif" }}>
            Session {session} of {perCycle} ·{" "}
            {phase !== "FOCUS" ? "Break time" : session >= perCycle ? "Long break next" : session === perCycle - 1 ? "Long break after next" : `${perCycle - session} sessions until long break`}
          </p>
        </div>

        {/* Circular timer */}
        <div className="flex flex-col items-center">
          <div className="relative" style={{ width: "280px", height: "280px" }}>
            <svg width="280" height="280" style={{ transform: "rotate(-90deg)" }}>
              {/* Track */}
              <circle cx="140" cy="140" r={radius} stroke="#21262D" strokeWidth="10" fill="none" />
              {/* Progress */}
              <motion.circle
                cx="140"
                cy="140"
                r={radius}
                stroke={progressColor}
                strokeWidth="10"
                fill="none"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDash}
                animate={{ strokeDashoffset: strokeDash }}
                transition={{ duration: 0.5 }}
              />
            </svg>
            {/* Center text */}
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span
                style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "48px", fontWeight: 700, lineHeight: 1 }}
              >
                {minutes}:{seconds}
              </span>
              <span
                style={{ color: progressColor, fontSize: "13px", fontFamily: "Inter, sans-serif", fontWeight: 600, letterSpacing: "0.1em", marginTop: "4px" }}
              >
                {phase}
              </span>
            </div>
          </div>

          {/* Task */}
          <input
            value={task}
            placeholder="What are you working on?"
            onChange={(e) => setTask(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()}
            className="mt-4 px-4 py-2 rounded-lg text-center outline-none transition-all"
            style={{
              background: "transparent",
              border: "1px solid #30363D",
              color: "#E6EDF3",
              fontFamily: "JetBrains Mono, monospace",
              fontSize: "14px",
              width: "380px",
            }}
            onFocus={(e) => (e.target.style.borderColor = "#58A6FF")}
            onBlur={(e) => { e.target.style.borderColor = "#30363D"; saveTask(); }}
          />

          {/* Controls */}
          <div className="flex items-center gap-4 mt-5">
            <button
              onClick={() => action(running ? "pause" : "start")}
              className="flex items-center gap-2 px-8 py-3 rounded-xl font-semibold transition-all hover:opacity-90"
              style={{ background: "#1F6FEB", color: "#fff", fontSize: "15px", minWidth: "130px" }}
            >
              {running ? <Pause size={18} /> : <Play size={18} />}
              {running ? "Pause" : "Start"}
            </button>
            <button
              onClick={() => action("reset")}
              title="Restart this phase"
              className="p-3 rounded-xl transition-all hover:bg-[#21262D]"
              style={{ border: "1px solid #30363D" }}
            >
              <RotateCcw size={18} color="#8B949E" />
            </button>
            <button
              onClick={() => action("skip")}
              title="Skip to next phase"
              className="p-3 rounded-xl transition-all hover:bg-[#21262D]"
              style={{ border: "1px solid #30363D" }}
            >
              <SkipForward size={18} color="#8B949E" />
            </button>
            {focus?.phase !== "IDLE" && (
              <button
                onClick={() => action("stop")}
                title="Stop session (unblocks sites)"
                className="p-3 rounded-xl transition-all hover:bg-[#21262D]"
                style={{ border: "1px solid #30363D" }}
              >
                <Square size={18} color="#F85149" />
              </button>
            )}
          </div>

          {/* Stats */}
          <div className="flex gap-6 mt-4">
            {[
              { label: "Focus time today", value: fmtDur(st?.focus_seconds_today ?? 0) },
              { label: "Sessions", value: `${st?.completed_today ?? 0} complete${st?.running_now ? ", 1 running" : ""}` },
              { label: "Streak", value: `${st?.streak_days ?? 0} day${st?.streak_days === 1 ? "" : "s"}` },
            ].map((s, i) => (
              <div key={i} className="text-center">
                <p style={{ color: "#6E7681", fontSize: "11px" }}>{s.label}</p>
                <p style={{ color: "#E6EDF3", fontSize: "13px", fontFamily: "JetBrains Mono, monospace" }}>{s.value}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Two columns */}
      <div className="grid grid-cols-2 gap-4">
        {/* Blocked list */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
          <div className="flex items-center justify-between mb-3">
            <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600 }}>
              Blocked During Focus
            </h3>
            <button
              className="px-2 py-1 rounded text-xs"
              style={{ color: "#58A6FF", border: "1px solid #30363D" }}
              onClick={() => document.getElementById("focus-add-domain")?.focus()}
            >
              Edit
            </button>
          </div>
          <div className="mb-3">
            <span
              className="text-xs px-2 py-1 rounded-full"
              style={{
                background: blocking ? "#0D1A0D" : "#21262D",
                color: blocking ? "#3FB950" : "#6E7681",
                fontFamily: "JetBrains Mono, monospace",
              }}
            >
              {blocking
                ? `● ACTIVE — Blocking ${blockedList.length} domains${timerSettings.blockSocial ? " + social media" : ""}`
                : `○ STANDBY — ${blockedList.length} domains blocked during focus`}
            </span>
          </div>
          <div
            className="grid grid-cols-2 gap-1 overflow-y-auto mb-3"
            style={{ maxHeight: "180px", scrollbarWidth: "thin" }}
          >
            {blockedList.map((domain) => (
              <div
                key={domain}
                className="flex items-center gap-1.5 px-2 py-1.5 rounded-lg hover:bg-[#21262D] group"
              >
                <X size={10} color="#F85149" className="flex-shrink-0" />
                <span
                  className="flex-1 truncate"
                  style={{ color: "#E6EDF3", fontSize: "11px", fontFamily: "JetBrains Mono, monospace" }}
                >
                  {domain}
                </span>
                <button
                  onClick={() => removeFocusDomain(domain)}
                  className="opacity-0 group-hover:opacity-100 transition-opacity"
                >
                  <X size={9} color="#6E7681" />
                </button>
              </div>
            ))}
          </div>
          <div className="flex gap-2">
            <input
              id="focus-add-domain"
              value={addDomain}
              onChange={(e) => setAddDomain(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && addFocusDomain()}
              placeholder="+ Add domain to blocklist"
              className="flex-1 px-2 py-1 rounded text-xs outline-none"
              style={{ background: "#21262D", border: "1px solid #30363D", color: "#58A6FF", fontFamily: "JetBrains Mono, monospace" }}
            />
            {addDomain && (
              <button
                onClick={addFocusDomain}
                className="px-2 py-1 rounded"
                style={{ background: "#1F6FEB", color: "#fff" }}
              >
                <Plus size={12} />
              </button>
            )}
          </div>
        </div>

        {/* Timer settings */}
        <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
          <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600, marginBottom: "16px" }}>
            Timer Configuration
          </h3>
          <div className="space-y-4">
            {[
              { key: "focusDuration", label: "Focus Duration", min: 15, max: 60, unit: "min" },
              { key: "shortBreak", label: "Short Break", min: 3, max: 15, unit: "min" },
              { key: "longBreak", label: "Long Break", min: 10, max: 30, unit: "min" },
            ].map((s) => (
              <div key={s.key}>
                <div className="flex justify-between mb-1">
                  <span style={{ color: "#8B949E", fontSize: "12px" }}>{s.label}</span>
                  <span style={{ color: "#58A6FF", fontSize: "18px", fontFamily: "JetBrains Mono, monospace", fontWeight: 700 }}>
                    {timerSettings[s.key as keyof typeof timerSettings]} {s.unit}
                  </span>
                </div>
                <input
                  type="range"
                  min={s.min}
                  max={s.max}
                  value={timerSettings[s.key as keyof typeof timerSettings] as number}
                  onChange={(e) => updateSetting({ [s.key]: +e.target.value })}
                  className="w-full"
                  style={{ accentColor: "#58A6FF" }}
                />
              </div>
            ))}

            <div className="flex items-center justify-between">
              <span style={{ color: "#8B949E", fontSize: "12px" }}>Sessions per cycle</span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => updateSetting({ sessionsPerCycle: Math.max(1, timerSettings.sessionsPerCycle - 1) })}
                  className="w-7 h-7 rounded flex items-center justify-center hover:bg-[#2D333B]"
                  style={{ border: "1px solid #30363D", color: "#E6EDF3" }}
                >−</button>
                <span style={{ color: "#E6EDF3", fontFamily: "JetBrains Mono, monospace", width: "20px", textAlign: "center" }}>
                  {timerSettings.sessionsPerCycle}
                </span>
                <button
                  onClick={() => updateSetting({ sessionsPerCycle: Math.min(8, timerSettings.sessionsPerCycle + 1) })}
                  className="w-7 h-7 rounded flex items-center justify-center hover:bg-[#2D333B]"
                  style={{ border: "1px solid #30363D", color: "#E6EDF3" }}
                >+</button>
              </div>
            </div>

            <div className="space-y-3 pt-2" style={{ borderTop: "1px solid #21262D" }}>
              {[
                { key: "autoStartBreaks", label: "Auto-start breaks" },
                { key: "autoStartFocus", label: "Auto-start focus" },
                { key: "soundAlerts", label: "Sound alerts" },
                { key: "blockSocial", label: "Block social media" },
              ].map((t) => (
                <div key={t.key} className="flex items-center justify-between">
                  <span style={{ color: "#E6EDF3", fontSize: "13px" }}>{t.label}</span>
                  <ToggleSwitch
                    checked={timerSettings[t.key as keyof typeof timerSettings] as boolean}
                    onChange={() => updateSetting({ [t.key]: !timerSettings[t.key as keyof typeof timerSettings] })}
                  />
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* History */}
      <div className="rounded-xl p-5" style={{ background: "#161B22", border: "1px solid #30363D" }}>
        <div className="flex items-center justify-between mb-4">
          <h3 style={{ fontFamily: "JetBrains Mono, monospace", color: "#E6EDF3", fontSize: "14px", fontWeight: 600 }}>
            Session History
          </h3>
          <div className="flex gap-1">
            {["Today", "Week", "Month"].map((tab) => (
              <button
                key={tab}
                onClick={() => setHistoryTab(tab)}
                className="px-3 py-1 rounded text-xs transition-all"
                style={{
                  background: historyTab === tab ? "#1F6FEB" : "transparent",
                  color: historyTab === tab ? "#fff" : "#8B949E",
                  border: "1px solid " + (historyTab === tab ? "#1F6FEB" : "#30363D"),
                }}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        {/* Heatmap */}
        <div className="overflow-x-auto">
          <div style={{ minWidth: "400px" }}>
            <div className="grid mb-1" style={{ gridTemplateColumns: "50px repeat(7, 1fr)", gap: "4px" }}>
              <div />
              {DAYS.map((d) => (
                <div key={d} className="text-center" style={{ color: "#6E7681", fontSize: "11px" }}>
                  {d}
                </div>
              ))}
            </div>
            {grid.map((row, ri) => (
              <div key={ri} className="grid mb-1" style={{ gridTemplateColumns: "50px repeat(7, 1fr)", gap: "4px" }}>
                <div style={{ color: "#6E7681", fontSize: "10px", paddingTop: "2px", textAlign: "right", paddingRight: "8px" }}>
                  {rows[ri]}
                </div>
                {row.map((v, ci) => (
                  <div
                    key={ci}
                    className="rounded transition-all hover:scale-110 cursor-pointer"
                    style={{ height: "20px", background: heatColor(level(v)) }}
                    title={`${DAYS[ci]} ${rows[ri]}–${rows[(ri + 1) % 8]}: ${v > 0 ? `${v}min focus` : "No session"}`}
                  />
                ))}
              </div>
            ))}
          </div>
        </div>
        <p className="mt-3" style={{ color: "#8B949E", fontSize: "12px" }}>
          {best
            ? `📅 Best day: ${best.day} — ${best.sessions} session${best.sessions === 1 ? "" : "s"} · ${fmtDur(best.minutes * 60)}`
            : "📅 No focus sessions recorded in this period yet"}
        </p>
      </div>
    </div>
  );
}
