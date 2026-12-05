"""Focus Service (RF07, RF08) — Pomodoro com bloqueio de distrações via DNS.

O temporizador roda no serviço (não na interface): fechar a janela não para a
sessão. Estados: IDLE, FOCUS, SHORT_BREAK, LONG_BREAK. Durante FOCUS, os
domínios da lista de foco (e, opcionalmente, redes sociais) são bloqueados.
Cada fase concluída ou interrompida vai para o histórico no SQLite.
"""
from __future__ import annotations

import asyncio
import time
from datetime import date, datetime, timedelta

from .. import syslog
from ..db import db, get_setting, set_setting
from ..domains import FOCUS_DEFAULT, is_valid, normalize
from ..events import broker


class FocusService:
    def __init__(self) -> None:
        self.phase = "IDLE"            # IDLE | FOCUS | SHORT_BREAK | LONG_BREAK
        self.running = False
        self.session = 1               # sessão de foco atual dentro do ciclo
        self.ends_at: float | None = None
        self.remaining: int = 0        # segundos (válido quando pausado)
        self.phase_started: float | None = None
        self._task: asyncio.Task | None = None
        self.on_change = None          # callback para o DNS recalcular bloqueios

    # ------------------------------------------------------------------
    def seed(self) -> None:
        if db.scalar("SELECT COUNT(*) FROM custom_domains WHERE kind = 'focus'") == 0 and not get_setting("focus_seeded"):
            now = time.time()
            db.executemany("INSERT OR IGNORE INTO custom_domains(domain, kind, added) VALUES (?, 'focus', ?)",
                           [(d, now) for d in FOCUS_DEFAULT])
            set_setting("focus_seeded", True)

    def settings(self) -> dict:
        return get_setting("focus")

    def update_settings(self, data: dict) -> dict:
        s = self.settings()
        limits = {"focusDuration": (1, 120), "shortBreak": (1, 60), "longBreak": (1, 90), "sessionsPerCycle": (1, 12)}
        for k, (lo, hi) in limits.items():
            if k in data:
                s[k] = max(lo, min(hi, int(data[k])))
        for k in ("autoStartBreaks", "autoStartFocus", "soundAlerts", "blockSocial"):
            if k in data:
                v = data[k]
                s[k] = v.strip().lower() in ("1", "true", "on", "yes") if isinstance(v, str) else bool(v)
        set_setting("focus", s)
        if not self.running and self.phase in ("IDLE", "FOCUS"):
            self.remaining = s["focusDuration"] * 60
        self._changed()
        return s

    def duration(self, phase: str) -> int:
        s = self.settings()
        return {"FOCUS": s["focusDuration"], "SHORT_BREAK": s["shortBreak"], "LONG_BREAK": s["longBreak"]}.get(phase, s["focusDuration"]) * 60

    # ------------------------------------------------------------------
    def blocking(self) -> bool:
        return self.phase == "FOCUS"

    def time_left(self) -> int:
        if self.running and self.ends_at:
            return max(0, int(round(self.ends_at - time.time())))
        if self.phase == "IDLE":
            return self.remaining or self.duration("FOCUS")
        return self.remaining

    def state(self) -> dict:
        s = self.settings()
        phase = self.phase if self.phase != "IDLE" else "FOCUS"
        return {
            "phase": self.phase,
            "display_phase": phase.replace("_", " "),
            "running": self.running,
            "remaining": self.time_left(),
            "total": self.duration(phase),
            "ends_at": self.ends_at if self.running else None,
            "session": self.session,
            "sessions_per_cycle": s["sessionsPerCycle"],
            "blocking": self.blocking(),
            "task": get_setting("focus_task") or "",
            "settings": s,
        }

    # ------------------------------------------------------------------
    # Persistência: a sessão sobrevive a reinícios do serviço (atualização, reinício do PC)
    def _persist(self) -> None:
        try:
            set_setting("focus_state", {
                "phase": self.phase, "running": self.running, "ends_at": self.ends_at,
                "remaining": self.remaining, "session": self.session, "phase_started": self.phase_started,
            })
        except Exception:  # noqa: BLE001
            pass

    def restore(self) -> None:
        """Retoma a sessão salva. Se o tempo acabou com o serviço parado, o laço conclui a fase."""
        st = get_setting("focus_state")
        if not isinstance(st, dict) or st.get("phase") in (None, "IDLE"):
            return
        self.phase = st["phase"]
        self.running = bool(st.get("running"))
        self.ends_at = st.get("ends_at")
        self.remaining = int(st.get("remaining") or 0)
        self.session = int(st.get("session") or 1)
        self.phase_started = st.get("phase_started")
        if self.running and not self.ends_at:
            self.running = False
        syslog.log("INFO", "focus", f"Pomodoro restored after service restart ({self.phase.replace('_', ' ').lower()}, "
                                    f"{self.time_left() // 60} min left)")

    def _changed(self, event: str | None = None) -> None:
        self._persist()
        if self.on_change:
            self.on_change()
        payload = self.state()
        if event:
            payload["event"] = event
        broker.publish_threadsafe("focus", payload)

    # ------------------------------------------------------------------
    def _record(self, completed: bool) -> None:
        if self.phase == "IDLE" or not self.phase_started:
            return
        now = time.time()
        total = self.duration(self.phase)
        spent = total - self.time_left() if not completed else total
        if spent < 30 and not completed:
            return  # interrupções em menos de 30 s não entram no histórico
        db.execute("INSERT INTO focus_sessions(started_at, ended_at, phase, duration_s, completed, task) VALUES (?,?,?,?,?,?)",
                   (self.phase_started, now, self.phase, int(spent), int(completed), get_setting("focus_task") or ""))

    def start(self) -> dict:
        if self.running:
            return self.state()
        if self.phase == "IDLE":
            self.phase = "FOCUS"
            self.remaining = self.duration("FOCUS")
            self.phase_started = time.time()
            syslog.log("INFO", "focus", f"Pomodoro started — session {self.session}")
        if not self.remaining:
            self.remaining = self.duration(self.phase)
        if not self.phase_started:
            self.phase_started = time.time()
        self.ends_at = time.time() + self.remaining
        self.running = True
        self._changed("start")
        return self.state()

    def pause(self) -> dict:
        if self.running:
            self.remaining = self.time_left()
            self.running = False
            self.ends_at = None
            self._changed("pause")
        return self.state()

    def stop(self) -> dict:
        """Cancela a sessão (POST /focus/stop) e libera os bloqueios."""
        if self.phase != "IDLE":
            self._record(completed=False)
            syslog.log("INFO", "focus", "Pomodoro stopped")
        self.phase, self.running, self.ends_at, self.phase_started = "IDLE", False, None, None
        self.remaining = self.duration("FOCUS")
        self._changed("stop")
        return self.state()

    def reset(self) -> dict:
        """Reinicia a fase atual do zero."""
        was_running = self.running
        if self.phase == "IDLE":
            self.remaining = self.duration("FOCUS")
        else:
            self.remaining = self.duration(self.phase)
            self.phase_started = time.time()
        self.running = False
        self.ends_at = None
        if was_running:
            self.start()
        else:
            self._changed("reset")
        return self.state()

    def _advance(self, completed: bool) -> None:
        self._record(completed)
        s = self.settings()
        if self.phase in ("FOCUS", "IDLE"):
            nxt = "LONG_BREAK" if self.session >= s["sessionsPerCycle"] else "SHORT_BREAK"
            auto = s["autoStartBreaks"]
            if completed:
                syslog.log("INFO", "focus", f"Focus session {self.session} completed")
        else:
            nxt = "FOCUS"
            auto = s["autoStartFocus"]
            self.session = 1 if self.phase == "LONG_BREAK" else self.session + 1
        self.phase = nxt
        self.remaining = self.duration(nxt)
        self.phase_started = time.time()
        self.running = False
        self.ends_at = None
        if auto:
            self.start()
        self._changed("phase_complete" if completed else "skip")

    def skip(self) -> dict:
        if self.phase == "IDLE":
            self.phase = "FOCUS"
            self.phase_started = time.time()
        self._advance(completed=False)
        return self.state()

    def set_task(self, task: str) -> None:
        set_setting("focus_task", task.strip()[:120])

    # ------------------------------------------------------------------
    async def run(self) -> None:
        if self.phase == "IDLE":
            self.remaining = self.duration("FOCUS")
        last_wall, last_mono = time.time(), time.monotonic()
        while True:
            await asyncio.sleep(0.5)
            # Relógio do Windows ATRASADO: o tempo que falta não muda (a diferença é compensada).
            # Saltos PARA FRENTE não são compensados: o caso comum é o computador voltando da suspensão
            # (Modern Standby), e o relógio monotônico não conta esse tempo. Compensar esse salto empurrava
            # o fim do foco a noite toda e deixava os sites bloqueados por horas. Adiantar o relógio para
            # "pular" o foco exige privilégio de administrador no Windows, que também pode parar o serviço.
            wall, mono = time.time(), time.monotonic()
            jump = (wall - last_wall) - (mono - last_mono)
            last_wall, last_mono = wall, mono
            if jump < -5 and self.running and self.ends_at:
                self.ends_at += jump
                self._persist()
            if self.running and self.ends_at and time.time() >= self.ends_at:
                self.remaining = 0
                self._advance(completed=True)

    def start_loop(self) -> None:
        self._task = asyncio.create_task(self.run())

    async def stop_loop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    # ------------------------------------------------------------------
    # Lista de domínios bloqueados durante o foco
    def domains(self) -> list[str]:
        return [r["domain"] for r in db.all("SELECT domain FROM custom_domains WHERE kind='focus' ORDER BY added")]

    def add_domain(self, domain: str) -> None:
        d = normalize(domain.replace("https://", "").replace("http://", "").split("/")[0])
        if not is_valid(d):
            raise ValueError("Domínio inválido")
        db.execute("INSERT OR IGNORE INTO custom_domains(domain, kind, added) VALUES (?, 'focus', ?)", (d, time.time()))
        self._changed()

    def remove_domain(self, domain: str) -> None:
        db.execute("DELETE FROM custom_domains WHERE domain = ? AND kind = 'focus'", (domain,))
        self._changed()

    # ------------------------------------------------------------------
    # Estatísticas e histórico
    def stats(self) -> dict:
        today0 = datetime.combine(date.today(), datetime.min.time()).timestamp()
        focus_today = db.scalar("SELECT COALESCE(SUM(duration_s),0) FROM focus_sessions WHERE phase='FOCUS' AND started_at >= ?",
                                (today0,)) or 0
        if self.phase == "FOCUS" and self.phase_started and self.phase_started >= today0:
            focus_today += self.duration("FOCUS") - self.time_left()
        completed_today = db.scalar(
            "SELECT COUNT(*) FROM focus_sessions WHERE phase='FOCUS' AND completed=1 AND started_at >= ?", (today0,)) or 0
        days = {datetime.fromtimestamp(r["started_at"]).date() for r in db.all(
            "SELECT started_at FROM focus_sessions WHERE phase='FOCUS' AND completed=1 AND started_at >= ?",
            (time.time() - 400 * 86400,))}
        streak, d = 0, date.today()
        if d not in days:
            d -= timedelta(days=1)
        while d in days:
            streak += 1
            d -= timedelta(days=1)
        return {"focus_seconds_today": int(focus_today), "completed_today": completed_today,
                "running_now": self.phase == "FOCUS", "streak_days": streak}

    def heatmap(self, period: str) -> dict:
        """Minutos de foco por dia da semana (colunas) e faixa de 3 horas (linhas)."""
        today = date.today()
        if period == "today":
            start = today
        elif period == "month":
            start = today - timedelta(days=29)
        else:
            start = today - timedelta(days=today.weekday())  # segunda-feira desta semana
        t0 = datetime.combine(start, datetime.min.time()).timestamp()
        rows = db.all("SELECT started_at, duration_s FROM focus_sessions WHERE phase='FOCUS' AND started_at >= ?", (t0,))
        grid = [[0] * 7 for _ in range(8)]  # 8 faixas de 3h x 7 dias (seg..dom)
        per_day: dict[int, list] = {i: [0, 0] for i in range(7)}
        for r in rows:
            dt = datetime.fromtimestamp(r["started_at"])
            mins = r["duration_s"] / 60
            grid[dt.hour // 3][dt.weekday()] += mins
            per_day[dt.weekday()][0] += 1
            per_day[dt.weekday()][1] += mins
        best = max(per_day.items(), key=lambda kv: kv[1][1])
        names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
        return {
            "period": period,
            "rows": ["00h", "03h", "06h", "09h", "12h", "15h", "18h", "21h"],
            "grid": [[round(v) for v in row] for row in grid],
            "best_day": None if best[1][1] == 0 else {"day": names[best[0]], "sessions": best[1][0],
                                                       "minutes": round(best[1][1])},
        }


focus = FocusService()
