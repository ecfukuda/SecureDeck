"""Banco de dados SQLite (RF09).

Uma única conexão compartilhada, protegida por lock, em modo WAL. O resolvedor
DNS roda em threads próprias, então todas as operações passam pelo lock.
Consultas DNS são gravadas em lote por uma fila para não atrasar as respostas.
"""
from __future__ import annotations

import json
import queue
import sqlite3
import threading
import time
from typing import Any, Iterable

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_queries (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    domain   TEXT NOT NULL,
    qtype    TEXT NOT NULL,
    status   TEXT NOT NULL,          -- ALLOWED | BLOCKED | PHISHING | MALWARE | SUSPICIOUS
    category TEXT,                   -- ads | trackers | social | streaming | custom | focus | phishing | malware | suspicious
    source   TEXT,                   -- lista/regra que decidiu
    ms       REAL                    -- tempo de resposta
);
CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_queries(ts);
CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_queries(domain);

CREATE TABLE IF NOT EXISTS threats (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    domain      TEXT NOT NULL UNIQUE,
    type        TEXT NOT NULL,       -- PHISHING | MALWARE | SUSPICIOUS
    score       INTEGER NOT NULL,
    tags        TEXT NOT NULL,       -- JSON
    brand       TEXT,
    sources     TEXT NOT NULL,       -- JSON
    analysis    TEXT NOT NULL,       -- JSON
    action      TEXT NOT NULL,       -- BLOCKED | ALLOWED
    attempts    INTEGER NOT NULL DEFAULT 1,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    false_positive INTEGER NOT NULL DEFAULT 0,
    client      TEXT                 -- endereço que fez a consulta (127.0.0.1 / ::1 = este computador)
);
CREATE INDEX IF NOT EXISTS idx_threats_last ON threats(last_seen);

CREATE TABLE IF NOT EXISTS custom_domains (
    domain TEXT NOT NULL,
    kind   TEXT NOT NULL,            -- block | allow | focus
    added  REAL NOT NULL,
    PRIMARY KEY (domain, kind)
);

CREATE TABLE IF NOT EXISTS blocklists (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL,
    url      TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,          -- ads | trackers | malware | phishing
    enabled  INTEGER NOT NULL DEFAULT 1,
    builtin  INTEGER NOT NULL DEFAULT 0,
    domains  INTEGER NOT NULL DEFAULT 0,
    updated  REAL,
    error    TEXT
);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT NOT NULL,
    protocol  TEXT NOT NULL,         -- TCP | UDP | TCP/UDP | ANY
    ports     TEXT NOT NULL,         -- "80, 443" | "6881-6889" | "*"
    direction TEXT NOT NULL,         -- IN | OUT | BOTH
    action    TEXT NOT NULL,         -- ALLOW | BLOCK
    kind      TEXT NOT NULL DEFAULT 'standard',
    priority  INTEGER NOT NULL,
    builtin   INTEGER NOT NULL DEFAULT 0,
    danger    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS profile_rules (
    profile TEXT NOT NULL,
    rule_id INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    PRIMARY KEY (profile, rule_id)
);

CREATE TABLE IF NOT EXISTS focus_sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    ended_at   REAL NOT NULL,
    phase      TEXT NOT NULL,        -- FOCUS | SHORT_BREAK | LONG_BREAK
    duration_s INTEGER NOT NULL,
    completed  INTEGER NOT NULL,
    task       TEXT
);
CREATE INDEX IF NOT EXISTS idx_focus_started ON focus_sessions(started_at);

CREATE TABLE IF NOT EXISTS logs (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts    REAL NOT NULL,
    level TEXT NOT NULL,
    svc   TEXT NOT NULL,
    msg   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
"""


class Database:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._dns_queue: "queue.Queue[tuple]" = queue.Queue()
        self._writer: threading.Thread | None = None
        self._stop = threading.Event()

    # ------------------------------------------------------------------
    def open(self) -> None:
        if self._conn is not None:
            return
        config.ensure_dirs()
        self._conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
            # migrações de bancos criados por versões anteriores
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(threats)")}
            if "client" not in cols:
                self._conn.execute("ALTER TABLE threats ADD COLUMN client TEXT")
        self._stop.clear()
        self._writer = threading.Thread(target=self._dns_writer, name="db-writer", daemon=True)
        self._writer.start()

    def close(self) -> None:
        self._stop.set()
        if self._writer:
            self._writer.join(timeout=3)
        self._flush_dns()
        with self._lock:
            if self._conn:
                self._conn.close()
                self._conn = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self.open()
        assert self._conn is not None
        return self._conn

    # ------------------------------------------------------------------
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.execute(sql, tuple(params))

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self._lock:
            self.conn.execute("BEGIN")
            try:
                self.conn.executemany(sql, rows)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def all(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        with self._lock:
            r = self.conn.execute(sql, tuple(params)).fetchone()
            return dict(r) if r else None

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        with self._lock:
            r = self.conn.execute(sql, tuple(params)).fetchone()
            return r[0] if r else None

    # ------------------------------------------------------------------
    # Consultas DNS: gravação assíncrona em lote
    def log_dns(self, ts: float, domain: str, qtype: str, status: str, category: str | None,
                source: str | None, ms: float) -> None:
        self._dns_queue.put((ts, domain, qtype, status, category, source, ms))

    def _flush_dns(self) -> None:
        rows = []
        while True:
            try:
                rows.append(self._dns_queue.get_nowait())
            except queue.Empty:
                break
        if rows and self._conn is not None:
            self.executemany(
                "INSERT INTO dns_queries(ts, domain, qtype, status, category, source, ms) VALUES (?,?,?,?,?,?,?)",
                rows,
            )

    def _dns_writer(self) -> None:
        while not self._stop.is_set():
            time.sleep(1.0)
            try:
                self._flush_dns()
            except Exception:
                pass

    def flush(self) -> None:
        """Grava imediatamente as consultas pendentes (usado pelos testes e relatórios)."""
        self._flush_dns()


db = Database()


# ---------------------------------------------------------------------------
# Configurações (chave/valor em JSON) com valores padrão
DEFAULT_SETTINGS: dict[str, Any] = {
    # DNS / AdBlock
    "adblock_enabled": True,
    "phishing_enabled": True,
    "social_block": False,
    "autoupdate_lists": True,
    "upstream": "cloudflare",          # cloudflare | google | quad9 | opendns | custom
    "upstream_custom": "",
    "doh": True,
    "cache_size": 10000,
    "cache_ttl": 300,
    "block_mode": "zero",              # zero | nxdomain | custom
    "block_ip": "0.0.0.0",
    "log_queries": True,
    "log_retention_days": 7,
    # Sistema
    "system_dns_enabled": True,        # apontar o DNS do Windows para o SecureDeck
    "dns_applied": False,
    "dns_original": {},
    "profile": "HOME",
    "kill_switch": False,
    "fw_original": {},
    # Foco
    "focus": {
        "focusDuration": 25,
        "shortBreak": 5,
        "longBreak": 15,
        "sessionsPerCycle": 4,
        "autoStartBreaks": True,
        "autoStartFocus": False,
        "soundAlerts": True,
        "blockSocial": True,
    },
    "focus_task": "",
}


def get_setting(key: str) -> Any:
    row = db.one("SELECT value FROM settings WHERE key = ?", (key,))
    if row is None:
        default = DEFAULT_SETTINGS.get(key)
        return json.loads(json.dumps(default))  # cópia
    return json.loads(row["value"])


def set_setting(key: str, value: Any) -> None:
    db.execute(
        "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(value)),
    )


def get_settings(keys: Iterable[str]) -> dict[str, Any]:
    return {k: get_setting(k) for k in keys}
