"""Log do sistema (tela System Status) — gravado no SQLite e transmitido via WebSocket."""
from __future__ import annotations

import logging
import time
from datetime import datetime

from .db import db
from .events import broker


_LEVELS = {"INFO": logging.INFO, "WARN": logging.WARNING, "CRIT": logging.CRITICAL}


def log(level: str, svc: str, msg: str) -> dict:
    """Registra uma linha. level: INFO | WARN | CRIT. svc: nome curto do módulo.

    Pode ser chamado de qualquer thread (inclusive das threads do servidor DNS).
    """
    logging.getLogger(f"securedeck.{svc}").log(_LEVELS.get(level, logging.INFO), msg)
    ts = time.time()
    line = {"time": datetime.fromtimestamp(ts).strftime("%H:%M:%S"), "level": level, "svc": svc, "msg": msg}
    try:
        db.execute("INSERT INTO logs(ts, level, svc, msg) VALUES (?,?,?,?)", (ts, level, svc, msg))
    except Exception:
        pass
    broker.publish_threadsafe("log", line)
    return line


def recent(limit: int = 50) -> list[dict]:
    rows = db.all("SELECT ts, level, svc, msg FROM logs ORDER BY id DESC LIMIT ?", (limit,))
    return [
        {"time": datetime.fromtimestamp(r["ts"]).strftime("%H:%M:%S"), "level": r["level"], "svc": r["svc"], "msg": r["msg"]}
        for r in rows
    ]
