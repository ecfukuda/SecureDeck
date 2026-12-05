"""Estatísticas (RF11) calculadas a partir do SQLite."""
from __future__ import annotations

import time
from datetime import date, datetime, timedelta

from .db import db

THREAT_STATUSES = ("PHISHING", "MALWARE", "SUSPICIOUS")


def _midnight(d: date) -> float:
    return datetime.combine(d, datetime.min.time()).timestamp()


def summary() -> dict:
    db.flush()
    now = time.time()
    today0 = _midnight(date.today())
    yday0 = _midnight(date.today() - timedelta(days=1))
    q = db.scalar
    blocked_today = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND status != 'ALLOWED'", (today0,))
    allowed_today = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND status = 'ALLOWED'", (today0,))
    # mesmo intervalo de ontem (00:00 até a mesma hora) para uma comparação justa
    blocked_yday = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND ts < ? AND status != 'ALLOWED'",
                     (yday0, now - 86400))
    threats_today = q(f"SELECT COUNT(DISTINCT domain) FROM dns_queries WHERE ts >= ? AND status IN {THREAT_STATUSES}", (today0,))
    threats_hour = q(f"SELECT COUNT(DISTINCT domain) FROM dns_queries WHERE ts >= ? AND status IN {THREAT_STATUSES}",
                     (now - 3600,))
    phishing_week = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND status = 'PHISHING'", (now - 7 * 86400,))
    phishing_prev = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND ts < ? AND status = 'PHISHING'",
                      (now - 14 * 86400, now - 7 * 86400))
    cats = {r["category"] or "other": r["n"] for r in db.all(
        "SELECT category, COUNT(*) AS n FROM dns_queries WHERE ts >= ? AND status != 'ALLOWED' GROUP BY category", (today0,))}
    unread = q("SELECT COUNT(*) FROM threats WHERE acknowledged = 0 AND action = 'BLOCKED' AND false_positive = 0")

    def trend(cur: int, prev: int) -> float | None:
        if prev == 0:
            return None
        return round((cur - prev) / prev * 100, 1)

    return {
        "blocked_today": blocked_today,
        "allowed_today": allowed_today,
        "queries_today": blocked_today + allowed_today,
        "blocked_trend": trend(blocked_today, blocked_yday),
        "threats_today": threats_today,
        "threats_last_hour": threats_hour,
        "phishing_week": phishing_week,
        "phishing_trend": trend(phishing_week, phishing_prev),
        "categories": cats,
        "unread_threats": unread,
    }


def top_blocked(limit: int = 10) -> list[dict]:
    db.flush()
    today0 = _midnight(date.today())
    return db.all("SELECT domain, category, COUNT(*) AS count FROM dns_queries WHERE ts >= ? AND status != 'ALLOWED' "
                  "GROUP BY domain ORDER BY count DESC LIMIT ?", (today0, limit))


def dns_log(limit: int = 50, status: str | None = None) -> list[dict]:
    db.flush()
    if status == "blocked":
        rows = db.all("SELECT * FROM dns_queries WHERE status != 'ALLOWED' ORDER BY id DESC LIMIT ?", (limit,))
    else:
        rows = db.all("SELECT * FROM dns_queries ORDER BY id DESC LIMIT ?", (limit,))
    for r in rows:
        r["time"] = datetime.fromtimestamp(r["ts"]).strftime("%H:%M:%S")
    return rows


def purge(retention_days: int) -> int:
    cutoff = time.time() - retention_days * 86400
    n = db.execute("DELETE FROM dns_queries WHERE ts < ?", (cutoff,)).rowcount
    db.execute("DELETE FROM logs WHERE ts < ?", (time.time() - 30 * 86400,))
    return n
