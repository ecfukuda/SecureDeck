"""Listas de bloqueio (RF03): download, cache em disco, parse e índice em memória.

Formatos aceitos: hosts ("0.0.0.0 dominio"), domínios puros, curingas ("*.dominio")
e sintaxe Adblock ("||dominio^"). Cada lista vira um set() — lookup O(1) por rótulo.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

import httpx

from .. import config, syslog
from ..db import db, get_setting
from ..domains import is_valid, normalize

# O abuse.ch passou a exigir Auth-Key para baixar o hostfile oficial (o endereço antigo responde 410 Gone).
# urlhaus-filter é a versão pública em formato hosts gerada a partir do próprio URLhaus (atualizada a cada 12 h).
URLHAUS_URL = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"
RETIRED_URLS = {"https://urlhaus.abuse.ch/downloads/hostfile/": URLHAUS_URL}

DEFAULT_SOURCES = [
    # name, url, category, enabled
    ("StevenBlack Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "ads", 1),
    ("OISD Small", "https://small.oisd.nl/domainswild", "ads", 1),
    ("Hagezi Pro", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "ads", 1),
    ("Hagezi Windows Telemetry",
     "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.winoffice-onlydomains.txt", "trackers", 1),
    ("Phishing Army (PhishTank, OpenPhish)",
     "https://phishing.army/download/phishing_army_blocklist_extended.txt", "phishing", 1),
    ("Abuse.ch URLhaus", URLHAUS_URL, "malware", 1),
    ("Hagezi Ultimate",
     "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate-onlydomains.txt", "ads", 0),
]

CATEGORIES = ("ads", "trackers", "phishing", "malware")
_IGNORED = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
            "0.0.0.0", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"}


def parse_list(text: str) -> set[str]:
    out: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!;[" or line.startswith("---"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and (parts[0][0].isdigit() or ":" in parts[0]):
            candidates = parts[1:]  # formato hosts
        else:
            candidates = [parts[0]]
        for c in candidates:
            if c.startswith("||"):
                c = c[2:].split("^", 1)[0]
            if c.startswith("*."):
                c = c[2:]
            c = normalize(c)
            if c in _IGNORED or not is_valid(c):
                continue
            out.add(c)
    return out



def _reject_internal_url(url: str) -> None:
    """O serviço roda como SYSTEM: não deixa uma "lista" apontar para endereços internos do PC/rede."""
    import ipaddress
    from urllib.parse import urlsplit

    host = (urlsplit(url).hostname or "").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".lan", ".internal")):
        raise ValueError("a URL precisa apontar para um servidor da internet")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified or ip.is_multicast:
        raise ValueError("a URL precisa apontar para um servidor da internet")

class BlocklistManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.sets: dict[int, set[str]] = {}  # list_id -> domínios
        self.meta: dict[int, dict] = {}
        self.unique_total = 0
        self.updating = False

    # ------------------------------------------------------------------
    def seed(self) -> None:
        if db.scalar("SELECT COUNT(*) FROM blocklists") == 0:
            db.executemany(
                "INSERT OR IGNORE INTO blocklists(name, url, category, enabled, builtin) VALUES (?,?,?,?,1)",
                DEFAULT_SOURCES,
            )
        # instalações anteriores: troca endereços de listas que o provedor desativou
        for old, new in RETIRED_URLS.items():
            db.execute("UPDATE OR IGNORE blocklists SET url = ?, error = NULL WHERE url = ?", (new, old))

    def _path(self, list_id: int) -> Path:
        return config.LISTS_DIR / f"{list_id}.txt"

    def rows(self) -> list[dict]:
        return db.all("SELECT * FROM blocklists ORDER BY id")

    # ------------------------------------------------------------------
    def load_from_disk(self) -> None:
        """Carrega as listas já baixadas (rápido, sem rede)."""
        for row in self.rows():
            self._load_one(row)
        self._recount()

    def _load_one(self, row: dict) -> None:
        lid = row["id"]
        path = self._path(lid)
        with self._lock:
            self.meta[lid] = row
            if not row["enabled"] or not path.exists():
                self.sets.pop(lid, None)
                return
        domains = parse_list(path.read_text(encoding="utf-8", errors="ignore"))
        with self._lock:
            self.sets[lid] = domains
        db.execute("UPDATE blocklists SET domains = ? WHERE id = ?", (len(domains), lid))
        self.meta[lid]["domains"] = len(domains)

    def _recount(self) -> None:
        with self._lock:
            adblock_sets = [s for lid, s in self.sets.items()]
            if not adblock_sets:
                self.unique_total = 0
            elif len(adblock_sets) == 1:
                self.unique_total = len(adblock_sets[0])
            else:
                self.unique_total = len(set().union(*adblock_sets))

    # ------------------------------------------------------------------
    def download(self, row: dict) -> tuple[bool, str]:
        lid = row["id"]
        if config.TEST_MODE:
            return False, "test mode"
        try:
            with httpx.Client(timeout=90, follow_redirects=True,
                              headers={"User-Agent": "SecureDeck/1.0 (+TCC)"}) as client:
                r = client.get(row["url"])
                r.raise_for_status()
                text = r.text
            if not parse_list(text):
                raise ValueError("nenhum domínio válido encontrado no arquivo")
            self._path(lid).write_text(text, encoding="utf-8")
            db.execute("UPDATE blocklists SET updated = ?, error = NULL WHERE id = ?", (time.time(), lid))
            return True, ""
        except Exception as e:  # noqa: BLE001
            msg = str(e)[:200]
            db.execute("UPDATE blocklists SET error = ? WHERE id = ?", (msg, lid))
            syslog.log("WARN", "adblock", f"Falha ao baixar '{row['name']}': {msg}")
            return False, msg

    def update_all(self, force: bool = False, only_id: int | None = None) -> dict:
        """Baixa (se necessário) e recarrega as listas. Bloqueante — rodar em thread."""
        with self._lock:
            if self.updating:
                return {"updated": 0, "skipped": True}
            self.updating = True
        updated = 0
        try:
            for row in self.rows():
                if only_id is not None and row["id"] != only_id:
                    continue
                if not row["enabled"]:
                    self._load_one(row)
                    continue
                stale = not row["updated"] or time.time() - row["updated"] > config.LIST_UPDATE_INTERVAL_S
                ok = False
                if force or stale or not self._path(row["id"]).exists():
                    ok, _ = self.download(row)
                    updated += int(ok)
                # só relê do disco o que mudou (ou ainda não está na memória)
                if ok or row["id"] not in self.sets:
                    self._load_one(db.one("SELECT * FROM blocklists WHERE id = ?", (row["id"],)))
                else:
                    with self._lock:
                        self.meta[row["id"]] = {**row, "domains": len(self.sets[row["id"]])}
            self._recount()
            if updated or force or only_id is not None:
                syslog.log("INFO", "adblock",
                           f"Blocklists reloaded: {self.unique_total:,} unique domains ({updated} downloaded)")
        finally:
            self.updating = False
        return {"updated": updated, "total": self.unique_total}

    # ------------------------------------------------------------------
    def lookup(self, domain: str, categories: set[str]) -> tuple[int, str, str] | None:
        """Procura o domínio (e seus pais) nas listas ativas das categorias informadas.

        Retorna (list_id, categoria, entrada) ou None.
        """
        with self._lock:
            items = [(lid, s) for lid, s in self.sets.items()]
        labels = domain.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        for lid, s in items:
            cat = self.meta.get(lid, {}).get("category", "ads")
            if cat not in categories:
                continue
            for c in candidates:
                if c in s:
                    return lid, cat, c
        return None

    def count_in(self, category: str) -> int:
        with self._lock:
            return sum(len(s) for lid, s in self.sets.items() if self.meta.get(lid, {}).get("category") == category)

    def active_count(self) -> int:
        return sum(1 for r in self.rows() if r["enabled"])

    def last_update(self, category: str) -> float | None:
        return db.scalar("SELECT MAX(updated) FROM blocklists WHERE category = ? AND enabled = 1", (category,))

    # ------------------------------------------------------------------
    def add(self, name: str, url: str, category: str) -> dict:
        if category not in CATEGORIES:
            raise ValueError("categoria inválida")
        url = url.strip()
        if not url.startswith(("https://", "http://")):
            raise ValueError("a URL deve começar com http:// ou https://")
        _reject_internal_url(url)
        db.execute("INSERT INTO blocklists(name, url, category, enabled, builtin) VALUES (?,?,?,1,0)",
                   (name.strip()[:80] or url, url.strip(), category))
        return db.one("SELECT * FROM blocklists WHERE url = ?", (url.strip(),))

    def set_enabled(self, list_id: int, enabled: bool) -> None:
        db.execute("UPDATE blocklists SET enabled = ? WHERE id = ?", (int(enabled), list_id))

    def remove(self, list_id: int) -> None:
        db.execute("DELETE FROM blocklists WHERE id = ?", (list_id,))
        with self._lock:
            self.sets.pop(list_id, None)
            self.meta.pop(list_id, None)
        try:
            self._path(list_id).unlink(missing_ok=True)
        except OSError:
            pass
        self._recount()

    def autoupdate_enabled(self) -> bool:
        return bool(get_setting("autoupdate_lists"))


manager = BlocklistManager()
