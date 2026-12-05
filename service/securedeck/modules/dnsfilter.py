"""AdBlock Service — servidor DNS de filtragem (RF02) em 127.0.0.1:53 e [::1]:53.

Cada consulta passa pela cadeia de decisão:
  rede local → canário do Firefox → whitelist → DoH de terceiros → bloqueio manual
  → Focus Mode → categorias do perfil (redes sociais / streaming) → feeds de ameaça
  → listas de anúncios/rastreadores → heurística (entropia + homóglifos) → upstream.

Upstream por DNS-over-HTTPS (padrão) ou UDP, com cache LRU respeitando TTL.
SystemDNS aponta o DNS dos adaptadores do Windows para o SecureDeck e restaura
a configuração original ao desativar.
"""
from __future__ import annotations

import logging
import socket
import threading
import time
from collections import OrderedDict
from datetime import datetime

import httpx
from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSLogger, DNSServer

from .. import config, domains, syslog
from ..db import db, get_setting, set_setting
from ..events import broker
from ..winsys import system
from .blocklists import manager as lists
from .threat import BLOCK_THRESHOLD, SUSPICIOUS_THRESHOLD, engine as threats

log = logging.getLogger("securedeck.dns")

# Nome usado para testar o upstream antes de apontar o Windows para o SecureDeck
PROBE_NAME = "www.google.com"

UPSTREAMS = {
    "cloudflare": {"label": "Cloudflare (1.1.1.1)", "udp": ["1.1.1.1", "1.0.0.1"], "doh": "https://1.1.1.1/dns-query"},
    "google": {"label": "Google (8.8.8.8)", "udp": ["8.8.8.8", "8.8.4.4"], "doh": "https://8.8.8.8/dns-query"},
    "quad9": {"label": "Quad9 (9.9.9.9)", "udp": ["9.9.9.9", "149.112.112.112"], "doh": "https://9.9.9.9/dns-query"},
    "opendns": {"label": "OpenDNS (208.67.222.222)", "udp": ["208.67.222.222", "208.67.220.220"], "doh": None},
}

PROFILE_CATEGORIES = {
    "HOME": {"ads", "trackers"},
    "PUBLIC": {"ads", "trackers", "social"},
    "FOCUS": {"ads", "trackers", "social", "streaming"},
    "LOCKDOWN": {"ads", "trackers", "social", "streaming"},
}


class Decision:
    __slots__ = ("status", "category", "source", "block", "nxdomain")

    def __init__(self, status="ALLOWED", category=None, source=None, block=False, nxdomain=False):
        self.status, self.category, self.source, self.block, self.nxdomain = status, category, source, block, nxdomain


class FilterResolver(BaseResolver):
    def __init__(self, svc: "DNSFilterService") -> None:
        self.svc = svc

    def resolve(self, request, handler):  # chamado nas threads do dnslib
        client = None
        try:
            client = handler.client_address[0]
        except Exception:  # noqa: BLE001
            pass
        return self.svc.handle(request, client)


class DNSFilterService:
    def __init__(self) -> None:
        self.servers: list[DNSServer] = []
        self.running = False
        self.error: str | None = None
        self.started_at: float | None = None
        self._cache: "OrderedDict[tuple[str, int], tuple[float, bytes]]" = OrderedDict()
        self._cache_lock = threading.Lock()
        self._http: httpx.Client | None = None
        self.settings: dict = {}
        self.custom_block: set[str] = set()
        self.custom_allow: set[str] = set()
        self.focus_domains: set[str] = set()
        self.focus_active = False
        self.force_doh = False  # ativado pela regra de firewall "Force DNS through SecureDeck"
        self.latency_ms: float | None = None
        self.queries_total = 0
        self._udp_port: int | None = None
        # saúde do upstream: falhas seguidas fazem o SystemDNS devolver o DNS original do Windows
        self._ip_lock = threading.Lock()
        self._ip_domains: "OrderedDict[str, set[str]]" = OrderedDict()
        self._health_lock = threading.Lock()
        self.up_fail_streak = 0
        self.up_fail_since: float | None = None
        self.up_last_ok: float | None = None
        self.up_last_error: str | None = None
        self.reload()

    # ------------------------------------------------------------------
    # Configuração
    def reload(self) -> None:
        keys = ("adblock_enabled", "phishing_enabled", "social_block", "upstream", "upstream_custom", "doh",
                "cache_size", "cache_ttl", "block_mode", "block_ip", "log_queries", "profile")
        self.settings = {k: get_setting(k) for k in keys}
        self.reload_custom()

    def reload_custom(self) -> None:
        rows = db.all("SELECT domain, kind FROM custom_domains")
        self.custom_block = domains.with_families({r["domain"] for r in rows if r["kind"] == "block"})
        self.custom_allow = {r["domain"] for r in rows if r["kind"] == "allow"}
        self.focus_domains = domains.with_families({r["domain"] for r in rows if r["kind"] == "focus"})

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._cache.clear()

    def active_categories(self) -> set[str]:
        cats = set(PROFILE_CATEGORIES.get(self.settings.get("profile", "HOME"), {"ads", "trackers"}))
        if not self.settings.get("adblock_enabled", True):
            cats -= {"ads", "trackers"}
        if self.settings.get("social_block"):
            cats.add("social")
        return cats

    # ------------------------------------------------------------------
    # Decisão
    def decide(self, domain: str) -> tuple[Decision, dict | None]:
        if domains.is_local_name(domain):
            return Decision(source="local"), None
        if domain == domains.FIREFOX_CANARY or domain.endswith("." + domains.FIREFOX_CANARY):
            return Decision("BLOCKED", "doh", "Firefox DoH canary", True, True), None
        # Uma sessão de foco é uma escolha explícita e temporária: vale mais que a whitelist
        if self.focus_active and domains.matches(domain, self.focus_domains):
            return Decision("BLOCKED", "focus", "Focus Mode", True), None
        if domains.matches(domain, self.custom_allow):
            return Decision(source="whitelist"), None
        if domains.matches(domain, domains.DOH_BYPASS):
            return Decision("BLOCKED", "doh", "DoH bypass protection", True), None
        if domains.matches(domain, self.custom_block):
            return Decision("BLOCKED", "custom", "Custom blocklist", True), None
        cats = self.active_categories()
        if "social" in cats and domains.matches(domain, domains.SOCIAL):
            return Decision("BLOCKED", "social", "Social media category", True), None
        if "streaming" in cats and domains.matches(domain, domains.STREAMING):
            return Decision("BLOCKED", "streaming", "Streaming category", True), None

        phishing_on = self.settings.get("phishing_enabled", True)
        if phishing_on:
            hit = lists.lookup(domain, {"phishing", "malware"})
            if hit:
                lid, cat, _ = hit
                analysis = threats.analyze(domain)
                ttype, score = threats.classify(analysis, cat)
                name = lists.meta.get(lid, {}).get("name", "threat feed")
                return Decision(ttype, cat, name, True), {"analysis": analysis, "type": ttype, "score": score,
                                                          "sources": [f"feed:{name}"]}
        ad_cats = cats & {"ads", "trackers"}
        if ad_cats:
            hit = lists.lookup(domain, ad_cats)
            if hit:
                lid, cat, _ = hit
                category = domains.ad_or_tracker(domain) if cat == "ads" else cat
                return Decision("BLOCKED", category, lists.meta.get(lid, {}).get("name"), True), None
        if phishing_on:
            analysis = threats.analyze(domain)
            if analysis["score"] >= SUSPICIOUS_THRESHOLD:
                ttype, score = threats.classify(analysis, None)
                info = {"analysis": analysis, "type": ttype, "score": score, "sources": ["heuristic"]}
                if score >= BLOCK_THRESHOLD:
                    return Decision(ttype, ttype.lower(), "Heuristic engine", True), info
                return Decision(source="heuristic (suspicious)"), {**info, "allowed": True}
        return Decision(), None

    SWITCHABLE_TTL = 10
    # Bloqueios de política (foco, perfil, manuais) somem quando o foco acaba ou o perfil muda. O cache do
    # Windows é limpo nessas mudanças; o TTL curto cobre só o cache próprio do navegador. Com 2 s, uma aba
    # aberta em um site bloqueado gerava ~3 consultas por segundo (A, AAAA e HTTPS) — 120 mil em uma noite.
    POLICY_BLOCK_TTL = 10

    def policy_switchable(self, domain: str) -> bool:
        """Domínios que o foco ou os perfis podem bloquear a qualquer momento."""
        return bool(domains.matches(domain, self.focus_domains) or domains.matches(domain, domains.SOCIAL)
                    or domains.matches(domain, domains.STREAMING))

    def policy_blocks(self, domain: str) -> bool:
        """Bloqueios que mudam com o perfil/foco/lista manual (sem listas nem heurística)."""
        if self.focus_active and domains.matches(domain, self.focus_domains):
            return True
        if domains.matches(domain, self.custom_allow):
            return False
        if domains.matches(domain, self.custom_block):
            return True
        cats = self.active_categories()
        return bool(("social" in cats and domains.matches(domain, domains.SOCIAL)) or
                    ("streaming" in cats and domains.matches(domain, domains.STREAMING)))

    # ------------------------------------------------------------------
    # IPs já entregues aos programas (para derrubar conexões abertas quando um domínio passa a ser bloqueado)
    IP_MAP_MAX = 20000

    def _remember_ips(self, domain: str, reply: DNSRecord) -> None:
        ips = [str(rr.rdata) for rr in reply.rr if rr.rtype in (QTYPE.A, QTYPE.AAAA)]
        if not ips:
            return
        with self._ip_lock:
            for ip in ips:
                doms = self._ip_domains.get(ip)
                if doms is None:
                    doms = self._ip_domains[ip] = set()
                else:
                    self._ip_domains.move_to_end(ip)
                if len(doms) < 32:
                    doms.add(domain)
            while len(self._ip_domains) > self.IP_MAP_MAX:
                self._ip_domains.popitem(last=False)

    def ips_now_blocked(self) -> tuple[list[str], list[str]]:
        """IPs que os programas receberam para domínios que agora estão bloqueados pela política.

        Retorna (exclusivos, compartilhados): exclusivos só serviram domínios bloqueados e podem ser
        barrados no firewall; compartilhados (CDNs) também servem sites liberados — só derrubamos a conexão.
        """
        with self._ip_lock:
            items = [(ip, set(d)) for ip, d in self._ip_domains.items()]
        cache: dict[str, bool] = {}
        exclusive, shared = [], []
        for ip, doms in items:
            flags = []
            for d in doms:
                if d not in cache:
                    cache[d] = self.policy_blocks(d)
                flags.append(cache[d])
            if all(flags):
                exclusive.append(ip)
            elif any(flags):
                shared.append(ip)
        return exclusive, shared

    # ------------------------------------------------------------------
    # Respostas
    # Validade das respostas de bloqueio. Bloqueios que o usuário liga e desliga (foco, perfil,
    # lista manual) usam validade curta para que, ao liberar, navegadores e o Windows não fiquem
    # minutos usando o "bloqueado" guardado em cache.
    POLICY_CATEGORIES = {"focus", "social", "streaming", "custom"}

    def _block_reply(self, request: DNSRecord, nxdomain: bool, ttl: int = 60) -> DNSRecord:
        reply = request.reply()
        mode = self.settings.get("block_mode", "zero")
        qtype = request.q.qtype
        if nxdomain or mode == "nxdomain":
            reply.header.rcode = RCODE.NXDOMAIN
            return reply
        ip = self.settings.get("block_ip") if mode == "custom" else "0.0.0.0"
        if qtype == QTYPE.A:
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(ip or "0.0.0.0"), ttl=ttl))
        elif qtype == QTYPE.AAAA:
            reply.add_answer(RR(request.q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=ttl))
        return reply

    def _upstream(self, forced: bool) -> tuple[list[str], str | None]:
        key = self.settings.get("upstream", "cloudflare")
        if key == "custom":
            custom = (self.settings.get("upstream_custom") or "").strip()
            if custom.startswith("https://"):
                return [], custom
            return ([custom] if custom else UPSTREAMS["cloudflare"]["udp"]), None
        up = UPSTREAMS.get(key, UPSTREAMS["cloudflare"])
        use_doh = self.settings.get("doh", True) or forced
        doh = up["doh"] if use_doh else None
        if forced and not doh:
            doh = UPSTREAMS["cloudflare"]["doh"]
        return up["udp"], doh

    def _http_client(self) -> httpx.Client:
        if self._http is None:
            # trust_env=False: DoH vai direto ao resolvedor, sem proxy do sistema
            self._http = httpx.Client(timeout=4, trust_env=False, headers={"accept": "application/dns-message"})
        return self._http

    def forward(self, request: DNSRecord, force_doh: bool | None = None) -> bytes:
        forced = self.force_doh if force_doh is None else force_doh
        udp_servers, doh = self._upstream(forced)
        # dnslib devolve bytearray; o httpx trata bytearray como iterável de ints
        # ("object of type 'int' has no len()"), então o corpo precisa ser bytes.
        packet = bytes(request.pack())
        errors = []
        if doh:
            endpoints = [doh]
            if forced:  # sem UDP disponível: tenta os outros provedores DoH antes de falhar
                endpoints += [u["doh"] for u in UPSTREAMS.values() if u["doh"] and u["doh"] != doh]
            for url in endpoints:
                try:
                    r = self._http_client().post(url, content=packet,
                                                 headers={"content-type": "application/dns-message"})
                    r.raise_for_status()
                    return r.content
                except Exception as e:  # noqa: BLE001
                    errors.append(f"DoH {url.split('/')[2]}: {e}")
            if forced:
                raise RuntimeError("; ".join(errors))
        for ip in udp_servers:
            try:
                data = request.send(ip, 53, timeout=2.5)
                if DNSRecord.parse(data).header.tc:
                    data = request.send(ip, 53, tcp=True, timeout=3)
                return data
            except (socket.timeout, OSError) as e:
                errors.append(f"{ip}: {e}")
        raise RuntimeError("; ".join(errors) or "no upstream")

    # ------------------------------------------------------------------
    # Saúde do upstream
    def _upstream_ok(self) -> None:
        with self._health_lock:
            if self.up_fail_streak:
                log.info("Upstream DNS recovered after %d failures", self.up_fail_streak)
            self.up_fail_streak = 0
            self.up_fail_since = None
            self.up_last_ok = time.time()

    def _upstream_fail(self, e: Exception) -> None:
        with self._health_lock:
            self.up_fail_streak += 1
            self.up_last_error = str(e)[:300]
            if self.up_fail_streak == 1:
                self.up_fail_since = time.time()
                log.warning("Upstream DNS error: %r", e)

    def reset_health(self) -> None:
        with self._health_lock:
            self.up_fail_streak = 0
            self.up_fail_since = None

    def upstream_failing(self, min_failures: int = 5, min_seconds: float = 10) -> bool:
        """True quando o upstream falha seguidamente há algum tempo (sem nenhum sucesso no meio)."""
        with self._health_lock:
            return (self.up_fail_streak >= min_failures and self.up_fail_since is not None
                    and time.time() - self.up_fail_since >= min_seconds)

    def probe(self, require_doh: bool = False) -> tuple[bool, str | None]:
        """Resolve um nome real pelo upstream (sem cache). Usado antes de aplicar o DNS no Windows."""
        if config.TEST_MODE:
            return True, None
        try:
            data = self.forward(DNSRecord.question(PROBE_NAME), force_doh=require_doh)
            reply = DNSRecord.parse(data)
            if reply.header.rcode != RCODE.NOERROR or not reply.rr:
                return False, f"{PROBE_NAME}: {RCODE.get(reply.header.rcode)} / {len(reply.rr)} answers"
            self._upstream_ok()
            return True, None
        except Exception as e:  # noqa: BLE001
            return False, str(e)[:300]

    def _cache_get(self, key: tuple[str, int]) -> bytes | None:
        with self._cache_lock:
            item = self._cache.get(key)
            if not item:
                return None
            if item[0] < time.time():
                del self._cache[key]
                return None
            self._cache.move_to_end(key)
            return item[1]

    def _cache_put(self, key: tuple[str, int], data: bytes, reply: DNSRecord) -> None:
        size = int(self.settings.get("cache_size", 10000))
        if size <= 0 or reply.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN):
            return
        ttls = [rr.ttl for rr in reply.rr] or [60]
        ttl = max(5, min(min(ttls), int(self.settings.get("cache_ttl", 300))))
        with self._cache_lock:
            self._cache[key] = (time.time() + ttl, data)
            self._cache.move_to_end(key)
            while len(self._cache) > size:
                self._cache.popitem(last=False)

    def cache_entries(self) -> int:
        return len(self._cache)

    # ------------------------------------------------------------------
    SELF_TEST_NAME = "selftest.securedeck.internal"

    def handle(self, request: DNSRecord, client: str | None = None) -> DNSRecord:
        t0 = time.perf_counter()
        domain = domains.normalize(str(request.q.qname))
        qtype_id = request.q.qtype
        qtype = QTYPE.get(qtype_id, str(qtype_id))
        if domain in ("localhost", self.SELF_TEST_NAME):
            # respondido localmente, sem upstream e sem poluir o log
            reply = request.reply()
            if qtype_id == QTYPE.A:
                reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("127.0.0.1"), ttl=60))
            return reply
        decision, threat = self.decide(domain)
        cached = False

        if decision.block:
            reply = self._block_reply(request, decision.nxdomain,
                                      ttl=self.POLICY_BLOCK_TTL if decision.category in self.POLICY_CATEGORIES else 60)
        else:
            key = (domain, qtype_id)
            data = self._cache_get(key)
            cached = data is not None
            try:
                if data is None:
                    t_up = time.perf_counter()
                    data = self.forward(request)
                    self.latency_ms = round((time.perf_counter() - t_up) * 1000, 1)
                    self._upstream_ok()
                reply = DNSRecord.parse(data)
                reply.header.id = request.header.id
                if not cached:
                    self._cache_put(key, data, reply)
                self._remember_ips(domain, reply)
                if self.policy_switchable(domain):
                    # sites que o foco/perfil podem bloquear: validade curta no cache do navegador,
                    # para que o bloqueio valha em segundos quando o foco começar
                    for rr in reply.rr:
                        rr.ttl = min(rr.ttl, self.SWITCHABLE_TTL)
            except Exception as e:  # noqa: BLE001
                reply = request.reply()
                reply.header.rcode = RCODE.SERVFAIL
                decision.source = f"upstream error: {str(e)[:80]}"
                self._upstream_fail(e)

        ms = round((time.perf_counter() - t0) * 1000, 2)
        self.queries_total += 1
        if threat:
            threats.record(domain, threat["type"], threat["score"], threat["analysis"], threat["sources"],
                           "ALLOWED" if threat.get("allowed") else "BLOCKED", client)
        # PTR e consultas internas não poluem o log
        if qtype_id != QTYPE.PTR and decision.source != "local" and self.settings.get("log_queries", True):
            ts = time.time()
            db.log_dns(ts, domain, qtype, decision.status, decision.category, decision.source, ms)
            broker.publish_threadsafe("dns", {
                "time": datetime.fromtimestamp(ts).strftime("%H:%M:%S"), "domain": domain, "qtype": qtype,
                "status": decision.status, "category": decision.category, "source": decision.source,
                "ms": ms, "cached": cached,
            })
        return reply

    # ------------------------------------------------------------------
    # Ciclo de vida
    def start(self) -> None:
        if self.running:
            return
        self.servers, errors = [], []
        self._udp_port = None
        logger = DNSLogger(log="-request,-reply,-truncated,-error,-recv,-send,-data", prefix=False)
        listen = config.DNS_LISTEN if not config.TEST_MODE else [("127.0.0.1", 0)]
        for host, port in listen:
            for tcp in (False, True):
                try:
                    srv = DNSServer(FilterResolver(self), address=host, port=port, tcp=tcp, logger=logger)
                    srv.start_thread()
                    self.servers.append(srv)
                    if host == "127.0.0.1" and not tcp:
                        self._udp_port = srv.server.server_address[1]
                except OSError as e:
                    errors.append(f"{host}:{port}/{'tcp' if tcp else 'udp'}: {e}")
        ipv4_ok = any(s.server.server_address[0] == "127.0.0.1" for s in self.servers)
        self.running = ipv4_ok
        self.error = None if ipv4_ok else ("; ".join(errors) or "falha ao iniciar")
        self.started_at = time.time() if ipv4_ok else None
        if ipv4_ok:
            syslog.log("INFO", "adblock", "DNS server listening on 127.0.0.1:53" +
                       (" and [::1]:53" if len(self.servers) > 2 else ""))
        else:
            syslog.log("CRIT", "adblock", f"DNS server failed to start: {self.error}")

    def stop(self) -> None:
        for s in self.servers:
            try:
                s.stop()
                s.server.server_close()
            except Exception:
                pass
        self.servers = []
        self.running = False
        if self._http:
            self._http.close()
            self._http = None

    def restart(self) -> None:
        self.stop()
        self.clear_cache()
        self.reload()
        self.start()

    def udp_port(self) -> int | None:
        """Porta UDP IPv4 em uso (nos testes a porta é aleatória)."""
        return self._udp_port

    def self_test(self) -> float | None:
        """Mede o tempo de resposta do próprio resolvedor (System Status)."""
        port = self._udp_port
        if not port:
            return None
        try:
            t0 = time.perf_counter()
            DNSRecord.question(self.SELF_TEST_NAME).send("127.0.0.1", port, timeout=2)
            return round((time.perf_counter() - t0) * 1000, 1)
        except Exception:
            return None


service = DNSFilterService()


# ---------------------------------------------------------------------------
class SystemDNS:
    """Aponta o DNS dos adaptadores ativos do Windows para 127.0.0.1/::1 e restaura depois."""

    TARGET = ["127.0.0.1", "::1"]

    def __init__(self) -> None:
        self.last_error: str | None = None
        self.adapters: list[dict] = []

    def refresh(self) -> list[dict]:
        try:
            self.adapters = system.list_adapters()
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)[:200]
        return self.adapters

    @staticmethod
    def _points_to_us(a: dict) -> bool:
        return (a.get("v4") or [None])[0] == "127.0.0.1"

    def status(self) -> dict:
        applied = bool(get_setting("dns_applied"))
        on = [a["alias"] for a in self.adapters if self._points_to_us(a)]
        off = [a["alias"] for a in self.adapters if not self._points_to_us(a)]
        return {"applied": applied, "admin": system.is_admin(), "protected_adapters": on,
                "unprotected_adapters": off, "error": self.last_error}

    def apply(self, require_doh: bool = False, probe: bool = True) -> dict:
        """Aponta os adaptadores para o SecureDeck — só depois de confirmar que o upstream responde,
        para nunca deixar o computador sem internet."""
        if not system.is_admin():
            self.last_error = "Administrator rights required to change Windows DNS settings"
            raise PermissionError(self.last_error)
        if not service.running:
            raise RuntimeError("DNS server is not running")
        if probe:
            ok, err = service.probe(require_doh)
            if not ok:
                self.last_error = f"Upstream DNS test failed ({'DoH' if require_doh else 'DoH/UDP'}): {err}"
                raise RuntimeError(self.last_error)
        original: dict = get_setting("dns_original") or {}
        changed = []
        for a in self.refresh():
            key = str(a["index"])
            if self._points_to_us(a):
                continue
            if key not in original:
                original[key] = {"alias": a["alias"], "static4": a.get("static4") or "", "static6": a.get("static6") or ""}
            system.set_dns(a["index"], self.TARGET)
            changed.append(a["alias"])
        set_setting("dns_original", original)
        set_setting("dns_applied", True)
        system.flush_dns_cache()
        self.last_error = None
        self.refresh()
        if changed:
            syslog.log("INFO", "adblock", f"Windows DNS now points to SecureDeck on: {', '.join(changed)}")
        elif self.adapters:
            syslog.log("INFO", "adblock", "Windows DNS protection active on: "
                                          f"{', '.join(a['alias'] for a in self.adapters if self._points_to_us(a))}")
        else:
            syslog.log("INFO", "adblock", "Windows DNS protection enabled — no network adapter connected yet; "
                                          "adapters are protected as soon as they connect")
        return self.status()

    def restore(self) -> dict:
        self.last_error = None
        original: dict = get_setting("dns_original") or {}
        restored = []
        for a in self.refresh() or []:
            key = str(a["index"])
            if not self._points_to_us(a) and key not in original:
                continue
            o = original.get(key, {})
            servers = [s for s in ((o.get("static4") or "") + "," + (o.get("static6") or "")).replace(" ", ",").split(",")
                       if s and s not in self.TARGET]
            try:
                if servers:
                    system.set_dns(a["index"], servers)
                else:
                    system.reset_dns(a["index"])
                restored.append(a["alias"])
            except Exception as e:  # noqa: BLE001
                self.last_error = str(e)[:200]
        set_setting("dns_original", {})
        set_setting("dns_applied", False)
        system.flush_dns_cache()
        self.refresh()
        if restored:
            syslog.log("INFO", "adblock", f"Windows DNS restored on: {', '.join(restored)}")
        return self.status()

    def guard(self) -> bool:
        """Chamado a cada poucos segundos: se o resolvedor parou ou o upstream não responde,
        devolve o DNS original do Windows para manter a internet funcionando. True = restaurou."""
        if not get_setting("dns_applied"):
            return False
        if not service.running:
            reason = "DNS server down"
        elif service.upstream_failing():
            reason = f"upstream DNS not responding ({service.up_last_error or 'unknown error'})"
        else:
            return False
        self.restore()
        service.reset_health()
        self.last_error = reason[:200]
        syslog.log("WARN", "adblock", f"{reason[:200]} — Windows DNS restored to keep the internet working; "
                                      "SecureDeck will re-enable it when the upstream recovers")
        return True

    def watch(self, require_doh: bool = False) -> None:
        """Chamado periodicamente: protege adaptadores novos (Wi-Fi/Ethernet conectados depois)."""
        if not get_setting("dns_applied"):
            self.refresh()
            return
        if system.is_admin():
            self.refresh()
            if any(not self._points_to_us(a) for a in self.adapters):
                try:
                    self.apply(require_doh)
                except Exception:
                    pass


system_dns = SystemDNS()
