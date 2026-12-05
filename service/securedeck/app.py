"""API Gateway do SecureDeck (FastAPI) — RF14.

Um único processo em segundo plano, com cada funcionalidade isolada em um
módulo. A interface da bandeja conversa com ele por HTTP e WebSocket em
127.0.0.1:8000, autenticada por JWT.
"""
from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from fastapi import Body, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from . import __version__, auth, config, domains, stats, syslog
from .auth import AuthDep
from .db import DEFAULT_SETTINGS, db, get_setting, set_setting
from .events import broker
from .modules import network
from .modules.blocklists import manager as lists
from .modules.dnsfilter import UPSTREAMS, service as dns, system_dns
from .modules.firewall import PROFILES, firewall
from .modules.focus import focus
from .modules.threat import BRANDS, HEURISTIC_RULES, analyze_domain, engine as threat_engine
from .winsys import system

log = logging.getLogger("securedeck")
_bg_tasks: list[asyncio.Task] = []


# ---------------------------------------------------------------------------
# Orquestração
_policy_fp: tuple | None = None


def _policy_fingerprint() -> tuple:
    return (dns.focus_active, frozenset(dns.focus_domains) if dns.focus_active else frozenset(),
            frozenset(dns.active_categories() & {"social", "streaming"}), frozenset(dns.custom_block),
            frozenset(dns.custom_allow))


def apply_dns_state() -> None:
    """Recarrega a configuração do resolvedor (perfil, foco, categorias, DoH forçado).

    Se a política passou a bloquear algo novo, agenda a aplicação imediata (enforce_policy):
    cache de DNS do Windows limpo e conexões já abertas com esses sites derrubadas."""
    global _policy_fp
    dns.reload()
    dns.focus_active = focus.blocking()
    if focus.blocking() and focus.settings().get("blockSocial"):
        dns.focus_domains = dns.focus_domains | domains.SOCIAL
    dns.force_doh = firewall.force_dns_active()
    # o cache só guarda respostas de domínios liberados (a decisão vem antes dele):
    # basta limpá-lo quando o servidor upstream muda
    up = (dns.settings.get("upstream"), dns.settings.get("upstream_custom"), dns.settings.get("doh"))
    if up != getattr(apply_dns_state, "_upstream", up):
        dns.clear_cache()
    apply_dns_state._upstream = up  # type: ignore[attr-defined]
    fp = _policy_fingerprint()
    changed = _policy_fp is not None and fp != _policy_fp
    _policy_fp = fp
    if changed:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        _bg_tasks.append(loop.create_task(enforce_policy()))


_enforce_lock = asyncio.Lock()
_enforce_gen = 0
ENFORCE_WINDOW_S = 30


IPV6_RESET_S = 4


def _reset_ipv6(shared: list[str]) -> int:
    """Trava por alguns segundos os IPv6 compartilhados com sites recém-bloqueados (ver firewall.reset_ips)."""
    v6 = [ip for ip in shared if ":" in ip]
    if not v6:
        return 0
    firewall.reset_ips = v6
    firewall.reset_until = time.time() + IPV6_RESET_S

    async def _lift() -> None:
        await asyncio.sleep(IPV6_RESET_S + 0.5)
        if time.time() >= firewall.reset_until and firewall.reset_ips:
            firewall.reset_ips = []
            request_fw_sync()

    asyncio.get_running_loop().create_task(_lift())
    return len(v6)


async def enforce_policy() -> None:
    """Faz uma mudança de política valer na hora, nos dois sentidos.

    Ao BLOQUEAR algo novo (foco iniciado, perfil mais restritivo, bloqueio manual):
      1. limpa o cache de DNS do Windows (os programas voltam a perguntar ao SecureDeck);
      2. derruba as conexões TCP abertas com IPs desses sites;
      3. por ~30 s barra no firewall os IPs exclusivos desses sites e o QUIC (UDP 443), para que
         navegadores com DNS em cache não reconectem; depois repete a limpeza e libera.
    Ao LIBERAR (foco parado, perfil menos restritivo): limpa o cache de DNS e remove na hora
    qualquer trava temporária que ainda esteja ativa."""
    global _enforce_gen
    if config.TEST_MODE:
        return
    _enforce_gen += 1
    gen = _enforce_gen
    async with _enforce_lock:
        try:
            await asyncio.to_thread(system.flush_dns_cache)
            if not system.is_admin():
                return
            exclusive, shared = await asyncio.to_thread(dns.ips_now_blocked)
            if not exclusive and not shared:
                if firewall.temp_block_until > time.time() or firewall.temp_block_ips or firewall.reset_ips:
                    firewall.temp_block_ips = []
                    firewall.temp_block_until = 0.0
                    firewall.reset_ips = []
                    request_fw_sync()
                    syslog.log("INFO", "adblock", "Blocks lifted — temporary firewall hold removed")
                return
            firewall.temp_block_ips = exclusive
            firewall.temp_block_until = time.time() + ENFORCE_WINDOW_S
            v6 = _reset_ipv6(shared)
            request_fw_sync()
            killed = await asyncio.to_thread(system.kill_tcp_connections, exclusive + shared)
            syslog.log("INFO", "adblock", f"New blocks enforced: {killed} open connections reset, "
                                          f"{len(exclusive)} IPs held for {ENFORCE_WINDOW_S} s"
                                          + (f", {v6} shared IPv6 sessions reset" if v6 else ""))
        except Exception as e:  # noqa: BLE001
            log.exception("enforce_policy failed")
            syslog.log("WARN", "adblock", f"Could not enforce new blocks immediately: {str(e)[:150]}")
            return
    await asyncio.sleep(ENFORCE_WINDOW_S)
    if gen != _enforce_gen:
        return  # a política mudou de novo no meio do caminho; a chamada mais nova assume
    try:
        await asyncio.to_thread(system.flush_dns_cache)
        exclusive, shared = await asyncio.to_thread(dns.ips_now_blocked)
        await asyncio.to_thread(system.kill_tcp_connections, exclusive + shared)
        if _reset_ipv6(shared):
            request_fw_sync()
    except Exception:  # noqa: BLE001
        log.exception("enforce_policy second pass failed")
    if gen == _enforce_gen and time.time() >= firewall.temp_block_until:
        firewall.temp_block_ips = []
        firewall.temp_block_until = 0.0
        request_fw_sync()


_fw_sync_task: asyncio.Task | None = None
_fw_dirty = False


def request_fw_sync() -> None:
    """Agenda a sincronização do Windows Firewall em segundo plano. Pedidos seguidos (ex.: vários
    cliques de perfil) são agrupados: aplica-se só o estado final."""
    global _fw_sync_task, _fw_dirty
    _fw_dirty = True
    if _fw_sync_task is None or _fw_sync_task.done():
        _fw_sync_task = asyncio.get_running_loop().create_task(_fw_sync_loop())


async def _fw_sync_loop() -> None:
    global _fw_dirty
    firewall.syncing = True
    err = None
    try:
        while _fw_dirty:
            _fw_dirty = False
            await broker.publish("firewall", {"profile": firewall.profile(), **firewall.status()})
            err = await sync_firewall()
    finally:
        firewall.syncing = False
    await broker.publish("firewall", {"profile": firewall.profile(), **firewall.status(), "sync_error": err})


async def sync_firewall() -> str | None:
    if not system.is_admin():
        return "Administrator rights required"
    try:
        await asyncio.to_thread(firewall.sync)
        apply_dns_state()
        return None
    except Exception as e:  # noqa: BLE001
        return str(e)[:300]


async def try_enable_system_dns(attempts: int = 1, delay: float = 5.0, quiet: bool = False) -> bool:
    """Aponta o DNS do Windows para o SecureDeck após testar o upstream. Nunca deixa sem internet:
    se o teste falhar, o Windows continua com o DNS original e tentamos de novo mais tarde."""
    if config.TEST_MODE or not system.is_admin() or not get_setting("system_dns_enabled"):
        return False
    if get_setting("dns_applied"):
        return True
    err = None
    for i in range(attempts):
        try:
            await asyncio.to_thread(system_dns.apply, firewall.force_dns_wanted())
            await sync_firewall()
            return True
        except Exception as e:  # noqa: BLE001
            err = e
            if i + 1 < attempts:
                await asyncio.sleep(delay)
    if not quiet:
        syslog.log("WARN", "adblock", f"Windows DNS left unchanged — {str(err)[:220]}. Retrying every minute.")
    return False


KILL_SWITCH_GRACE_S = 30


def network_cut_on_purpose() -> bool:
    return bool(get_setting("kill_switch")) or time.time() - firewall.kill_switch_changed < KILL_SWITCH_GRACE_S


async def _dns_guard() -> None:
    """A cada 5 s: se o resolvedor ou o upstream falharem, devolve o DNS original do Windows."""
    while True:
        try:
            if network_cut_on_purpose():
                # Kill Switch ligado (ou acabou de ser desligado): a falta de internet é intencional;
                # não conta como defeito do upstream nem devolve o DNS do Windows
                dns.reset_health()
            elif await asyncio.to_thread(system_dns.guard):
                await sync_firewall()  # retira a regra "Force DNS" junto com o DNS do Windows
        except Exception as e:  # noqa: BLE001
            log.exception("DNS guard error: %s", e)
        await asyncio.sleep(5)


_hosts_overrides: list[dict] = []
SINKHOLES = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def check_hosts_overrides() -> list[dict]:
    """Entradas do arquivo hosts que apontam domínios bloqueados para um IP real.

    O arquivo hosts é consultado pelo Windows antes de qualquer servidor DNS, então uma linha como
    "142.250.1.1 www.youtube.com" contornaria o bloqueio. O SecureDeck avisa no log quando isso aparece."""
    global _hosts_overrides
    found = []
    for ip, name in system.read_hosts():
        if ip in SINKHOLES or not domains.is_valid(name):
            continue
        decision, _ = dns.decide(name)
        if decision.block:
            found.append({"domain": name, "ip": ip, "blocked_by": decision.source})
    new = [f for f in found if f not in _hosts_overrides]
    if new:
        names = ", ".join(f"{f['domain']} -> {f['ip']}" for f in new[:5])
        syslog.log("WARN", "adblock", f"Hosts file overrides a SecureDeck block ({names}). "
                                      "Remove these lines from C:\\Windows\\System32\\drivers\\etc\\hosts")
    _hosts_overrides = found
    return found


async def _periodic() -> None:
    last_list_check = 0.0
    last_purge = 0.0
    last_dns_retry = time.time()
    while True:
        try:
            await asyncio.to_thread(system_dns.watch, firewall.force_dns_wanted())
            await asyncio.to_thread(check_hosts_overrides)
            now = time.time()
            if now - last_dns_retry > 60 and not get_setting("dns_applied"):
                last_dns_retry = now
                if await try_enable_system_dns(quiet=True):
                    syslog.log("INFO", "adblock", "Upstream DNS reachable again — SecureDeck protection re-enabled")
            if now - last_list_check > 3600 and lists.autoupdate_enabled() and not config.TEST_MODE:
                last_list_check = now
                await asyncio.to_thread(lists.update_all)
            if now - last_purge > 6 * 3600:
                last_purge = now
                n = await asyncio.to_thread(stats.purge, int(get_setting("log_retention_days")))
                if n:
                    syslog.log("INFO", "system", f"Log retention: {n:,} old DNS entries removed")
        except Exception as e:  # noqa: BLE001
            log.exception("Periodic task error")
            syslog.log("WARN", "system", f"Periodic task error: {e}")
        await asyncio.sleep(30)


async def _startup_heavy() -> None:
    """Carrega listas e aplica proteção sem atrasar a abertura da API."""
    await asyncio.to_thread(lists.load_from_disk)
    await asyncio.to_thread(threat_engine.reevaluate_stored)
    if system.is_admin():
        await sync_firewall()  # primeiro sem DNS aplicado: a regra "Force DNS" ainda não entra
        # na inicialização do Windows a rede pode demorar: até 6 tentativas (30 s)
        kept = bool(get_setting("dns_applied"))
        if await try_enable_system_dns(attempts=6, delay=5) and kept:
            await asyncio.to_thread(system_dns.refresh)
            on = [a["alias"] for a in system_dns.adapters if system_dns._points_to_us(a)]
            syslog.log("INFO", "adblock", "Windows DNS protection active since startup on: " + (", ".join(on) or "-"))
    else:
        syslog.log("WARN", "system", "Running without administrator rights — Windows DNS and Firewall are read-only")
    if not config.TEST_MODE and lists.autoupdate_enabled():
        await asyncio.to_thread(lists.update_all)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.open()
    broker.bind_loop(asyncio.get_running_loop())
    auth.api_key()
    lists.seed()
    firewall.seed()
    focus.seed()
    focus.restore()
    focus.on_change = apply_dns_state
    syslog.log("INFO", "gateway", f"SecureDeck Service {__version__} started (admin: {system.is_admin()})")
    network.monitor.start()
    focus.start_loop()
    apply_dns_state()
    dns.start()
    system_dns.refresh()
    _bg_tasks.append(asyncio.create_task(_startup_heavy()))
    _bg_tasks.append(asyncio.create_task(_periodic()))
    _bg_tasks.append(asyncio.create_task(_dns_guard()))
    yield
    for t in _bg_tasks:
        t.cancel()
    _bg_tasks.clear()
    await focus.stop_loop()
    await network.monitor.stop()
    if get_setting("dns_applied"):
        # mantém a internet funcionando com o serviço parado; reaplica na próxima inicialização
        await asyncio.to_thread(system_dns.restore)
        set_setting("system_dns_enabled", True)
        if system.is_admin():
            try:
                await asyncio.to_thread(firewall.sync)
            except Exception:
                pass
    dns.stop()
    syslog.log("INFO", "gateway", "SecureDeck Service stopped")
    db.close()


app = FastAPI(title="SecureDeck API", version=__version__,
              description="API local do SecureDeck — disponível apenas em 127.0.0.1", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=config.ALLOWED_ORIGINS, allow_methods=["*"], allow_headers=["*"])


def bad_request(e: Exception) -> HTTPException:
    return HTTPException(400, str(e))


def as_bool(v: Any) -> bool:
    """Booleano tolerante: aceita true/false, 1/0, "true"/"false", "on"/"off"."""
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "on", "yes", "sim")
    return bool(v)


@app.exception_handler(ValueError)
@app.exception_handler(TypeError)
async def _invalid_input(_request, exc: Exception):
    """Entrada inválida (número em texto, tipo errado...) vira 400 com a explicação, nunca erro 500."""
    from fastapi.responses import JSONResponse

    return JSONResponse({"detail": f"Valor inválido: {exc}"}, status_code=400)


@app.exception_handler(LookupError)
async def _not_found(_request, exc: Exception):
    from fastapi.responses import JSONResponse

    return JSONResponse({"detail": f"Item não encontrado: {exc}"}, status_code=404)


@app.exception_handler(sqlite3.IntegrityError)
async def _conflict(_request, exc: Exception):
    from fastapi.responses import JSONResponse

    return JSONResponse({"detail": "Este item já existe ou conflita com outro"}, status_code=409)


# ---------------------------------------------------------------------------
# Públicos
@app.get("/health", tags=["gateway"])
async def health() -> dict:
    return {"ok": True, "version": __version__}


@app.post("/auth/token", tags=["auth"])
async def token(payload: dict = Body(...)) -> dict:
    return auth.issue_token(str(payload.get("api_key", "")))


# ---------------------------------------------------------------------------
# Gateway / sistema
@app.get("/status", tags=["gateway"], dependencies=[AuthDep])
async def status() -> dict:
    t_start = time.perf_counter()
    dns_ms = await asyncio.to_thread(dns.self_test) if dns.running else None
    t_after_dns = time.perf_counter()
    admin = system.is_admin()
    fw = firewall.status()

    # Latência real de cada módulo = tempo para responder a uma verificação interna de saúde
    def timed(fn) -> float:
        t = time.perf_counter()
        fn()
        return round((time.perf_counter() - t) * 1000, 2)

    import psutil

    net_ms = timed(psutil.net_io_counters)
    threat_ms = timed(lambda: analyze_domain("status-probe-check.securedeck.internal"))
    fw_ms = timed(firewall.rules)
    focus_ms = timed(focus.state)

    def mod(name, route, ok, ms=None, detail=None, pending=False):
        st = "Active" if ok else ("Pending" if pending else "Stopped")
        return {"name": name, "route": route, "status": st, "latency_ms": ms, "detail": detail}

    modules = [
        mod("Network Monitor", "/network", network.monitor.latest is not None, net_ms),
        mod("AdBlock Service", "/adblock", dns.running, dns_ms, dns.error),
        mod("Threat Detection", "/threat", dns.running and get_setting("phishing_enabled"), threat_ms,
            None if get_setting("phishing_enabled") else "disabled"),
        mod("Firewall Service", "/firewall", admin and fw["error"] is None, fw_ms,
            fw["error"] or (None if admin else "requires administrator")),
        mod("Focus Service", "/focus", focus._task is not None and not focus._task.done(), focus_ms),
        mod("API Gateway", ":8000", True,
            round(((time.perf_counter() - t_after_dns) + (t_after_dns - t_start if dns_ms is None else 0)) * 1000, 2)),
    ]
    return {
        "version": __version__, "admin": admin, "ws_clients": broker.client_count, "modules": modules,
        "dns": {"running": dns.running, "error": dns.error, "upstream_ms": dns.latency_ms, "cache": dns.cache_entries(),
                "queries": dns.queries_total, "system": system_dns.status(), "force_doh": dns.force_doh},
        "firewall": fw, "profile": firewall.profile(), "kill_switch": bool(get_setting("kill_switch")),
        "hosts_overrides": _hosts_overrides,
        "lists": {"total": lists.unique_total, "active": lists.active_count(), "updating": lists.updating},
    }


@app.get("/logs", tags=["gateway"], dependencies=[AuthDep])
async def logs(limit: int = 50) -> dict:
    return {"logs": syslog.recent(min(max(limit, 1), 500))}


@app.post("/modules/{name}/restart", tags=["gateway"], dependencies=[AuthDep])
async def restart_module(name: str) -> dict:
    if name == "adblock":
        await asyncio.to_thread(dns.restart)
        apply_dns_state()
    elif name == "threat":
        threat_engine._cache.clear()
        await asyncio.to_thread(lists.load_from_disk)
    elif name == "firewall":
        err = await sync_firewall()
        if err:
            raise HTTPException(409, err)
    elif name == "network":
        await network.monitor.stop()
        network.monitor.start()
    elif name == "focus":
        await focus.stop_loop()
        focus.start_loop()
    elif name != "gateway":
        raise HTTPException(404, "Módulo desconhecido")
    syslog.log("INFO", "gateway", f"Module '{name}' restarted")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Rede
app.include_router(network.router, dependencies=[AuthDep])


# ---------------------------------------------------------------------------
# Estatísticas e Dashboard
@app.get("/stats/summary", tags=["stats"], dependencies=[AuthDep])
async def stats_summary() -> dict:
    return await asyncio.to_thread(stats.summary)


@app.get("/dns/log", tags=["adblock"], dependencies=[AuthDep])
async def dns_log(limit: int = 50, status: str | None = None) -> dict:
    return {"entries": await asyncio.to_thread(stats.dns_log, min(max(limit, 1), 500), status)}


QUICK_KEYS = ("adblock", "phishing", "social", "focus", "killswitch", "autoupdate")


def quick_state() -> dict:
    return {
        "adblock": bool(get_setting("adblock_enabled")),
        "phishing": bool(get_setting("phishing_enabled")),
        "social": bool(get_setting("social_block")),
        "focus": focus.phase != "IDLE",
        "killswitch": bool(get_setting("kill_switch")),
        "autoupdate": bool(get_setting("autoupdate_lists")),
    }


@app.get("/quick", tags=["stats"], dependencies=[AuthDep])
async def quick() -> dict:
    return quick_state()


@app.post("/quick/{key}", tags=["stats"], dependencies=[AuthDep])
async def quick_toggle(key: str, payload: dict = Body(...)) -> dict:
    if key not in QUICK_KEYS:
        raise HTTPException(404, "Controle desconhecido")
    on = as_bool(payload.get("enabled"))
    error = None
    if key == "adblock":
        set_setting("adblock_enabled", on)
        syslog.log("INFO", "adblock", f"AdBlock {'enabled' if on else 'disabled'}")
    elif key == "phishing":
        set_setting("phishing_enabled", on)
        syslog.log("INFO", "threat", f"Phishing/malware detection {'enabled' if on else 'disabled'}")
    elif key == "social":
        set_setting("social_block", on)
        syslog.log("INFO", "adblock", f"Social media block {'enabled' if on else 'disabled'}")
    elif key == "focus":
        focus.start() if on else focus.stop()
    elif key == "killswitch":
        firewall.set_kill_switch(on)
        error = await sync_firewall()
        if error and on:
            firewall.set_kill_switch(False)
    elif key == "autoupdate":
        set_setting("autoupdate_lists", on)
        if on:
            asyncio.create_task(asyncio.to_thread(lists.update_all))
    apply_dns_state()
    state = quick_state()
    await broker.publish("quick", state)
    if error:
        raise HTTPException(409, error)
    return state


# ---------------------------------------------------------------------------
# AdBlock / DNS
@app.get("/adblock/stats", tags=["adblock"], dependencies=[AuthDep])
async def adblock_stats() -> dict:
    s = await asyncio.to_thread(stats.summary)
    return {"total_domains": lists.unique_total, "blocked_today": s["blocked_today"], "allowed_today": s["allowed_today"],
            "blocked_trend": s["blocked_trend"], "active_lists": lists.active_count(), "updating": lists.updating,
            "enabled": bool(get_setting("adblock_enabled"))}


@app.post("/adblock/toggle", tags=["adblock"], dependencies=[AuthDep])
async def adblock_toggle(payload: dict = Body(...)) -> dict:
    return await quick_toggle("adblock", payload)


@app.get("/adblock/top-blocked", tags=["adblock"], dependencies=[AuthDep])
async def adblock_top() -> dict:
    return {"domains": await asyncio.to_thread(stats.top_blocked, 10)}


@app.get("/adblock/lists", tags=["adblock"], dependencies=[AuthDep])
async def lists_get() -> dict:
    return {"lists": lists.rows(), "total": lists.unique_total, "updating": lists.updating}


@app.post("/adblock/lists", tags=["adblock"], dependencies=[AuthDep])
async def lists_add(payload: dict = Body(...)) -> dict:
    try:
        row = lists.add(str(payload.get("name", "")), str(payload.get("url", "")), str(payload.get("category", "ads")))
    except Exception as e:  # noqa: BLE001
        raise bad_request(e)
    syslog.log("INFO", "adblock", f"Blocklist source added: {row['name']}")
    asyncio.create_task(asyncio.to_thread(lists.update_all, True, row["id"]))
    return row


@app.patch("/adblock/lists/{list_id}", tags=["adblock"], dependencies=[AuthDep])
async def lists_patch(list_id: int, payload: dict = Body(...)) -> dict:
    lists.set_enabled(list_id, as_bool(payload.get("enabled")))
    await asyncio.to_thread(lists.update_all, False, list_id)
    dns.clear_cache()
    return {"ok": True}


@app.delete("/adblock/lists/{list_id}", tags=["adblock"], dependencies=[AuthDep])
async def lists_delete(list_id: int) -> dict:
    await asyncio.to_thread(lists.remove, list_id)
    dns.clear_cache()
    return {"ok": True}


@app.post("/adblock/lists/reload", tags=["adblock"], dependencies=[AuthDep])
async def lists_reload(payload: dict = Body(default={})) -> dict:
    result = await asyncio.to_thread(lists.update_all, as_bool(payload.get("force", True)))
    dns.clear_cache()
    return result


@app.get("/adblock/custom", tags=["adblock"], dependencies=[AuthDep])
async def custom_get() -> dict:
    rows = db.all("SELECT domain, kind, added FROM custom_domains WHERE kind IN ('block','allow') ORDER BY added DESC")
    return {"block": [r for r in rows if r["kind"] == "block"], "allow": [r for r in rows if r["kind"] == "allow"]}


def _clean_domain(raw: str) -> str:
    d = domains.normalize(raw.replace("https://", "").replace("http://", "").split("/")[0])
    if d.startswith("*."):
        d = d[2:]
    if not domains.is_valid(d):
        raise HTTPException(400, f"Domínio inválido: {raw}")
    return d


@app.post("/adblock/custom", tags=["adblock"], dependencies=[AuthDep])
async def custom_add(payload: dict = Body(...)) -> dict:
    kind = payload.get("kind")
    if kind not in ("block", "allow"):
        raise HTTPException(400, "kind deve ser 'block' ou 'allow'")
    d = _clean_domain(str(payload.get("domain", "")))
    other = "allow" if kind == "block" else "block"
    db.execute("DELETE FROM custom_domains WHERE domain = ? AND kind = ?", (d, other))
    db.execute("INSERT OR REPLACE INTO custom_domains(domain, kind, added) VALUES (?,?,?)", (d, kind, time.time()))
    syslog.log("INFO", "adblock", f"{'Blocked' if kind == 'block' else 'Whitelisted'} domain: {d}")
    apply_dns_state()
    return {"domain": d, "kind": kind}


@app.delete("/adblock/custom", tags=["adblock"], dependencies=[AuthDep])
async def custom_delete(domain: str, kind: str) -> dict:
    cur = db.execute("DELETE FROM custom_domains WHERE domain = ? AND kind = ?", (domain, kind))
    if cur.rowcount:
        syslog.log("INFO", "adblock", f"Removed from {'blocklist' if kind == 'block' else 'whitelist'}: {domain}")
    apply_dns_state()
    return {"ok": True}


DNS_SETTING_KEYS = ("upstream", "upstream_custom", "doh", "cache_size", "cache_ttl", "block_mode", "block_ip",
                    "log_queries", "log_retention_days", "system_dns_enabled")


@app.get("/dns/settings", tags=["adblock"], dependencies=[AuthDep])
async def dns_settings_get() -> dict:
    return {"settings": {k: get_setting(k) for k in DNS_SETTING_KEYS},
            "upstreams": {k: v["label"] for k, v in UPSTREAMS.items()},
            "force_doh": dns.force_doh, "cache_entries": dns.cache_entries(), "port": 53}


@app.put("/dns/settings", tags=["adblock"], dependencies=[AuthDep])
async def dns_settings_put(payload: dict = Body(...)) -> dict:
    import ipaddress
    s = {k: payload[k] for k in DNS_SETTING_KEYS if k in payload}
    if "upstream" in s and s["upstream"] not in (*UPSTREAMS, "custom"):
        raise HTTPException(400, "Upstream inválido")
    if s.get("upstream") == "custom" or "upstream_custom" in s:
        val = str(s.get("upstream_custom", get_setting("upstream_custom"))).strip()
        if (s.get("upstream", get_setting("upstream")) == "custom") and not val.startswith("https://"):
            try:
                ipaddress.ip_address(val)
            except ValueError:
                raise HTTPException(400, "Servidor personalizado: informe um IP ou URL https:// de DoH")
    if "block_mode" in s and s["block_mode"] not in ("zero", "nxdomain", "custom"):
        raise HTTPException(400, "Modo de bloqueio inválido")
    if "block_ip" in s:
        try:
            ipaddress.IPv4Address(str(s["block_ip"]))
        except ValueError:
            raise HTTPException(400, "IP de bloqueio inválido")
    for k in ("doh", "log_queries", "system_dns_enabled"):
        if k in s:
            s[k] = as_bool(s[k])
    if "cache_size" in s:
        s["cache_size"] = max(0, min(50000, int(s["cache_size"])))
    if "cache_ttl" in s:
        s["cache_ttl"] = max(5, min(86400, int(s["cache_ttl"])))
    if "log_retention_days" in s:
        s["log_retention_days"] = max(1, min(90, int(s["log_retention_days"])))
    for k, v in s.items():
        set_setting(k, v)
    if "system_dns_enabled" in s and system.is_admin():
        try:
            if s["system_dns_enabled"]:
                await asyncio.to_thread(system_dns.apply, firewall.force_dns_wanted())
            else:
                await asyncio.to_thread(system_dns.restore)
            await sync_firewall()
        except Exception as e:  # noqa: BLE001
            raise HTTPException(409, str(e))
    apply_dns_state()
    syslog.log("INFO", "adblock", "DNS configuration saved")
    return await dns_settings_get()


@app.post("/dns/settings/reset", tags=["adblock"], dependencies=[AuthDep])
async def dns_settings_reset() -> dict:
    for k in DNS_SETTING_KEYS:
        if k != "system_dns_enabled":
            set_setting(k, DEFAULT_SETTINGS[k])
    apply_dns_state()
    return await dns_settings_get()


@app.get("/dns/system", tags=["adblock"], dependencies=[AuthDep])
async def dns_system() -> dict:
    await asyncio.to_thread(system_dns.refresh)
    return {**system_dns.status(), "adapters": system_dns.adapters}


# ---------------------------------------------------------------------------
# Ameaças
TYPE_COLORS = {"PHISHING": "#BC8CFF", "MALWARE": "#F85149", "SUSPICIOUS": "#D29922"}


def _threat_row(r: dict) -> dict:
    r = dict(r)
    for k in ("tags", "sources", "analysis"):
        r[k] = json.loads(r[k]) if isinstance(r[k], str) else r[k]
    r["time"] = datetime.fromtimestamp(r["last_seen"]).strftime("%H:%M:%S")
    r["date"] = datetime.fromtimestamp(r["last_seen"]).strftime("%d/%m/%Y")
    r["acknowledged"] = bool(r["acknowledged"])
    r["false_positive"] = bool(r["false_positive"])
    return r


@app.get("/threat/events", tags=["threat"], dependencies=[AuthDep])
async def threat_events(type: str | None = None, limit: int = 100) -> dict:
    if type and type in TYPE_COLORS:
        rows = db.all("SELECT * FROM threats WHERE type = ? AND false_positive = 0 ORDER BY last_seen DESC LIMIT ?", (type, limit))
    else:
        rows = db.all("SELECT * FROM threats WHERE false_positive = 0 ORDER BY last_seen DESC LIMIT ?", (limit,))
    return {"events": [_threat_row(r) for r in rows]}


@app.get("/threat/stats", tags=["threat"], dependencies=[AuthDep])
async def threat_stats() -> dict:
    now = time.time()
    count = lambda t: db.scalar("SELECT COUNT(*) FROM threats WHERE type = ? AND false_positive = 0", (t,))  # noqa: E731
    last_hour = db.scalar("SELECT COUNT(*) FROM threats WHERE last_seen >= ? AND action = 'BLOCKED' AND false_positive = 0",
                          (now - 3600,))
    feed_updates = [u for u in (lists.last_update("phishing"), lists.last_update("malware")) if u]
    brands = db.all("SELECT brand AS name, SUM(attempts) AS attempts FROM threats WHERE brand IS NOT NULL AND false_positive = 0 "
                    "GROUP BY brand ORDER BY attempts DESC LIMIT 5")
    feeds = [r for r in lists.rows() if r["category"] in ("phishing", "malware")]
    return {
        "phishing": count("PHISHING"), "malware": count("MALWARE"), "suspicious": count("SUSPICIOUS"),
        "blocked_last_hour": last_hour, "feeds_updated": max(feed_updates) if feed_updates else None,
        "brands": brands,
        "methods": {
            "reputation_domains": lists.count_in("phishing") + lists.count_in("malware"),
            "heuristic_rules": len(HEURISTIC_RULES), "threshold": 60, "brand_patterns": len(BRANDS),
            "enabled": bool(get_setting("phishing_enabled")),
            "feeds": [{"id": f["id"], "name": f["name"], "category": f["category"], "enabled": bool(f["enabled"]),
                       "domains": f["domains"], "updated": f["updated"], "error": f["error"]} for f in feeds],
        },
    }


@app.get("/threat/lookup", tags=["threat"], dependencies=[AuthDep])
async def threat_lookup(domain: str) -> dict:
    """Detalhes de um domínio do log DNS: a ameaça registrada ou, para bloqueios comuns, a decisão."""
    d = _clean_domain(domain)
    row = db.one("SELECT id FROM threats WHERE domain = ?", (d,))
    if row:
        return await threat_detail(row["id"])
    db.flush()
    last = db.one("SELECT * FROM dns_queries WHERE domain = ? ORDER BY id DESC LIMIT 1", (d,)) or {}
    first = db.one("SELECT ts FROM dns_queries WHERE domain = ? ORDER BY id LIMIT 1", (d,)) or {}
    attempts = db.scalar("SELECT COUNT(*) FROM dns_queries WHERE domain = ?", (d,)) or 0
    analysis = threat_engine.analyze(d)
    ts = last.get("ts") or time.time()
    return {
        "id": None, "domain": d, "type": last.get("status", "ALLOWED"), "category": last.get("category"),
        "score": analysis["score"], "tags": analysis["tags"], "brand": analysis["brand"],
        "sources": [last.get("source")] if last.get("source") else [], "analysis": analysis,
        "action": "BLOCKED" if last.get("status", "ALLOWED") != "ALLOWED" else "ALLOWED",
        "attempts": attempts, "time": datetime.fromtimestamp(ts).strftime("%H:%M:%S"),
        "date": datetime.fromtimestamp(ts).strftime("%d/%m/%Y"),
        "first_seen_text": datetime.fromtimestamp(first.get("ts", ts)).strftime("%d/%m/%Y %H:%M:%S"),
        "rdap": {}, "block_mode": get_setting("block_mode"), "acknowledged": True, "false_positive": False,
    }


@app.get("/threat/{threat_id}", tags=["threat"], dependencies=[AuthDep])
async def threat_detail(threat_id: int) -> dict:
    row = db.one("SELECT * FROM threats WHERE id = ?", (threat_id,))
    if not row:
        raise HTTPException(404, "Ameaça não encontrada")
    t = _threat_row(row)
    t["rdap"] = await asyncio.to_thread(threat_engine.rdap_age_days, t["domain"]) if not config.TEST_MODE else {}
    t["first_seen_text"] = datetime.fromtimestamp(t["first_seen"]).strftime("%d/%m/%Y %H:%M:%S")
    t["block_mode"] = get_setting("block_mode")
    return t


@app.post("/threat/{threat_id}/ack", tags=["threat"], dependencies=[AuthDep])
async def threat_ack(threat_id: int) -> dict:
    db.execute("UPDATE threats SET acknowledged = 1 WHERE id = ?", (threat_id,))
    return {"ok": True}


@app.post("/threat/ack-all", tags=["threat"], dependencies=[AuthDep])
async def threat_ack_all() -> dict:
    db.execute("UPDATE threats SET acknowledged = 1")
    return {"ok": True}


@app.post("/threat/{threat_id}/whitelist", tags=["threat"], dependencies=[AuthDep])
async def threat_whitelist(threat_id: int, payload: dict = Body(default={})) -> dict:
    row = db.one("SELECT domain FROM threats WHERE id = ?", (threat_id,))
    if not row:
        raise HTTPException(404, "Ameaça não encontrada")
    fp = as_bool(payload.get("false_positive"))
    db.execute("UPDATE threats SET acknowledged = 1, false_positive = ? WHERE id = ?", (int(fp), threat_id))
    await custom_add({"domain": row["domain"], "kind": "allow"})
    if fp:
        syslog.log("INFO", "threat", f"False positive reported: {row['domain']} (whitelisted)")
    return {"ok": True}


@app.post("/threat/check", tags=["threat"], dependencies=[AuthDep])
async def threat_check(payload: dict = Body(...)) -> dict:
    d = _clean_domain(str(payload.get("domain", "")))
    analysis = dict(threat_engine.analyze(d))
    feed = lists.lookup(d, {"phishing", "malware"})
    sources = []
    if feed:
        sources.append(lists.meta.get(feed[0], {}).get("name"))
    rdap = await asyncio.to_thread(threat_engine.rdap_age_days, d) if not config.TEST_MODE else {}
    score, tags = analysis["score"], list(analysis["tags"])
    if rdap.get("age_days") is not None and rdap["age_days"] < 30:
        score += 15
        tags.append(f"new domain < 30 days ({rdap['age_days']}d)")
    ttype, score = threat_engine.classify({**analysis, "score": min(score, 100)}, feed[1] if feed else None)
    for s in sources:
        tags.append(s)
    decision, _ = dns.decide(d)
    verdict = "THREAT" if score >= 60 else ("SUSPICIOUS" if score >= 40 else "SAFE")
    return {"domain": d, "score": min(score, 100), "verdict": verdict, "type": ttype if verdict != "SAFE" else None,
            "tags": tags, "analysis": analysis, "rdap": rdap, "sources": sources,
            "currently": "blocked" if decision.block else "allowed", "decided_by": decision.source}


# ---------------------------------------------------------------------------
# Firewall e perfis
@app.get("/firewall/status", tags=["firewall"], dependencies=[AuthDep])
async def fw_status() -> dict:
    return firewall.status()


@app.get("/firewall/rules", tags=["firewall"], dependencies=[AuthDep])
async def fw_rules(profile: str | None = None) -> dict:
    return {"profile": profile or firewall.profile(), "rules": firewall.rules(profile), **firewall.status()}


@app.get("/firewall/profiles", tags=["firewall"], dependencies=[AuthDep])
async def fw_profiles() -> dict:
    return {"active": firewall.profile(), "profiles": PROFILES, "comparison": firewall.comparison()}


async def _after_fw_change() -> dict:
    err = await sync_firewall()
    apply_dns_state()
    payload = {"profile": firewall.profile(), **firewall.status(), "sync_error": err}
    await broker.publish("firewall", payload)
    return payload


@app.post("/firewall/profile", tags=["firewall"], dependencies=[AuthDep])
async def fw_set_profile(payload: dict = Body(...)) -> dict:
    """Troca de perfil: o filtro de DNS muda na hora; o Windows Firewall é aplicado em segundo plano
    (leva alguns segundos) e o fim é avisado pelo WebSocket (evento "firewall")."""
    try:
        firewall.set_profile(str(payload.get("profile", "")).upper())
    except ValueError as e:
        raise bad_request(e)
    apply_dns_state()
    if system.is_admin():
        request_fw_sync()
    payload = {"profile": firewall.profile(), **firewall.status(), "syncing": system.is_admin()}
    await broker.publish("firewall", payload)
    return payload


@app.post("/firewall/rules", tags=["firewall"], dependencies=[AuthDep])
async def fw_add_rule(payload: dict = Body(...)) -> dict:
    try:
        row = firewall.add_rule(payload)
    except ValueError as e:
        raise bad_request(e)
    syslog.log("INFO", "firewall", f"Rule added: {row['name']}")
    return {"rule": row, **(await _after_fw_change())}


@app.put("/firewall/rules/{rule_id}", tags=["firewall"], dependencies=[AuthDep])
async def fw_update_rule(rule_id: int, payload: dict = Body(...)) -> dict:
    try:
        name = firewall.update_rule(rule_id, payload)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise bad_request(e)
    syslog.log("INFO", "firewall", f"Rule updated: {name}")
    return await _after_fw_change()


@app.delete("/firewall/rules/{rule_id}", tags=["firewall"], dependencies=[AuthDep])
async def fw_delete_rule(rule_id: int) -> dict:
    try:
        name = firewall.delete_rule(rule_id)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise bad_request(e)
    syslog.log("INFO", "firewall", f"Rule deleted: {name}")
    return await _after_fw_change()


@app.post("/firewall/rules/{rule_id}/toggle", tags=["firewall"], dependencies=[AuthDep])
async def fw_toggle_rule(rule_id: int, payload: dict = Body(...)) -> dict:
    firewall.toggle_rule(rule_id, as_bool(payload.get("enabled")))
    return await _after_fw_change()


@app.post("/firewall/reset", tags=["firewall"], dependencies=[AuthDep])
async def fw_reset() -> dict:
    firewall.reset_profile()
    return await _after_fw_change()


@app.post("/firewall/killswitch/enable", tags=["firewall"], dependencies=[AuthDep])
async def kill_on() -> dict:
    return await quick_toggle("killswitch", {"enabled": True})


@app.post("/firewall/killswitch/disable", tags=["firewall"], dependencies=[AuthDep])
async def kill_off() -> dict:
    return await quick_toggle("killswitch", {"enabled": False})


# ---------------------------------------------------------------------------
# Foco
@app.get("/focus/status", tags=["focus"], dependencies=[AuthDep])
async def focus_status() -> dict:
    return focus.state()


@app.put("/focus/settings", tags=["focus"], dependencies=[AuthDep])
async def focus_settings(payload: dict = Body(...)) -> dict:
    return focus.update_settings(payload)


@app.put("/focus/task", tags=["focus"], dependencies=[AuthDep])
async def focus_task(payload: dict = Body(...)) -> dict:
    focus.set_task(str(payload.get("task", "")))
    return {"ok": True}


@app.get("/focus/domains", tags=["focus"], dependencies=[AuthDep])
async def focus_domains() -> dict:
    return {"domains": focus.domains()}


@app.post("/focus/domains", tags=["focus"], dependencies=[AuthDep])
async def focus_domain_add(payload: dict = Body(...)) -> dict:
    try:
        focus.add_domain(str(payload.get("domain", "")))
    except ValueError as e:
        raise bad_request(e)
    return {"domains": focus.domains()}


@app.delete("/focus/domains", tags=["focus"], dependencies=[AuthDep])
async def focus_domain_del(domain: str) -> dict:
    focus.remove_domain(domain)
    return {"domains": focus.domains()}


@app.get("/focus/stats", tags=["focus"], dependencies=[AuthDep])
async def focus_stats() -> dict:
    return focus.stats()


@app.get("/focus/history", tags=["focus"], dependencies=[AuthDep])
async def focus_history(period: str = "week") -> dict:
    return focus.heatmap(period if period in ("today", "week", "month") else "week")


@app.post("/focus/{action}", tags=["focus"], dependencies=[AuthDep])
async def focus_action(action: str) -> dict:
    handlers = {"start": focus.start, "pause": focus.pause, "stop": focus.stop, "reset": focus.reset, "skip": focus.skip}
    if action not in handlers:
        raise HTTPException(404, "Ação desconhecida")
    state = handlers[action]()
    await broker.publish("quick", quick_state())
    return state


# ---------------------------------------------------------------------------
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    """Eventos em tempo real: metrics, traffic_minute, log, dns, threat, focus, quick, firewall."""
    if not auth.websocket_authorized(ws):
        await ws.close(code=4401)
        return
    await broker.connect(ws)
    try:
        if network.monitor.latest:
            await ws.send_json({"type": "metrics", "data": network.monitor.latest})
        await ws.send_json({"type": "focus", "data": focus.state()})
        await ws.send_json({"type": "quick", "data": quick_state()})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await broker.disconnect(ws)
