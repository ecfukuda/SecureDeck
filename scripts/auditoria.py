"""Auditoria completa do SecureDeck no computador real.

Complementa validar.py, testar-firewall.py e testar-portas.py com o que eles não cobrem:
  * coerência entre o que a interface mostra (API) e o que está gravado no banco;
  * cada controle rápido ligado e desligado, conferindo o efeito real no DNS e no firewall;
  * cada configuração de DNS (modo de bloqueio, log, servidor) e cada lista de bloqueio;
  * a tabela de comparação de perfis contra o comportamento real dos 4 perfis;
  * Pomodoro completo (iniciar, pausar, retomar, pular, parar, validação de limites e lista de domínios);
  * verificação manual de ameaças com domínios legítimos e golpes;
  * reinício de cada módulo, logs de erro, consumo de recursos;
  * sinais de problema nos dados reais (consultas em loop, sessões de foco travadas, falsos positivos).

Tudo o que o usuário tinha configurado (controles rápidos, perfil, DNS, Pomodoro, listas) é salvo no início
e devolvido no final, mesmo se algo falhar. Relatório: logs/auditoria.txt
"""
from __future__ import annotations

import importlib.util
import os
import sqlite3
import sys
import time
import traceback
from datetime import date, datetime
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validar import Api, blocked, check, denied, dns, results, section  # noqa: E402

_spec = importlib.util.spec_from_file_location("tf", Path(__file__).resolve().parent / "testar-firewall.py")
_tf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tf)
fw_probe, windows_rules = _tf.fw_probe, _tf.windows_rules

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "SecureDeck" / "securedeck.db"
warnings: list[str] = []
STAMP = str(int(time.time()))
# Sempre o mesmo domínio de golpe de teste (o mesmo do validar.py): não acumula alertas novos a cada execução
TEST_SCAM = "secure-paypa1-login.top"


def warn(name: str, detail: str) -> None:
    """Ponto de atenção que não é defeito do software (ex.: configuração escolhida pelo usuário)."""
    warnings.append(f"{name} — {detail}")
    print(f"[AVISO] {name} — {detail}", flush=True)


def db() -> sqlite3.Connection:
    return sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=10)


def today0() -> float:
    return datetime.combine(date.today(), datetime.min.time()).timestamp()


def resolves(name: str) -> bool:
    """Resposta real (nem 0.0.0.0, nem vazia)."""
    try:
        ips, _ = dns(name)
    except Exception:  # noqa: BLE001
        return False
    return bool(ips) and ips != ["0.0.0.0"]


def guarded(title: str):
    """Executa uma seção; erro inesperado vira uma falha registrada e a auditoria continua."""
    def deco(fn):
        def run(*a, **kw):
            section(title)
            try:
                fn(*a, **kw)
            except Exception as e:  # noqa: BLE001
                check(f"{title}: execução sem erro", False, f"{type(e).__name__}: {e}")
                traceback.print_exc()
        return run
    return deco


# ---------------------------------------------------------------------- estado do usuário
class Snapshot:
    def __init__(self, api: Api) -> None:
        self.quick = api.get("/quick")
        self.profile = api.get("/firewall/status")["profile"]
        self.dns = api.get("/dns/settings")["settings"]
        f = api.get("/focus/status")
        self.focus_settings = f["settings"]
        self.focus_phase = f["phase"]
        self.focus_domains = [d if isinstance(d, str) else d.get("domain") for d in
                              (api.get("/focus/domains").get("domains") or [])]
        self.lists = {l["id"]: bool(l["enabled"]) for l in api.get("/adblock/lists")["lists"]}
        self.custom = api.get("/adblock/custom")

    def restore(self, api: Api) -> None:
        api.post("/firewall/killswitch/disable")
        if api.get("/focus/status")["phase"] != "IDLE" and self.focus_phase == "IDLE":
            api.post("/focus/stop")
        api.put("/focus/settings", self.focus_settings)
        for d in [d if isinstance(d, str) else d.get("domain") for d in (api.get("/focus/domains").get("domains") or [])]:
            if d not in self.focus_domains:
                api.c.delete("/focus/domains", params={"domain": d})
        keys = ("upstream", "upstream_custom", "doh", "cache_size", "cache_ttl", "block_mode", "block_ip",
                "log_queries", "log_retention_days")
        api.put("/dns/settings", {k: self.dns[k] for k in keys if k in self.dns})
        for lid, en in self.lists.items():
            cur = next((l for l in api.get("/adblock/lists")["lists"] if l["id"] == lid), None)
            if cur and bool(cur["enabled"]) != en:
                api.c.patch(f"/adblock/lists/{lid}", json={"enabled": en})
        for kind in ("block", "allow"):
            for d in api.get("/adblock/custom")[kind]:
                dom = d if isinstance(d, str) else d.get("domain")
                if dom not in [x if isinstance(x, str) else x.get("domain") for x in self.custom[kind]]:
                    api.c.delete("/adblock/custom", params={"domain": dom, "kind": kind})
        api.post("/firewall/profile", {"profile": self.profile})
        api.wait_fw()
        for k in ("adblock", "phishing", "social", "autoupdate"):
            if api.get("/quick")[k] != self.quick[k]:
                api.post(f"/quick/{k}", {"enabled": self.quick[k]})
        api.wait_fw()


# ---------------------------------------------------------------------- 1
@guarded("1. Estatísticas da interface x banco de dados")
def stats_vs_db(api: Api) -> None:
    con = db()
    t0 = today0()
    q = lambda sql, a=(): con.execute(sql, a).fetchone()[0]  # noqa: E731
    b1 = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND status != 'ALLOWED'", (t0,))
    s = api.get("/stats/summary")
    b2 = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND status != 'ALLOWED'", (t0,))
    check("Dashboard 'Blocked Today' = bloqueios gravados hoje no banco", b1 <= s["blocked_today"] <= b2 + 5,
          f"interface {s['blocked_today']} / banco {b1}–{b2}")
    check("Soma das fatias do gráfico = total de bloqueios", sum(s["categories"].values()) == s["blocked_today"],
          f"{sum(s['categories'].values())} = {s['blocked_today']} ({s['categories']})")
    check("Consultas de hoje = bloqueadas + liberadas", s["queries_today"] == s["blocked_today"] + s["allowed_today"],
          str(s["queries_today"]))
    ad = api.get("/adblock/stats")
    check("Tela DNS & AdBlock mostra o mesmo 'Blocked Today' do Dashboard",
          abs(ad["blocked_today"] - s["blocked_today"]) <= 5, f"{ad['blocked_today']} x {s['blocked_today']}")
    top = api.get("/adblock/top-blocked")["domains"]
    if top:
        d0 = top[0]
        n = q("SELECT COUNT(*) FROM dns_queries WHERE ts >= ? AND status != 'ALLOWED' AND domain = ?", (t0, d0["domain"]))
        check("Mais bloqueado do dia confere com o banco", abs(n - d0["count"]) <= 5, f"{d0['domain']}: {d0['count']} x {n}")
    lst = api.get("/adblock/lists")
    enabled = [l for l in lst["lists"] if l["enabled"]]
    check("'Active Lists' = listas ativas", ad["active_lists"] == len(enabled), f"{ad['active_lists']} x {len(enabled)}")
    check("Total de domínios bloqueados ≤ soma das listas ativas (união sem repetição)",
          0 < lst["total"] <= sum(l["domains"] or 0 for l in enabled), f"{lst['total']:,}")
    for l in enabled:
        check(f"Lista '{l['name']}' carregada sem erro", (l["domains"] or 0) > 0 and not l["error"],
              f"{l['domains']:,} domínios" + (f", erro: {l['error']}" if l["error"] else ""))
        age_h = (time.time() - (l["updated"] or 0)) / 3600
        if age_h > 48:
            warn(f"Lista '{l['name']}' desatualizada", f"última atualização há {age_h:.0f} h")
    ts = api.get("/threat/stats")
    ev = api.get("/threat/events", params={"limit": 500})["events"]
    n_ph = len({e["domain"] for e in ev if e["type"] == "PHISHING" and e.get("action") == "BLOCKED"})
    check("Threat Intelligence: 'Phishing Domains' confere com a lista de eventos",
          ts["phishing"] == n_ph or ts["phishing"] == len([e for e in ev if e["type"] == "PHISHING"]),
          f"{ts['phishing']} x {n_ph} bloqueados")
    feeds = ts["methods"]["feeds"]
    check("Bases de ameaças carregadas", sum(f["domains"] for f in feeds if f["enabled"]) > 1000,
          f"{ts['methods']['reputation_domains']:,} domínios")
    log = api.get("/dns/log", params={"limit": 50})["entries"]
    ok = all(e["status"] in ("ALLOWED", "BLOCKED", "PHISHING", "MALWARE", "SUSPICIOUS") and e["domain"] for e in log)
    check("Live DNS Log: entradas com domínio e situação válidos", ok, f"{len(log)} entradas")
    con.close()


# ---------------------------------------------------------------------- 2
@guarded("2. Controles rápidos (Quick Controls)")
def quick_controls(api: Api) -> None:
    def setq(k, v):
        r = api.post(f"/quick/{k}", {"enabled": v})
        api.wait_fw()
        time.sleep(0.3)
        return r

    st = setq("adblock", True)
    check("AdBlock ligado: estado salvo", st["adblock"] is True, "")
    check("AdBlock ligado: domínio de anúncio bloqueado (doubleclick.net)", blocked("doubleclick.net"), "")
    st = setq("adblock", False)
    check("AdBlock desligado: domínio de anúncio liberado", resolves("doubleclick.net"), "")
    check("AdBlock desligado: ameaças continuam bloqueadas se a detecção estiver ligada",
          (not api.get("/quick")["phishing"]) or denied(TEST_SCAM), "")
    setq("adblock", True)

    setq("phishing", True)
    mods = {m["name"]: m["status"] for m in api.get("/status")["modules"]}
    check("Detecção ligada: módulo Threat Detection ativo", mods.get("Threat Detection") == "Active", str(mods.get("Threat Detection")))
    check("Detecção ligada: golpe bloqueado (secure-paypa1-…top)", denied(TEST_SCAM), "")
    setq("phishing", False)
    mods = {m["name"]: m["status"] for m in api.get("/status")["modules"]}
    check("Detecção desligada: módulo aparece como parado", mods.get("Threat Detection") == "Stopped", str(mods.get("Threat Detection")))
    check("Detecção desligada: golpe deixa de ser bloqueado pela heurística",
          not blocked(TEST_SCAM), "")
    setq("phishing", True)

    setq("social", True)
    check("Social Media Block ligado: facebook.com bloqueado", blocked("facebook.com"), "")
    setq("social", False)
    prof = api.get("/firewall/status")["profile"]
    if prof == "HOME":
        check("Social Media Block desligado (perfil HOME): facebook.com liberado", resolves("facebook.com"), "")

    r = setq("focus", True)
    check("Focus Mode pelo controle rápido: inicia o foco", r["focus"] is True and api.get("/focus/status")["phase"] == "FOCUS", "")
    check("Focus Mode pelo controle rápido: youtube.com bloqueado", blocked("youtube.com"), "")
    r = setq("focus", False)
    check("Focus Mode desligado: foco parado e youtube.com liberado",
          r["focus"] is False and resolves("youtube.com"), "")

    r = api.c.post("/quick/killswitch", json={"enabled": True})
    try:
        time.sleep(0.8)
        check("Kill Switch pelo controle rápido: HTTPS externo barrado", fw_probe("1.1.1.1", 443) == "blocked",
              f"HTTP {r.status_code}")
        check("Kill Switch: API local continua respondendo", api.c.get("/health").status_code == 200, "")
    finally:
        api.post("/quick/killswitch", {"enabled": False})
        api.wait_fw()
    time.sleep(0.8)
    check("Kill Switch desligado: HTTPS volta", fw_probe("1.1.1.1", 443) == "open", "")

    r = setq("autoupdate", True)
    check("Auto-update Lists: estado salvo", r["autoupdate"] is True, "")
    r = api.c.post("/quick/inexistente", json={"enabled": True})
    check("Controle desconhecido é recusado", r.status_code == 404, f"HTTP {r.status_code}")


# ---------------------------------------------------------------------- 3
@guarded("3. Configurações de DNS")
def dns_settings(api: Api) -> None:
    api.post("/quick/adblock", {"enabled": True})
    api.put("/dns/settings", {"block_mode": "nxdomain"})
    ips, _ = dns("doubleclick.net")
    check("Modo de bloqueio NXDOMAIN: domínio bloqueado não recebe endereço", ips == [], str(ips))
    api.put("/dns/settings", {"block_mode": "custom", "block_ip": "10.10.10.10"})
    ips, _ = dns("doubleclick.net")
    check("Modo de bloqueio IP personalizado: responde 10.10.10.10", ips == ["10.10.10.10"], str(ips))
    api.put("/dns/settings", {"block_mode": "zero"})
    check("Modo de bloqueio 0.0.0.0", blocked("doubleclick.net"), "")
    for body, label in (({"block_mode": "xyz"}, "modo inválido"), ({"block_ip": "999.1.1.1"}, "IP inválido"),
                        ({"upstream": "nao-existe"}, "servidor inválido"),
                        ({"upstream": "custom", "upstream_custom": "abc"}, "servidor personalizado inválido")):
        r = api.c.put("/dns/settings", json=body)
        check(f"Configuração recusada: {label}", r.status_code == 400, f"HTTP {r.status_code}")
    s = api.put("/dns/settings", {"cache_ttl": 1, "log_retention_days": 500, "cache_size": -3})["settings"]
    check("Limites aplicados (TTL ≥ 5 s, retenção ≤ 90 dias, cache ≥ 0)",
          s["cache_ttl"] == 5 and s["log_retention_days"] == 90 and s["cache_size"] == 0,
          f"{s['cache_ttl']}, {s['log_retention_days']}, {s['cache_size']}")
    for up in ("google", "quad9", "cloudflare"):
        api.put("/dns/settings", {"upstream": up})
        dom = f"audit{STAMP}{up}.example.com"
        try:
            dns(dom)
            ok = resolves("www.wikipedia.org")
        except Exception:  # noqa: BLE001
            ok = False
        check(f"Servidor {up}: resolve nomes", ok, "")
    api.put("/dns/settings", {"log_queries": False})
    name = f"nolog{STAMP}.example.org"
    dns(name)
    time.sleep(1.5)
    logged = any(e["domain"] == name for e in api.get("/dns/log", params={"limit": 200})["entries"])
    check("'Log all queries' desligado: consulta não é registrada", not logged, name)
    api.put("/dns/settings", {"log_queries": True})
    name = f"log{STAMP}.example.org"
    dns(name)
    time.sleep(1.5)
    logged = any(e["domain"] == name for e in api.get("/dns/log", params={"limit": 200})["entries"])
    check("'Log all queries' ligado: consulta aparece no Live DNS Log", logged, name)
    sysd = api.get("/dns/system")
    check("DNS do Windows aponta para o SecureDeck em todos os adaptadores conectados",
          sysd["applied"] and not sysd["unprotected_adapters"],
          f"protegidos: {sysd['protected_adapters']}, sem proteção: {sysd['unprotected_adapters']}")
    eff = api.get("/dns/settings")
    if not (eff["settings"]["doh"] or eff["force_doh"]):
        warn("DNS over HTTPS desligado", "as consultas saem sem criptografia; a operadora pode vê-las e bloqueá-las")


# ---------------------------------------------------------------------- 4
@guarded("4. Listas de bloqueio")
def blocklists(api: Api) -> None:
    lists = api.get("/adblock/lists")["lists"]
    sb = next((l for l in lists if "StevenBlack" in l["name"]), None)
    if sb:
        total0 = api.get("/adblock/lists")["total"]
        api.c.patch(f"/adblock/lists/{sb['id']}", json={"enabled": False})
        time.sleep(3)
        total1 = api.get("/adblock/lists")["total"]
        check("Desativar uma lista reduz o total de domínios", total1 < total0, f"{total0:,} → {total1:,}")
        api.c.patch(f"/adblock/lists/{sb['id']}", json={"enabled": True})
        time.sleep(3)
        total2 = api.get("/adblock/lists")["total"]
        check("Reativar a lista devolve o total", total2 == total0, f"{total2:,}")
    for url, label in (("http://127.0.0.1/x.txt", "endereço local"), ("http://192.168.0.1/x.txt", "rede interna"),
                       ("ftp://exemplo.com/x", "protocolo inválido")):
        r = api.c.post("/adblock/lists", json={"name": "audit", "url": url, "category": "ads"})
        check(f"Fonte de lista recusada: {label}", r.status_code == 400, f"HTTP {r.status_code}")
    d = f"bloqueio-audit{STAMP}.com"
    api.post("/adblock/custom", {"domain": d, "kind": "block"})
    check("Bloqueio manual: domínio passa a ser bloqueado", blocked(d), d)
    api.c.delete("/adblock/custom", params={"domain": d, "kind": "block"})
    check("Bloqueio manual removido", not blocked(d), "")
    api.post("/quick/adblock", {"enabled": True})
    api.post("/adblock/custom", {"domain": "doubleclick.net", "kind": "allow"})
    check("Whitelist libera domínio de lista de anúncios", resolves("doubleclick.net"), "")
    api.c.delete("/adblock/custom", params={"domain": "doubleclick.net", "kind": "allow"})
    check("Whitelist removida: volta a bloquear", blocked("doubleclick.net"), "")
    for bad in ("", "não é domínio", "a" * 300, "http://"):
        r = api.c.post("/adblock/custom", json={"domain": bad, "kind": "block"})
        check(f"Domínio inválido recusado ({bad[:15]!r})", r.status_code == 400, f"HTTP {r.status_code}")


# ---------------------------------------------------------------------- 5
@guarded("5. Perfis: tabela de comparação x comportamento real")
def profiles(api: Api) -> None:
    api.post("/quick/social", {"enabled": False})
    for prof in ("HOME", "PUBLIC", "FOCUS", "LOCKDOWN"):
        api.post("/firewall/profile", {"profile": prof})
        api.wait_fw()
        time.sleep(0.5)
        comp = {c["rule"]: c for c in api.get("/firewall/profiles")["comparison"]}
        rules = {r["name"]: r for r in api.get("/firewall/rules")["rules"]}
        mism = [n for n, r in rules.items() if n in comp and comp[n][prof] != bool(r["enabled"])]
        check(f"{prof}: tabela de comparação = regras ligadas na lista", not mism, ", ".join(mism) or "ok")
        win = windows_rules()

        def of(n, k):  # nomes no Windows: "SecureDeck: <regra> [TCP out]" ou "SecureDeck: <regra> (TCP out)"
            return k.startswith(f"SecureDeck: {n} [") or k.startswith(f"SecureDeck: {n} (")
        missing = [n for n, r in rules.items() if r["enabled"] and n != "Log dropped packets"
                   and not any(of(n, k) for k in win)]
        extra = [k for k in win if not any(of(n, k) for n, r in rules.items() if r["enabled"])
                 and "Kill" not in k and "Enforce" not in k and "QUIC" not in k]
        check(f"{prof}: toda regra ligada existe no Windows Firewall", not missing,
              ", ".join(missing) or "ok")
        check(f"{prof}: nenhuma regra sobrando no Windows Firewall", not extra, ", ".join(extra)[:150] or "ok")
        soc, stream = comp.get("Block social media (DNS)"), comp.get("Block streaming (DNS)")
        if soc and stream:
            check(f"{prof}: 'Block social media (DNS)' = comportamento (facebook.com)",
                  soc[prof] == blocked("facebook.com"), f"tabela {soc[prof]}")
            check(f"{prof}: 'Block streaming (DNS)' = comportamento (netflix.com)",
                  stream[prof] == blocked("netflix.com"), f"tabela {stream[prof]}")
        else:
            check(f"{prof}: linhas de DNS na tabela de comparação", False, "linhas 'Block … (DNS)' não encontradas")
    api.post("/firewall/profile", {"profile": "HOME"})
    api.wait_fw()


# ---------------------------------------------------------------------- 6
@guarded("6. Pomodoro (Focus Mode)")
def pomodoro(api: Api) -> None:
    if api.get("/focus/status")["phase"] != "IDLE":
        warn("Pomodoro em andamento", "seção pulada para não interromper a sua sessão")
        return
    api.put("/focus/settings", {"focusDuration": 25, "shortBreak": 5, "longBreak": 15, "sessionsPerCycle": 4,
                                "autoStartBreaks": False, "autoStartFocus": False})
    st = api.post("/focus/start")
    check("Iniciar: fase FOCUS, contando, 25:00", st["phase"] == "FOCUS" and st["running"] and 1490 <= st["remaining"] <= 1500,
          f"{st['remaining']} s")
    check("Durante o foco: youtube.com e família bloqueados", blocked("youtube.com") and blocked("googlevideo.com"), "")
    time.sleep(2.2)
    st = api.post("/focus/pause")
    rem = st["remaining"]
    check("Pausar: para de contar", not st["running"] and rem <= 1498, f"{rem} s")
    time.sleep(2)
    check("Pausado: o tempo não anda", api.get("/focus/status")["remaining"] == rem, "")
    st = api.post("/focus/start")
    check("Retomar: volta a contar do ponto em que parou", st["running"] and rem - 1 <= st["remaining"] <= rem, f"{st['remaining']} s")
    st = api.post("/focus/skip")
    check("Pular: vai para a pausa curta", st["phase"] == "SHORT_BREAK", st["phase"])
    check("Na pausa: youtube.com liberado", resolves("youtube.com"), "")
    st = api.post("/focus/reset")
    check("Reiniciar fase: tempo cheio da pausa", st["remaining"] == 300, f"{st['remaining']} s")
    st = api.post("/focus/stop")
    check("Parar: fase IDLE e nada bloqueado", st["phase"] == "IDLE" and resolves("youtube.com"), "")
    for body, key, exp in (({"focusDuration": 0}, "focusDuration", 1), ({"focusDuration": 121}, "focusDuration", 120),
                           ({"shortBreak": 61}, "shortBreak", 60), ({"longBreak": 91}, "longBreak", 90),
                           ({"sessionsPerCycle": 13}, "sessionsPerCycle", 12), ({"sessionsPerCycle": 0}, "sessionsPerCycle", 1)):
        got = api.put("/focus/settings", body)[key]
        check(f"Limite do Pomodoro respeitado (RN09): {key}={list(body.values())[0]} → {exp}", got == exp, str(got))
    api.put("/focus/settings", {"focusDuration": 25, "shortBreak": 5, "longBreak": 15, "sessionsPerCycle": 4})
    d = f"distracao-audit{STAMP}.com"
    api.post("/focus/domains", {"domain": d})
    api.post("/focus/start")
    check("Domínio adicionado à lista de distração é bloqueado no foco", blocked(d), d)
    api.post("/focus/stop")
    api.c.delete("/focus/domains", params={"domain": d})
    r = api.c.post("/focus/domains", json={"domain": "isso não é domínio"})
    check("Domínio inválido na lista de distração é recusado", r.status_code == 400, f"HTTP {r.status_code}")
    r = api.c.post("/focus/voar")
    check("Ação desconhecida do Pomodoro é recusada", r.status_code == 404, f"HTTP {r.status_code}")
    stats = api.get("/focus/stats")
    hist = api.get("/focus/history", params={"period": "week"})
    check("Estatísticas e histórico do foco respondem", isinstance(stats, dict) and "grid" in hist, "")


# ---------------------------------------------------------------------- 7
@guarded("7. Verificação manual de domínios (Manual Domain Check)")
def manual_check(api: Api) -> None:
    api.post("/quick/phishing", {"enabled": True})
    legit = ["google.com", "www.linkedin.com", "www.linkedin.com.cdn.cloudflare.net", "appleid.apple.com",
             "appleid.cdn-apple.com", "authenticate.riotgames.com", "store.steampowered.com", "nubank.com.br",
             "www.itau.com.br", "www.bb.com.br", "mail.google.com", "login.microsoftonline.com", "claude.ai",
             "store-images.s-microsoft.com", "d3otp6i141k5zo.cloudfront.net", "github.com", "unip.br"]
    for d in legit:
        r = api.post("/threat/check", {"domain": d})
        check(f"Legítimo não é ameaça: {d}", r["verdict"] == "SAFE", f"{r['verdict']} {r['score']} {r['tags'][:2]}")
    scams = ["paypa1-login-verify.top", "secure-nubank-atualizacao.xyz", "itau-desbloqueio.click",
             "g00gle-account-security.com", "appleid-verify-login.top", "riotgames.com.login-secure.xyz"]
    for d in scams:
        r = api.post("/threat/check", {"domain": d})
        check(f"Golpe detectado: {d}", r["verdict"] in ("THREAT", "SUSPICIOUS"), f"{r['verdict']} {r['score']}")
    r = api.c.post("/threat/check", json={"domain": ""})
    check("Verificação com domínio vazio não quebra a API", r.status_code in (200, 400), f"HTTP {r.status_code}")


# ---------------------------------------------------------------------- 8
@guarded("8. Módulos, registros e recursos")
def modules(api: Api) -> None:
    api.post("/quick/phishing", {"enabled": True})
    for name in ("network", "adblock", "threat", "firewall", "focus", "gateway"):
        r = api.c.post(f"/modules/{name}/restart")
        check(f"Reiniciar módulo '{name}'", r.status_code == 200, f"HTTP {r.status_code}")
    api.wait_fw()
    time.sleep(3)
    mods = {m["name"]: m["status"] for m in api.get("/status")["modules"]}
    check("Todos os 6 módulos ativos depois dos reinícios", all(v == "Active" for v in mods.values()), str(mods))
    check("DNS volta a responder depois de reiniciar o módulo", resolves("www.wikipedia.org"), "")
    r = api.c.post("/modules/inexistente/restart")
    check("Módulo desconhecido é recusado", r.status_code == 404, f"HTTP {r.status_code}")
    logs = api.get("/logs", params={"limit": 500})["logs"]
    errs = [l for l in logs if l["level"] == "ERROR"]
    check("Nenhum erro nos registros do sistema", not errs, "; ".join(f"{l['time']} {l['msg'][:60]}" for l in errs[:3]) or f"{len(logs)} registros")
    warns = [l for l in logs if l["level"] == "WARN"]
    if warns:
        warn("Avisos nos registros", "; ".join(f"{l['time']} {l['msg'][:70]}" for l in warns[:4]))
    svc = [p for p in psutil.process_iter(["name"]) if (p.info["name"] or "").lower() == "securedeck-service.exe"]
    if svc:
        p = svc[0]
        p.cpu_percent(None)
        time.sleep(3)
        mem = p.memory_info().rss / 1e6
        check("Memória do serviço < 200 MB", mem < 200, f"{mem:.1f} MB")
        check("CPU do serviço em repouso < 5%", p.cpu_percent(None) / psutil.cpu_count() < 5, "")
    else:
        check("Processo securedeck-service.exe em execução", False, "não encontrado")
    net = api.get("/network/stats")
    check("Métricas do computador coerentes", 0 <= net["cpu_percent"] <= 100 and 0 < net["ram_used"] <= net["ram_total"]
          and 0 < net["disk_used"] <= net["disk_total"], f"CPU {net['cpu_percent']}%")


# ---------------------------------------------------------------------- 9
@guarded("9. Saúde dos dados reais")
def real_data(api: Api) -> None:
    con = db()
    rows = con.execute("SELECT date(ts,'unixepoch','localtime') d, domain, COUNT(*) n FROM dns_queries "
                       "WHERE ts >= ? GROUP BY d, domain HAVING n > 5000 ORDER BY n DESC",
                       (time.time() - 3 * 86400,)).fetchall()
    for d, dom, n in rows:
        warn("Domínio consultado em excesso", f"{dom}: {n:,} consultas em {d} (aba ou programa tentando em loop)")
    check("Coleta de consultas em excesso analisada", True, f"{len(rows)} caso(s)")
    since = time.time() - api.get("/network/stats")["service_uptime_s"]
    q = ("SELECT started_at FROM focus_sessions WHERE ended_at - started_at > 3 * 3600 AND phase = 'FOCUS' "
         "AND started_at > ? AND started_at {} ?")
    sess = con.execute(q.format(">="), (time.time() - 86400, since)).fetchall()
    old = con.execute(q.format("<"), (time.time() - 86400, since)).fetchall()
    check("Nenhuma sessão de foco travada desde que esta versão do serviço iniciou", not sess,
          "; ".join(datetime.fromtimestamp(s[0]).strftime("%d/%m %H:%M") for s in sess) or "ok")
    for (s0,) in old:
        warn("Sessão de foco travada antes desta versão",
             f"iniciada {datetime.fromtimestamp(s0):%d/%m %H:%M} (defeito da suspensão, já corrigido)")
    susp = con.execute("SELECT DISTINCT domain FROM dns_queries WHERE source LIKE 'heuristic%' AND ts > ?",
                       (time.time() - 86400,)).fetchall()
    fp = []
    for (d,) in susp[:30]:
        r = api.post("/threat/check", {"domain": d})
        if r["verdict"] != "SAFE" and "paypa1" not in d and "audit" not in d:
            fp.append(f"{d} ({r['score']})")
    if fp:
        warn("Domínios reais marcados pela heurística nas últimas 24 h — confira se são golpes", ", ".join(fp[:10]))
    check("Domínios marcados pela heurística revisados", True, f"{len(susp)} analisados")
    con.close()


def main() -> None:
    api = Api()
    snap = Snapshot(api)
    print(f"Estado salvo: perfil {snap.profile}, controles {snap.quick}", flush=True)
    try:
        stats_vs_db(api)
        quick_controls(api)
        dns_settings(api)
        blocklists(api)
        profiles(api)
        pomodoro(api)
        manual_check(api)
        modules(api)
        real_data(api)
    finally:
        section("Restaurando as suas configurações")
        try:  # alertas gerados pelos testes não ficam como "não lidos" na interface
            for e in api.get("/threat/events", params={"limit": 500})["events"]:
                if "paypa1" in e["domain"] and not e.get("acknowledged"):
                    api.c.post(f"/threat/{e['id']}/ack")
        except Exception:  # noqa: BLE001
            pass
        try:
            snap.restore(api)
            q = api.get("/quick")
            check("Configurações do usuário devolvidas", all(q[k] == snap.quick[k] for k in ("adblock", "phishing", "social", "autoupdate"))
                  and api.get("/firewall/status")["profile"] == snap.profile, f"perfil {snap.profile}, {q}")
        except Exception as e:  # noqa: BLE001
            check("Configurações do usuário devolvidas", False, f"{type(e).__name__}: {e}")
        for k, v in snap.quick.items():
            if k in ("adblock", "phishing", "autoupdate") and not v:
                warn(f"Controle '{k}' está desligado", "foi assim que estava antes da auditoria; foi mantido")


STATE_FILE = ROOT / "logs" / "estado-usuario.json"


def save_state() -> None:
    import json
    snap = Snapshot(Api())
    STATE_FILE.parent.mkdir(exist_ok=True)
    STATE_FILE.write_text(json.dumps(snap.__dict__, ensure_ascii=False), encoding="utf-8")
    print(f"Configurações do usuário salvas em {STATE_FILE}")


def restore_state() -> None:
    import json
    if not STATE_FILE.exists():
        print("Nenhum estado salvo para restaurar")
        return
    snap = Snapshot.__new__(Snapshot)
    snap.__dict__.update(json.loads(STATE_FILE.read_text(encoding="utf-8")))
    api = Api()
    snap.restore(api)
    q = api.get("/quick")
    ok = all(q[k] == snap.quick[k] for k in ("adblock", "phishing", "social", "autoupdate")) \
        and api.get("/firewall/status")["profile"] == snap.profile
    print(f"Configurações do usuário devolvidas: {'OK' if ok else 'CONFERIR'} (perfil {snap.profile}, {q})")
    STATE_FILE.unlink(missing_ok=True)


if __name__ == "__main__":
    if "--salvar" in sys.argv:
        save_state()
        sys.exit(0)
    if "--restaurar" in sys.argv:
        restore_state()
        sys.exit(0)
    t = time.time()
    main()
    ok = sum(r["ok"] for r in results)
    out = ROOT / "logs"
    out.mkdir(exist_ok=True)
    lines = [f"Auditoria completa do SecureDeck — {datetime.now():%d/%m/%Y %H:%M:%S} ({time.time() - t:.0f} s)",
             f"{ok}/{len(results)} OK, {len(warnings)} aviso(s)", ""]
    lines += [f"[{'OK   ' if r['ok'] else 'FALHA'}] {r['test']} — {r['detail']}" for r in results]
    lines += ["", "AVISOS (não são defeitos, mas merecem atenção):"] + [f"  - {w}" for w in warnings]
    (out / "auditoria.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"\n{ok}/{len(results)} OK, {len(warnings)} aviso(s). Relatório: logs\\auditoria.txt")
    sys.exit(0 if ok == len(results) else 1)
