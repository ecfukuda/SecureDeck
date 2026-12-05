"""Validação completa do SecureDeck no computador real (não usa simulação).

Executa testes de ponta a ponta contra o serviço instalado e o próprio Windows:
API e autenticação, resolvedor DNS (IPv4/IPv6), bloqueio de anúncios e phishing,
listas, whitelist/bloqueio manual, perfis com regras reais do Windows Firewall,
LOCKDOWN, Kill Switch, Focus Mode, métricas, logs e WebSocket.

Ao final devolve tudo ao estado original (perfil HOME, Kill Switch desligado,
foco parado, entradas de teste removidas). Relatório em logs/validacao.txt e .json.

Uso: service\\.venv\\Scripts\\python.exe scripts\\validar.py
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

import httpx
import psutil
from dnslib import QTYPE, DNSRecord

ROOT = Path(__file__).resolve().parents[1]
API = "http://127.0.0.1:8000"
KEY_PATH = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "SecureDeck" / "api.key"
results: list[dict] = []
T0 = time.time()


def check(name: str, ok: bool, detail: str = "") -> bool:
    results.append({"test": name, "ok": bool(ok), "detail": detail, "t": round(time.time() - T0, 1)})
    print(f"[{'OK ' if ok else 'FALHA'}] {name} — {detail}", flush=True)
    return ok


def dns(name: str, server: str = "127.0.0.1", qtype: str = "A", timeout: float = 4) -> tuple[list[str], int | None]:
    q = DNSRecord.question(name, qtype)
    r = DNSRecord.parse(q.send(server, 53, timeout=timeout, ipv6=":" in server))
    ans = [rr for rr in r.rr if rr.rtype == getattr(QTYPE, qtype)]
    return [str(a.rdata) for a in ans], (min(a.ttl for a in ans) if ans else None)


def blocked(name: str) -> bool:
    ips, _ = dns(name)
    return ips == ["0.0.0.0"]


def denied(name: str, server: str = "127.0.0.1", qtype: str = "A") -> bool:
    """Bloqueado = resposta 0.0.0.0/:: ou nenhum endereço (NXDOMAIN)."""
    ips, _ = dns(name, server=server, qtype=qtype)
    return not ips or ips in (["0.0.0.0"], ["::"])


def tcp(host: str, port: int, timeout: float = 4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ps(cmd: str) -> str:
    out = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, timeout=60,
                         creationflags=0x08000000)
    return out.stdout.decode("utf-8", "replace")


def fw_rule_names() -> list[str]:
    out = ps("Get-NetFirewallRule -Group 'SecureDeck' -ErrorAction SilentlyContinue | "
             "Select-Object -ExpandProperty DisplayName | ConvertTo-Json -Compress")
    try:
        data = json.loads(out) if out.strip() else []
    except json.JSONDecodeError:
        return []
    return [data] if isinstance(data, str) else data


class Api:
    def __init__(self) -> None:
        self.c = httpx.Client(base_url=API, timeout=30, trust_env=False)
        key = KEY_PATH.read_text().strip()
        tok = self.c.post("/auth/token", json={"api_key": key}).json()["access_token"]
        self.c.headers["Authorization"] = f"Bearer {tok}"
        self.token = tok

    def get(self, p, **kw):
        r = self.c.get(p, **kw)
        r.raise_for_status()
        return r.json()

    def post(self, p, body=None, **kw):
        r = self.c.post(p, json=body or {}, **kw)
        r.raise_for_status()
        return r.json()

    def put(self, p, body):
        r = self.c.put(p, json=body)
        r.raise_for_status()
        return r.json()

    def delete(self, p, **kw):
        r = self.c.delete(p, **kw)
        r.raise_for_status()
        return r.json()

    def wait_fw(self, limit: float = 60) -> float:
        t = time.time()
        time.sleep(0.5)
        while time.time() - t < limit:
            if not self.get("/firewall/status").get("syncing"):
                return time.time() - t
            time.sleep(0.5)
        return -1


def section(title: str) -> None:
    print(f"\n=== {title} ===", flush=True)


def main() -> None:
    section("1. Serviço e autenticação")
    h = httpx.get(f"{API}/health", timeout=5, trust_env=False)
    check("Serviço responde em 127.0.0.1:8000", h.status_code == 200 and h.json().get("ok"), str(h.json()))
    bad = httpx.post(f"{API}/auth/token", json={"api_key": "chave-errada"}, timeout=5, trust_env=False)
    check("Chave de API errada é recusada", bad.status_code in (401, 403), f"HTTP {bad.status_code}")
    noauth = httpx.get(f"{API}/status", timeout=5, trust_env=False)
    check("Rota protegida sem token é recusada", noauth.status_code in (401, 403), f"HTTP {noauth.status_code}")
    api = Api()
    check("Token JWT emitido com a chave real", bool(api.token), "ok")

    st = api.get("/status")
    check("Serviço rodando como administrador", st["admin"] is True, f"admin={st['admin']}")
    for m in st["modules"]:
        check(f"Módulo ativo: {m['name']}", m["status"] == "Active",
              f"{m['status']}, latência medida {m['latency_ms']} ms")
    sysdns = st["dns"]["system"]
    check("DNS do Windows aponta para o SecureDeck", sysdns["applied"] and bool(sysdns["protected_adapters"]),
          f"adaptadores: {sysdns['protected_adapters']}")
    check("Upstream DNS-over-HTTPS respondendo", (st["dns"]["upstream_ms"] or 0) > 0,
          f"{st['dns']['upstream_ms']} ms, DoH forçado={st['dns']['force_doh']}")

    section("2. Configuração real do Windows (ipconfig)")
    cfg = ps("Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses} | "
             "Select-Object InterfaceAlias,AddressFamily,ServerAddresses | ConvertTo-Json -Compress")
    try:
        rows = json.loads(cfg)
        rows = rows if isinstance(rows, list) else [rows]
    except json.JSONDecodeError:
        rows = []
    wifi = [r for r in rows if r["InterfaceAlias"] in sysdns["protected_adapters"]]
    v4 = [r for r in wifi if r["AddressFamily"] == 2]
    v6 = [r for r in wifi if r["AddressFamily"] == 23]
    check("IPv4 do adaptador ativo = 127.0.0.1", all(r["ServerAddresses"] == ["127.0.0.1"] for r in v4) and bool(v4),
          str([r["ServerAddresses"] for r in v4]))
    check("IPv6 do adaptador ativo = ::1 (sem vazamento para o roteador)",
          all(r["ServerAddresses"] == ["::1"] for r in v6) and bool(v6), str([r["ServerAddresses"] for r in v6]))

    section("3. Resolvedor DNS")
    ips, ttl = dns("google.com")
    check("google.com resolve pelo SecureDeck (IPv4)", bool(ips) and ips != ["0.0.0.0"], f"{ips[:2]} TTL {ttl}")
    ips6, _ = dns("google.com", server="::1", qtype="AAAA")
    check("Resolvedor também atende em ::1 (IPv6)", bool(ips6) and ips6 != ["::"], f"{ips6[:1]}")
    t = time.perf_counter(); dns("github.com"); t1 = (time.perf_counter() - t) * 1000
    t = time.perf_counter(); dns("github.com"); t2 = (time.perf_counter() - t) * 1000
    check("Cache acelera a segunda consulta", t2 <= t1 or t2 < 5, f"1ª {t1:.1f} ms, 2ª {t2:.1f} ms")
    try:
        sys_ip = socket.gethostbyname("googleads.g.doubleclick.net")
    except OSError as e:
        sys_ip = f"sem endereço ({e.errno})"
    try:
        sys_ok = socket.gethostbyname("github.com")
    except OSError as e:
        sys_ok = f"erro {e}"
    check("Resolvedor do Windows resolve sites normais", sys_ok[0].isdigit() and sys_ok != "0.0.0.0", f"github.com → {sys_ok}")
    check("Resolvedor do Windows não obtém IP de anúncio", sys_ip == "0.0.0.0" or sys_ip.startswith("sem endereço"),
          f"googleads → {sys_ip}")
    check("Desvio por DNS externo é barrado pelo Firewall (porta 53)",
          not tcp("8.8.8.8", 53, timeout=3), "TCP 8.8.8.8:53 bloqueado")

    section("4. Bloqueador de anúncios e rastreadores")
    for d in ("googleads.g.doubleclick.net", "static.doubleclick.net", "events.data.microsoft.com",
              "incoming.telemetry.mozilla.org", "events.telemetry.data.nvidia.com"):
        check(f"Bloqueado: {d}", blocked(d), str(dns(d)[0]))
    for d in ("www.wikipedia.org", "github.com", "www.uol.com.br"):
        check(f"Liberado (site normal): {d}", not blocked(d), str(dns(d)[0][:1]))
    lists_ = api.get("/adblock/lists")["lists"]
    for l in lists_:
        if l["enabled"]:
            check(f"Lista carregada: {l['name']}", l["domains"] > 0 and not l["error"],
                  f"{l['domains']:,} domínios, erro={l['error']}")
    total = api.get("/adblock/stats")["total_domains"]
    check("Total de domínios únicos nas listas", total > 300_000, f"{total:,}")

    section("5. Bloqueio manual e whitelist")
    api.post("/adblock/custom", {"domain": "example.org", "kind": "block"})
    check("Bloqueio manual vale na hora", blocked("example.org"), str(dns("example.org")[0]))
    api.delete("/adblock/custom", params={"domain": "example.org", "kind": "block"})
    check("Remover bloqueio manual libera de novo", not blocked("example.org"), str(dns("example.org")[0]))
    api.post("/adblock/custom", {"domain": "static.doubleclick.net", "kind": "allow"})
    check("Whitelist libera domínio de anúncio", not blocked("static.doubleclick.net"), str(dns("static.doubleclick.net")[0]))
    api.delete("/adblock/custom", params={"domain": "static.doubleclick.net", "kind": "allow"})
    check("Remover da whitelist volta a bloquear", blocked("static.doubleclick.net"), "ok")

    section("6. Detecção de ameaças")
    r = api.post("/threat/check", {"domain": "paypa1-account-verify.top"})
    check("Phishing (imitação do PayPal) detectado", r["verdict"] == "THREAT", f"score {r['score']}, {r['tags'][:2]}")
    check("Phishing é bloqueado no DNS", blocked("secure-paypa1-login.top"), "secure-paypa1-login.top → 0.0.0.0")
    for d in ("google.com", "itau.com.br", "discovery.roaming.windows.cloud.microsoft", "googleads.g.doubleclick.net"):
        r = api.post("/threat/check", {"domain": d})
        check(f"Sem falso positivo: {d}", r["verdict"] == "SAFE", f"score {r['score']}")
    ts = api.get("/threat/stats")
    check("Feeds de ameaça carregados", ts["methods"]["reputation_domains"] > 100_000,
          f"{ts['methods']['reputation_domains']:,} domínios maliciosos conhecidos")

    section("7. Perfis de segurança (Windows Firewall real)")
    for prof, social, streaming, rule in (("PUBLIC", True, False, "Block P2P ports"),
                                          ("FOCUS", True, True, "Block P2P ports"),
                                          ("HOME", False, False, None)):
        t = time.time()
        api.post("/firewall/profile", {"profile": prof})
        ui_ms = (time.time() - t) * 1000
        sync = api.wait_fw()
        names = fw_rule_names()
        check(f"{prof}: perfil trocado (resposta da API)", api.get("/status")["profile"] == prof, f"{ui_ms:.0f} ms")
        check(f"{prof}: regras aplicadas no Windows Firewall em até 5 s", 0 <= sync <= 5 and bool(names),
              f"{len(names)} regras em {sync:.1f} s")
        if rule:
            check(f"{prof}: regra '{rule}' existe no Windows", any(n.startswith(f"SecureDeck: {rule}") for n in names), "ok")
        else:
            check(f"{prof}: regras de perfil restritivo removidas", not any("P2P" in n for n in names), "ok")
        check(f"{prof}: redes sociais {'bloqueadas' if social else 'liberadas'}",
              blocked("www.facebook.com") == social, str(dns("www.facebook.com")[0][:1]))
        check(f"{prof}: streaming {'bloqueado' if streaming else 'liberado'}",
              blocked("www.netflix.com") == streaming, str(dns("www.netflix.com")[0][:1]))

    section("8. Regra individual do Firewall")
    rules = api.get("/firewall/rules")["rules"]
    p2p = next(r for r in rules if r["name"] == "Block P2P ports")
    api.post(f"/firewall/rules/{p2p['id']}/toggle", {"enabled": True})
    api.wait_fw()
    check("Ligar regra cria a regra no Windows", any("P2P" in n for n in fw_rule_names()), "Block P2P ports")
    api.post(f"/firewall/rules/{p2p['id']}/toggle", {"enabled": False})
    api.wait_fw()
    check("Desligar regra remove do Windows", not any("P2P" in n for n in fw_rule_names()), "ok")

    section("9. LOCKDOWN (somente HTTPS)")
    ip80 = dns("example.com")[0][0]
    api.post("/firewall/profile", {"profile": "LOCKDOWN"})
    api.wait_fw()
    time.sleep(1)
    check("LOCKDOWN bloqueia HTTP (porta 80)", not tcp(ip80, 80, timeout=3), f"{ip80}:80")
    check("LOCKDOWN mantém HTTPS (porta 443)", tcp(ip80, 443, timeout=5), f"{ip80}:443")
    check("LOCKDOWN mantém o DNS funcionando (DoH)", not blocked("github.com") and bool(dns("github.com")[0]), "ok")
    api.post("/firewall/profile", {"profile": "HOME"})
    api.wait_fw()
    time.sleep(1)
    check("Voltar ao HOME libera HTTP de novo", tcp(ip80, 80, timeout=5), f"{ip80}:80")

    section("10. Kill Switch")
    check("Internet funcionando antes", tcp("1.1.1.1", 443), "1.1.1.1:443")
    t = time.time()
    api.post("/firewall/killswitch/enable")
    ks_ms = (time.time() - t) * 1000
    try:
        time.sleep(0.5)
        cut = not tcp("1.1.1.1", 443, timeout=3)
        local = httpx.get(f"{API}/health", timeout=3, trust_env=False).status_code == 200
        # mantém o Kill Switch ligado por 15 s fazendo consultas novas: o upstream falha de propósito
        # e o vigia de DNS NÃO pode confundir isso com defeito e devolver o DNS do Windows
        end = time.time() + 15
        n = 0
        while time.time() < end:
            n += 1
            try:
                dns(f"ks-{n}-{int(time.time())}.example.com", timeout=1)
            except Exception:  # noqa: BLE001
                pass
    finally:
        t = time.time()
        api.post("/firewall/killswitch/disable")
        ks_off_ms = (time.time() - t) * 1000
    check("Kill Switch corta toda a internet", cut, f"ativado em {ks_ms:.0f} ms")
    check("Kill Switch aplica em menos de 3 s", ks_ms < 3000, f"{ks_ms:.0f} ms")
    check("Kill Switch mantém o app/serviço local funcionando", local, "127.0.0.1 ok")
    time.sleep(1)
    check("Desativar o Kill Switch devolve a internet", tcp("1.1.1.1", 443, timeout=5), f"desligado em {ks_off_ms:.0f} ms")
    time.sleep(12)  # passa da janela em que o vigia agiria
    check("DNS do Windows continua protegido após 15 s de Kill Switch",
          api.get("/status")["dns"]["system"]["applied"] and blocked("googleads.g.doubleclick.net"), "ok")

    section("11. Focus Mode (Pomodoro)")
    check("YouTube liberado com o foco parado", not blocked("www.youtube.com"), str(dns("www.youtube.com")[0][:1]))
    _, ttl = dns("www.youtube.com")
    check("Validade curta para sites bloqueáveis (bloqueio rápido)", ttl is not None and ttl <= 10, f"TTL {ttl}s")
    api.post("/focus/start")
    try:
        t = time.time()
        while not blocked("www.youtube.com") and time.time() - t < 5:
            time.sleep(0.2)
        check("Iniciar foco bloqueia o YouTube", blocked("www.youtube.com"), f"em {time.time() - t:.1f} s")
        _, ttl = dns("www.youtube.com")
        check("Bloqueio do foco com validade curta (até 10 s, libera rápido)", ttl is not None and ttl <= 10, f"TTL {ttl}s")
        check("Foco bloqueia redes sociais", blocked("www.instagram.com"), "instagram")
        check("Foco bloqueia os vídeos e imagens do YouTube (googlevideo/ytimg)",
              blocked("rr1---sn-test.googlevideo.com") and blocked("i.ytimg.com"), "família youtube.com")
        check("Foco não bloqueia o resto do Google", not blocked("www.google.com"), "www.google.com liberado")
        fs = api.get("/focus/status")
        check("Pomodoro rodando no serviço", fs["running"] and fs["phase"] == "FOCUS", f"{fs['remaining']} s restantes")
    finally:
        api.post("/focus/stop")
    t = time.time()
    while blocked("www.youtube.com") and time.time() - t < 5:
        time.sleep(0.2)
    check("Parar o foco libera o YouTube", not blocked("www.youtube.com"), f"em {time.time() - t:.1f} s")

    section("11b. Controles rápidos, regras e configurações")
    quick0 = api.get("/quick")
    try:
        api.post("/quick/adblock", {"enabled": False})
        time.sleep(0.5)
        check("Desligar o AdBlock libera anúncios", not denied("googleads.g.doubleclick.net"), "toggle off")
        api.post("/quick/adblock", {"enabled": True})
        time.sleep(0.5)
        check("Religar o AdBlock volta a bloquear", denied("googleads.g.doubleclick.net"), "toggle on")
        api.post("/quick/social", {"enabled": True})
        time.sleep(0.5)
        check("Controle rápido 'Social' bloqueia redes sociais", denied("www.facebook.com"), "facebook")
        api.post("/quick/social", {"enabled": False})
        time.sleep(0.5)
        check("Desligar 'Social' libera de novo (perfil HOME)", not denied("www.facebook.com"), "facebook")
    finally:
        api.post("/quick/adblock", {"enabled": quick0["adblock"]})
        api.post("/quick/social", {"enabled": quick0["social"]})
    r = api.post("/firewall/rules", {"name": "Validacao SecureDeck", "protocol": "TCP", "direction": "OUT",
                                     "action": "BLOCK", "ports": "6553"})
    rid = r["rule"]["id"]
    try:
        api.wait_fw()
        check("Regra personalizada criada no Windows Firewall",
              any("Validacao SecureDeck" in n for n in fw_rule_names()), "TCP 6553 saída")
    finally:
        api.delete(f"/firewall/rules/{rid}")
        api.wait_fw()
    check("Regra personalizada removida do Windows Firewall",
          not any("Validacao SecureDeck" in n for n in fw_rule_names()), "ok")
    bad = api.c.post("/firewall/rules", json={"name": "x", "protocol": "TCP", "direction": "OUT",
                                              "action": "BLOCK", "ports": "500-100"})
    check("Regra com portas inválidas é recusada", bad.status_code == 400, f"HTTP {bad.status_code}")
    ds = api.get("/dns/settings")["settings"]
    other = "google" if ds["upstream"] != "google" else "quad9"
    try:
        api.put("/dns/settings", {"upstream": other})
        ok = bool(dns("github.com")[0])
        check(f"Trocar o servidor DNS ({other}) continua resolvendo", ok, "github.com")
    finally:
        api.put("/dns/settings", {k: ds[k] for k in ("upstream", "upstream_custom", "doh", "block_mode",
                                                        "cache_size", "cache_ttl", "log_queries")})
    check("Configuração DNS original restaurada", api.get("/dns/settings")["settings"]["upstream"] == ds["upstream"],
          ds["upstream"])
    ev = api.get("/threat/events", params={"limit": 5})["events"]
    if ev:
        r = api.c.post(f"/threat/{ev[0]['id']}/ack")
        check("Reconhecer alerta de ameaça", r.status_code == 200, ev[0]["domain"])
    fs = api.get("/focus/status")["settings"]
    r = api.c.put("/focus/settings", json=fs)
    check("Salvar configurações do Pomodoro", r.status_code == 200, f"HTTP {r.status_code}")
    check("Histórico do Pomodoro disponível", api.c.get("/focus/history").status_code == 200, "ok")
    lst = api.get("/adblock/lists")["lists"]
    r = api.c.post("/adblock/lists", json={"name": "x", "url": "http://127.0.0.1:8000/status", "category": "ads"})
    check("Lista apontando para endereço interno é recusada", r.status_code == 400, f"HTTP {r.status_code}")
    check("Nenhuma lista com erro de download", not any(l["error"] for l in lst if l["enabled"]),
          f"{len(lst)} listas")

    section("11c. Tentativas de burlar o bloqueio")
    for h in ("dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com"):
        check(f"DNS criptografado do navegador barrado: {h}", denied(h), "DoH por nome")
    check("Firefox desativa o próprio DoH (domínio canário)", denied("use-application-dns.net"), "NXDOMAIN")
    try:
        DNSRecord.question("example.com").send("8.8.8.8", 53, timeout=2)
        ext = False
    except Exception:  # noqa: BLE001
        ext = True
    check("Consulta DNS direta a 8.8.8.8 (UDP 53) barrada", ext, "Force DNS")
    check("DNS-over-TLS (porta 853) barrado", not tcp("1.1.1.1", 853, timeout=3), "1.1.1.1:853")
    api.post("/focus/start")
    try:
        time.sleep(0.5)
        for h in ("m.youtube.com", "music.youtube.com", "youtu.be", "www.youtube-nocookie.com",
                  "WWW.YOUTUBE.COM.", "rr3---sn-test.googlevideo.com", "i.ytimg.com", "scontent.cdninstagram.com"):
            check(f"Foco bloqueia variação: {h}", denied(h), "subdomínio/família/maiúsculas")
        check("Foco bloqueia também por IPv6 (::1, AAAA)", denied("www.youtube.com", server="::1", qtype="AAAA"),
              "AAAA → ::")
        api.post("/adblock/custom", {"domain": "youtube.com", "kind": "allow"})
        time.sleep(0.3)
        check("Whitelist não fura o Pomodoro", denied("www.youtube.com"), "foco > whitelist")
        api.delete("/adblock/custom", params={"domain": "youtube.com", "kind": "allow"})
        check("Resto do Google segue liberado no foco", not denied("www.google.com"), "www.google.com")
    finally:
        api.delete("/adblock/custom", params={"domain": "youtube.com", "kind": "allow"})
        api.post("/focus/stop")
    st = api.get("/status")
    check("Arquivo hosts sem atalhos para sites bloqueados", not st.get("hosts_overrides"),
          str(st.get("hosts_overrides", []))[:120])

    section("12. Métricas, logs e tempo real")
    ns = api.get("/network/stats")
    vm = psutil.virtual_memory()
    check("Nome do computador real", ns["host"] == socket.gethostname(), ns["host"])
    check("RAM total igual à do Windows", ns["ram_total"] == vm.total, f"{vm.total / 2**30:.1f} GB")
    check("CPU com leitura válida", 0 <= ns["cpu_percent"] <= 100, f"{ns['cpu_percent']}%")
    hist = api.get("/network/history")["points"]
    check("Histórico de tráfego sendo coletado", len(hist) > 0, f"{len(hist)} pontos")
    time.sleep(2.5)
    marker = f"validacao-{int(time.time())}.example.com"
    try:
        dns(marker)
    except Exception:  # noqa: BLE001
        pass
    time.sleep(2.5)  # o log é gravado em lote
    log = api.get("/dns/log", params={"limit": 500})["entries"]
    check("Consultas deste teste aparecem no log DNS", any(e["domain"] == marker for e in log),
          f"{marker} entre {len(log)} entradas recentes")
    s = api.get("/stats/summary")
    check("Resumo do dia com dados reais", s["queries_today"] > 0 and s["blocked_today"] > 0,
          f"{s['queries_today']:,} consultas, {s['blocked_today']:,} bloqueadas")
    check("Log do sistema registrando eventos", len(api.get("/logs")["logs"]) > 0, "ok")
    try:
        from websockets.sync.client import connect
        with connect(f"ws://127.0.0.1:8000/ws?token={api.token}", open_timeout=5) as ws:
            msg = json.loads(ws.recv(timeout=5))
        check("WebSocket envia dados em tempo real", bool(msg.get("type")), f"evento '{msg.get('type')}'")
    except Exception as e:  # noqa: BLE001
        check("WebSocket envia dados em tempo real", False, str(e)[:120])

    section("13. Instalação do app")
    installed = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SecureDeck"
    if (installed / "SecureDeck.exe").exists():
        check("App instalado em Arquivos de Programas", True, str(installed))
        check("Interface empacotada", (installed / "resources" / "ui" / "index.html").exists(), "resources\\ui")
        svc = [p.info["name"] for p in psutil.process_iter(["name"]) if p.info["name"] == "securedeck-service.exe"]
        check("Serviço compilado (securedeck-service.exe) em execução", bool(svc), f"{len(svc)} processo(s)")
        import winreg as _wr
        with _wr.OpenKey(_wr.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            vals = [_wr.EnumValue(k, i)[1] for i in range(_wr.QueryInfoKey(k)[1])]
        check("App da bandeja inicia com o Windows", any("SecureDeck.exe" in str(v) for v in vals),
              "entrada em Run do usuário")
        check("Sem inicialização duplicada da versão de desenvolvimento",
              not any("node_modules" in str(v) and "SecureDeck" in str(v) for v in vals), "ok")
    else:
        check("Interface compilada (ui/dist)", (ROOT / "ui" / "dist" / "index.html").exists(), "ok")
        check("Electron instalado", (ROOT / "desktop" / "node_modules" / "electron" / "dist" / "electron.exe").exists(), "ok")
    import winreg
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\SecureDeck Service"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key):
            reg = "tarefa 'SecureDeck Service' registrada no Agendador"
    except FileNotFoundError:
        reg = ""
    except PermissionError:
        reg = "tarefa existe (leitura restrita a admin)"
    check("Serviço registrado para iniciar com o Windows", bool(reg), reg or "tarefa não encontrada")

    section("14. Estado final")
    st = api.get("/status")
    check("Perfil final HOME", st["profile"] == "HOME", st["profile"])
    check("Kill Switch desligado", not st["kill_switch"], "ok")
    check("Proteção DNS ativa", st["dns"]["system"]["applied"], "ok")


def restore() -> None:
    try:
        api = Api()
        api.post("/firewall/killswitch/disable")
        api.post("/focus/stop")
        api.post("/firewall/profile", {"profile": "HOME"})
        for d, k in (("example.org", "block"), ("static.doubleclick.net", "allow"), ("youtube.com", "allow")):
            try:
                api.delete("/adblock/custom", params={"domain": d, "kind": k})
            except Exception:  # noqa: BLE001
                pass
        api.wait_fw()
    except Exception as e:  # noqa: BLE001
        print("Falha ao restaurar estado:", e)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        check("Execução da bateria", False, f"{type(e).__name__}: {e}")
        traceback.print_exc()
    finally:
        restore()
    ok = sum(r["ok"] for r in results)
    out = ROOT / "logs"
    out.mkdir(exist_ok=True)
    (out / "validacao.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    lines = [f"Validação SecureDeck — {datetime.now():%d/%m/%Y %H:%M:%S}", f"{ok}/{len(results)} testes OK", ""]
    lines += [f"[{'OK   ' if r['ok'] else 'FALHA'}] {r['test']} — {r['detail']}" for r in results]
    (out / "validacao.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"\n{ok}/{len(results)} testes OK. Relatório: logs\\validacao.txt")
    sys.exit(0 if ok == len(results) else 1)
