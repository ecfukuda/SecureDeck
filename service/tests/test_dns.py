"""Testes do resolvedor DNS de filtragem, listas e DNS do Windows (simulado)."""
import time

from dnslib import RCODE

from conftest import query
from securedeck import config
from securedeck.db import db
from securedeck.modules.blocklists import manager, parse_list
from securedeck.modules.dnsfilter import service, system_dns
from securedeck.winsys import system


def _ip(reply):
    return str(reply.rr[0].rdata) if reply.rr else None


def test_parse_list_formats():
    text = """# comentário
0.0.0.0 ads.example.com
127.0.0.1\ttracker.example.net
||adblock-syntax.com^
*.wild.example.org
plain-domain.io
0.0.0.0 localhost
invalid_line_without_dot
"""
    assert parse_list(text) == {"ads.example.com", "tracker.example.net", "adblock-syntax.com",
                                "wild.example.org", "plain-domain.io"}


def test_allowed_domain_forwarded(client):
    r = query("example.com")
    assert _ip(r) == "93.184.216.34"


def test_custom_block_and_whitelist(client):
    assert client.post("/adblock/custom", json={"domain": "evil-site.com", "kind": "block"}).status_code == 200
    assert _ip(query("evil-site.com")) == "0.0.0.0"
    assert _ip(query("sub.evil-site.com")) == "0.0.0.0"  # subdomínios também
    client.post("/adblock/custom", json={"domain": "evil-site.com", "kind": "allow"})
    assert _ip(query("evil-site.com")) == "93.184.216.34"
    client.delete("/adblock/custom", params={"domain": "evil-site.com", "kind": "allow"})


def test_blocklist_file_blocks_domain(client):
    db.execute("INSERT OR IGNORE INTO blocklists(name, url, category, enabled) VALUES ('Teste', 'https://t/list', 'ads', 1)")
    lid = db.scalar("SELECT id FROM blocklists WHERE url = 'https://t/list'")
    (config.LISTS_DIR / f"{lid}.txt").write_text("0.0.0.0 adserver-test.net\n0.0.0.0 tracking-pixel-test.com\n")
    manager.load_from_disk()
    r = query("ad.adserver-test.net")
    assert _ip(r) == "0.0.0.0"
    db.flush()
    row = db.one("SELECT status, category FROM dns_queries WHERE domain = 'ad.adserver-test.net' ORDER BY id DESC")
    assert row["status"] == "BLOCKED" and row["category"] == "ads"
    query("tracking-pixel-test.com")
    db.flush()
    assert db.scalar("SELECT category FROM dns_queries WHERE domain='tracking-pixel-test.com' ORDER BY id DESC") == "trackers"
    # desligar o AdBlock libera o domínio
    client.post("/quick/adblock", json={"enabled": False})
    assert _ip(query("ad.adserver-test.net")) == "93.184.216.34"
    client.post("/quick/adblock", json={"enabled": True})


def test_threat_feed_and_heuristic(client):
    db.execute("INSERT OR IGNORE INTO blocklists(name, url, category, enabled) VALUES ('Feed', 'https://t/feed', 'malware', 1)")
    lid = db.scalar("SELECT id FROM blocklists WHERE url = 'https://t/feed'")
    (config.LISTS_DIR / f"{lid}.txt").write_text("127.0.0.1 malware-cdn-test.xyz\n")
    manager.load_from_disk()
    assert _ip(query("malware-cdn-test.xyz")) == "0.0.0.0"
    assert _ip(query("login-secure.paypa1.com")) == "0.0.0.0"  # homóglifo -> bloqueado pela heurística
    time.sleep(0.2)
    events = client.get("/threat/events").json()["events"]
    by_domain = {e["domain"]: e for e in events}
    assert by_domain["malware-cdn-test.xyz"]["type"] == "MALWARE"
    assert by_domain["login-secure.paypa1.com"]["type"] == "PHISHING"
    assert by_domain["login-secure.paypa1.com"]["brand"] == "paypal"
    tid = by_domain["login-secure.paypa1.com"]["id"]
    detail = client.get(f"/threat/{tid}").json()
    assert detail["analysis"]["entropy"] > 0 and detail["attempts"] >= 1
    # whitelist a partir do modal
    client.post(f"/threat/{tid}/whitelist", json={"false_positive": True})
    assert _ip(query("login-secure.paypa1.com")) == "93.184.216.34"
    stats = client.get("/threat/stats").json()
    assert stats["malware"] >= 1
    assert any(b["name"] == "paypal" for b in client.get("/threat/stats").json()["brands"]) is False  # falso positivo some


def test_manual_check(client):
    r = client.post("/threat/check", json={"domain": "faceb00k-login.com"}).json()
    assert r["verdict"] == "THREAT" and r["type"] == "PHISHING"
    r = client.post("/threat/check", json={"domain": "github.com"}).json()
    assert r["verdict"] == "SAFE"
    assert client.post("/threat/check", json={"domain": "não é domínio"}).status_code == 400


def test_firefox_canary_and_doh_bypass(client):
    assert query("use-application-dns.net").header.rcode == RCODE.NXDOMAIN
    assert _ip(query("dns.google")) == "0.0.0.0"


def test_block_modes(client):
    client.put("/dns/settings", json={"block_mode": "nxdomain"})
    client.post("/adblock/custom", json={"domain": "mode-test.com", "kind": "block"})
    assert query("mode-test.com").header.rcode == RCODE.NXDOMAIN
    client.put("/dns/settings", json={"block_mode": "custom", "block_ip": "10.0.0.9"})
    assert _ip(query("mode-test.com")) == "10.0.0.9"
    assert client.put("/dns/settings", json={"block_ip": "abc"}).status_code == 400
    client.post("/dns/settings/reset")
    assert _ip(query("mode-test.com")) == "0.0.0.0"


def test_social_block_toggle(client):
    assert _ip(query("www.instagram.com")) == "93.184.216.34"
    client.post("/quick/social", json={"enabled": True})
    assert _ip(query("www.instagram.com")) == "0.0.0.0"
    client.post("/quick/social", json={"enabled": False})


def test_cache_hits(client):
    service.clear_cache()
    query("cache-test.org")
    query("cache-test.org")
    assert service.cache_entries() >= 1


def test_stats_and_log(client):
    s = client.get("/stats/summary").json()
    assert s["blocked_today"] >= 3 and s["allowed_today"] >= 1
    assert "ads" in s["categories"]
    log = client.get("/dns/log", params={"limit": 20}).json()["entries"]
    assert log and {"domain", "status", "time"} <= set(log[0])
    top = client.get("/adblock/top-blocked").json()["domains"]
    assert top


def test_lists_api(client):
    r = client.post("/adblock/lists", json={"name": "Minha lista", "url": "https://example.org/l.txt", "category": "ads"})
    assert r.status_code == 200
    lid = r.json()["id"]
    assert client.patch(f"/adblock/lists/{lid}", json={"enabled": False}).status_code == 200
    assert client.delete(f"/adblock/lists/{lid}").status_code == 200
    assert client.post("/adblock/lists", json={"name": "x", "url": "ftp://bad", "category": "ads"}).status_code == 400
    names = [l["name"] for l in client.get("/adblock/lists").json()["lists"]]
    assert "StevenBlack Hosts" in names and "Abuse.ch URLhaus" in names


def test_retired_list_url_is_migrated(client):
    """O hostfile oficial do URLhaus foi desativado (410 Gone): instalações antigas trocam para o espelho público."""
    from securedeck.db import db
    from securedeck.modules.blocklists import URLHAUS_URL, manager as lists

    db.execute("UPDATE blocklists SET url = ? WHERE name = 'Abuse.ch URLhaus'", ("https://urlhaus.abuse.ch/downloads/hostfile/",))
    lists.seed()
    row = db.one("SELECT url FROM blocklists WHERE name = 'Abuse.ch URLhaus'")
    assert row["url"] == URLHAUS_URL
    assert "abuse.ch/downloads/hostfile" not in str(db.all("SELECT url FROM blocklists"))


def test_system_dns_apply_and_restore(client):
    st = system_dns.apply()
    assert st["applied"] and "Wi-Fi" in st["protected_adapters"]
    assert ("set_dns", (12, ["127.0.0.1", "::1"])) in system.calls
    st = system_dns.restore()
    assert not st["applied"]
    assert ("reset_dns", 12) in system.calls  # adaptador era DHCP -> volta para DHCP


def test_doh_forward_sends_bytes_and_falls_back():
    """Regressão: o corpo do DoH precisa ser bytes (dnslib devolve bytearray) e,
    com DoH forçado, um provedor fora do ar não derruba a resolução."""
    import httpx
    from dnslib import QTYPE, RR, A, DNSRecord

    from conftest import ORIGINAL_FORWARD
    from securedeck.modules import dnsfilter

    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = req.read()
        assert isinstance(body, bytes)
        seen.append(req.url.host)
        if req.url.host == "1.1.1.1":
            return httpx.Response(503)
        q = DNSRecord.parse(body)
        reply = q.reply()
        reply.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("10.9.8.7"), ttl=60))
        return httpx.Response(200, content=bytes(reply.pack()))

    svc = dnsfilter.DNSFilterService.__new__(dnsfilter.DNSFilterService)
    svc.settings = {"upstream": "cloudflare", "doh": True}
    svc.force_doh = True
    svc._http = httpx.Client(transport=httpx.MockTransport(handler))
    data = ORIGINAL_FORWARD(svc, DNSRecord.question("example.com"))
    assert str(DNSRecord.parse(data).a.rdata) == "10.9.8.7"
    assert seen[0] == "1.1.1.1" and len(seen) == 2


def test_apply_refuses_when_upstream_down(client, monkeypatch):
    """O DNS do Windows só é alterado se o upstream responder (nunca deixa sem internet)."""
    import pytest

    system_dns.restore()
    monkeypatch.setattr(service, "probe", lambda require_doh=False: (False, "timeout"))
    with pytest.raises(RuntimeError):
        system_dns.apply()
    assert not system_dns.status()["applied"]


def test_guard_restores_dns_when_upstream_keeps_failing(client):
    import time as _t

    system_dns.apply()
    assert system_dns.status()["applied"]
    assert system_dns.guard() is False  # saudável: nada a fazer
    for _ in range(6):
        service._upstream_fail(RuntimeError("DoH: timeout"))
    service.up_fail_since = _t.time() - 30
    assert system_dns.guard() is True
    assert not system_dns.status()["applied"]
    assert service.up_fail_streak == 0
    # um sucesso zera a contagem de falhas
    service._upstream_fail(RuntimeError("x"))
    service._upstream_ok()
    assert not service.upstream_failing(min_failures=1, min_seconds=0)


def test_brand_tld_is_never_phishing():
    from securedeck.modules.threat import analyze_domain

    assert analyze_domain("discovery.roaming.windows.cloud.microsoft")["score"] == 0
    assert analyze_domain("paypa1-account-verify.top")["score"] >= 60


def test_brand_in_subdomain_needs_extra_signal():
    from securedeck.modules.threat import analyze_domain

    assert analyze_domain("googleads.g.doubleclick.net")["score"] < 40
    assert analyze_domain("paypal.com.secure-login.xyz")["score"] >= 60


def test_kill_switch_is_not_mistaken_for_upstream_failure(client):
    import time as _t

    from securedeck import app as app_mod
    from securedeck.modules.firewall import firewall

    client.post("/firewall/killswitch/enable")
    assert app_mod.network_cut_on_purpose()
    client.post("/firewall/killswitch/disable")
    assert app_mod.network_cut_on_purpose()  # período de carência logo após desligar
    firewall.kill_switch_changed = _t.time() - app_mod.KILL_SWITCH_GRACE_S - 1
    assert not app_mod.network_cut_on_purpose()


def test_firewall_rules_use_com_and_skip_unchanged(monkeypatch):
    from securedeck.winsys import FwRule, WindowsSystem

    calls = []
    ws = WindowsSystem()
    monkeypatch.setattr(ws, "run_ps", lambda script, timeout=60: calls.append(script) or "")
    rules = [FwRule("Block P2P ports (TCP out)", "Outbound", "Block", "TCP", ["6881-6889"]),
             FwRule("KILL SWITCH - block all outbound", "Outbound", "Block", "Any")]
    ws.replace_rules(rules)
    ws.replace_rules(list(rules))
    assert len(calls) == 1  # conjunto idêntico: nada a fazer
    script = calls[0]
    assert "HNetCfg.FwPolicy2" in script and "Grouping" in script
    assert "'SecureDeck: Block P2P ports (TCP out)' 2 0 6 '6881-6889' ''" in script
    assert "'SecureDeck: KILL SWITCH - block all outbound' 2 0 256 '' ''" in script
    ws.replace_rules([])
    assert len(calls) == 2
    ws.set_firewall_profiles(LogBlocked="True")
    ws.set_firewall_profiles(LogBlocked="True")
    assert len(calls) == 3


def test_threat_record_is_safe_under_concurrent_queries(client):
    import threading

    from securedeck.db import db
    from securedeck.modules.threat import analyze_domain, engine

    domain = "concurrent-paypa1-login.top"
    analysis = analyze_domain(domain)
    errors = []

    def hit():
        try:
            engine.record(domain, "PHISHING", 100, analysis, [], "BLOCKED", "127.0.0.1")
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=hit) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert db.scalar("SELECT attempts FROM threats WHERE domain = ?", (domain,)) == 12


def test_short_and_brazilian_brands_are_detected():
    from securedeck.modules.threat import analyze_domain

    assert analyze_domain("itau-seguranca-login.xyz")["score"] >= 60
    assert analyze_domain("dhl-entrega-pacote.top")["score"] >= 60
    assert analyze_domain("bradesco-atualizacao-cadastro.com")["score"] >= 60
    assert analyze_domain("itau.com.br")["score"] == 0
    assert analyze_domain("www.itau.com.br")["score"] == 0
    assert analyze_domain("itaucard.com.br")["score"] < 40  # marca curta dentro de outra palavra não conta
    assert analyze_domain("ebay.com")["score"] == 0
    assert analyze_domain("itau-unibanco.com.br")["score"] < 40  # só a marca, sem outro sinal: não alerta


def test_real_world_false_positives_seen_on_the_pc():
    """Domínios legítimos que apareceram como ameaça no uso real (Microsoft Store e CDN da Amazon)."""
    from securedeck.modules.threat import analyze_domain

    assert analyze_domain("store-images.s-microsoft.com")["score"] < 40
    assert analyze_domain("d3otp6i141k5zo.cloudfront.net")["score"] < 40  # nome gerado pela CloudFront
    # ...sem abrir brecha: golpes continuam pegos, inclusive hospedados na CloudFront
    assert analyze_domain("microsoft-login-verify.xyz")["score"] >= 60
    assert analyze_domain("paypal-secure.cloudfront.net")["score"] >= 40
    assert analyze_domain("x8f3k2j9q7w1z.com")["score"] >= 40  # DGA fora de CDN segue suspeito


def test_cdn_cname_targets_are_not_brand_impersonation():
    """Falsos positivos vistos no PC: destinos de CNAME da Cloudflare e a CDN da Apple."""
    from securedeck.modules.threat import analyze_domain

    for dom in ("authenticate.riotgames.com.cdn.cloudflare.net", "www.linkedin.com.cdn.cloudflare.net",
                "appleid.cdn-apple.com", "is1-ssl.mzstatic.com", "www.paypal.com.edgekey.net"):
        assert analyze_domain(dom)["score"] < 40, dom
    # golpes continuam pegos
    assert analyze_domain("appleid-verify-login.top")["score"] >= 60
    assert analyze_domain("riotgames.com.login-secure.xyz")["score"] >= 60
    assert analyze_domain("apple-suporte.com")["score"] >= 40


def test_outdated_heuristic_alerts_are_reevaluated():
    """Alertas gravados por um detector antigo somem se o atual não os considera mais ameaça."""
    import json

    from securedeck.db import db
    from securedeck.modules.threat import engine

    a = {"tags": ["brand impersonation: microsoft"], "brand": "microsoft"}
    for dom, src in (("store-images.s-microsoft.com", ["heuristic"]), ("secure-paypa1-login.top", ["heuristic"]),
                     ("old-feed-entry.example", ["heuristic", "feed:phishing"])):
        db.execute("DELETE FROM threats WHERE domain = ?", (dom,))
        db.execute("INSERT INTO threats(first_seen, last_seen, domain, type, score, tags, brand, sources, analysis, "
                   "action) VALUES (1,1,?, 'PHISHING', 40, '[]', NULL, ?, ?, 'ALLOWED')",
                   (dom, json.dumps(src), json.dumps(a)))
    removed = engine.reevaluate_stored()
    left = {r["domain"] for r in db.all("SELECT domain FROM threats")}
    assert "store-images.s-microsoft.com" in removed and "store-images.s-microsoft.com" not in left
    assert "secure-paypa1-login.top" in left  # golpe real continua
    assert "old-feed-entry.example" in left  # veio de lista: não é reavaliado pela heurística
    for dom in ("secure-paypa1-login.top", "old-feed-entry.example"):
        db.execute("DELETE FROM threats WHERE domain = ?", (dom,))
