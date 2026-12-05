"""Testes do firewall (Windows simulado), perfis, kill switch e Focus Mode."""
import time

from conftest import query
from securedeck.winsys import system


def _set_profile(client, profile):
    """Troca o perfil e espera a sincronização do firewall (feita em segundo plano)."""
    r = client.post("/firewall/profile", json={"profile": profile}).json()
    for _ in range(200):
        st = client.get("/firewall/rules").json()
        if not st["syncing"]:
            return {**r, "sync_error": st["error"]}
        time.sleep(0.02)
    raise AssertionError("firewall sync did not finish")


def _rule_names():
    return [r.name for r in system.rules]


def test_profiles_and_sync(client):
    r = _set_profile(client, "PUBLIC")
    assert r["profile"] == "PUBLIC" and r["sync_error"] is None
    names = _rule_names()
    assert any(n.startswith("Block P2P ports") for n in names)
    assert any(n.startswith("Block remote access") for n in names)
    # perfil PUBLIC bloqueia redes sociais via DNS
    assert str(query("facebook.com").rr[0].rdata) == "0.0.0.0"
    _set_profile(client, "HOME")
    assert not any(n.startswith("Block P2P ports") for n in _rule_names())
    assert str(query("facebook.com").rr[0].rdata) == "93.184.216.34"
    comp = client.get("/firewall/profiles").json()["comparison"]
    p2p = next(c for c in comp if c["rule"] == "Block P2P ports")
    assert p2p["HOME"] is False and p2p["PUBLIC"] is True
    # linhas de DNS seguem a mesma leitura: ✔ = bloqueado naquele perfil
    social = next(c for c in comp if c["rule"] == "Block social media (DNS)")
    stream = next(c for c in comp if c["rule"] == "Block streaming (DNS)")
    assert (social["HOME"], social["PUBLIC"], social["FOCUS"], social["LOCKDOWN"]) == (False, True, True, True)
    assert (stream["HOME"], stream["PUBLIC"], stream["FOCUS"], stream["LOCKDOWN"]) == (False, False, True, True)


def test_log_dropped_sets_profile(client):
    _set_profile(client, "HOME")
    assert any(c[0] == "set_profiles" and c[1].get("LogBlocked") == "True" for c in system.calls)


def test_force_dns_only_when_dns_applied(client):
    _set_profile(client, "HOME")
    assert not any("Force DNS" in n for n in _rule_names())  # DNS do Windows não aplicado nos testes


def test_lockdown_blocks_non_https(client):
    _set_profile(client, "LOCKDOWN")
    names = _rule_names()
    assert any("Block all non-HTTPS traffic (TCP out)" in n for n in names)
    lock_tcp = next(r for r in system.rules if r.name.startswith("Block all non-HTTPS traffic (TCP out)"))
    assert lock_tcp.ports == ["1-442", "444-65535"]
    _set_profile(client, "HOME")


def test_kill_switch(client):
    r = client.post("/firewall/killswitch/enable").json()
    assert r["killswitch"] is True
    assert any("KILL SWITCH" in n for n in _rule_names())
    client.post("/firewall/killswitch/disable")
    assert not any("KILL SWITCH" in n for n in _rule_names())


def test_custom_rule_crud(client):
    bad = client.post("/firewall/rules", json={"name": "x", "protocol": "TCP", "ports": "99999", "direction": "OUT", "action": "BLOCK"})
    assert bad.status_code == 400
    r = client.post("/firewall/rules", json={"name": "Block Telnet", "protocol": "TCP", "ports": "23",
                                             "direction": "OUT", "action": "BLOCK", "priority": 40})
    assert r.status_code == 200
    rid = r.json()["rule"]["id"]
    assert any(n.startswith("Block Telnet") for n in _rule_names())
    client.put(f"/firewall/rules/{rid}", json={"ports": "23, 2323"})
    rule = next(x for x in system.rules if x.name.startswith("Block Telnet"))
    assert rule.ports == ["23", "2323"]
    client.post(f"/firewall/rules/{rid}/toggle", json={"enabled": False})
    assert not any(n.startswith("Block Telnet") for n in _rule_names())
    assert client.delete(f"/firewall/rules/{rid}").status_code == 200
    builtin = client.get("/firewall/rules").json()["rules"][0]["id"]
    assert client.delete(f"/firewall/rules/{builtin}").status_code == 400


def test_focus_cycle_blocks_distractions(client):
    client.put("/focus/settings", json={"focusDuration": 1, "shortBreak": 1, "autoStartBreaks": False, "blockSocial": False})
    assert str(query("youtube.com").rr[0].rdata) == "93.184.216.34"
    st = client.post("/focus/start").json()
    assert st["running"] and st["phase"] == "FOCUS" and st["remaining"] <= 60
    assert str(query("www.youtube.com").rr[0].rdata) == "0.0.0.0"  # bloqueado durante o foco
    client.post("/focus/domains", json={"domain": "https://news.ycombinator.com/item?id=1"})
    assert "news.ycombinator.com" in client.get("/focus/domains").json()["domains"]
    assert str(query("news.ycombinator.com").rr[0].rdata) == "0.0.0.0"
    st = client.post("/focus/pause").json()
    assert not st["running"]
    st = client.post("/focus/skip").json()
    assert st["phase"] == "SHORT_BREAK"
    assert str(query("youtube.com").rr[0].rdata) == "93.184.216.34"  # liberado na pausa
    client.post("/focus/stop")
    assert client.get("/focus/status").json()["phase"] == "IDLE"


def test_focus_completion_records_history(client):
    from securedeck.modules.focus import focus
    client.put("/focus/settings", json={"focusDuration": 1, "autoStartBreaks": False})
    client.post("/focus/start")
    focus.ends_at = time.time() - 1  # simula o fim do tempo
    deadline = time.time() + 3
    while time.time() < deadline and focus.phase == "FOCUS":
        time.sleep(0.1)
    assert focus.phase in ("SHORT_BREAK", "LONG_BREAK")
    stats = client.get("/focus/stats").json()
    assert stats["completed_today"] >= 1 and stats["streak_days"] >= 1
    hm = client.get("/focus/history", params={"period": "week"}).json()
    assert sum(map(sum, hm["grid"])) >= 1 and hm["best_day"]
    client.post("/focus/stop")


def _focus_clocks(monkeypatch, wall_offset, awake_offset):
    """Desloca o relógio de parede e o relógio "acordado" vistos pelo Focus Service."""
    import types
    import securedeck.modules.focus as fm

    real_time, real_mono = time.time, time.monotonic
    fake = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith("_")})
    fake.time = lambda: real_time() + wall_offset[0]
    fake.monotonic = lambda: real_mono() + awake_offset[0]
    monkeypatch.setattr(fm, "time", fake)


def test_focus_ends_after_computer_sleeps(client, monkeypatch):
    """Volta da suspensão: o relógio de parede andou 1 h e o monotônico não (como no Modern Standby).
    O foco deve terminar; antes, o salto era "compensado" e o fim do foco era empurrado a noite toda."""
    from securedeck.modules.focus import focus
    wall, awake = [0.0], [0.0]
    _focus_clocks(monkeypatch, wall, awake)
    client.put("/focus/settings", json={"focusDuration": 25, "autoStartBreaks": False})
    client.post("/focus/start")
    try:
        wall[0] = 3600.0  # o PC ficou em espera por uma hora
        deadline = time.time() + 3
        while time.time() < deadline and focus.phase == "FOCUS":
            time.sleep(0.1)
        assert focus.phase in ("SHORT_BREAK", "LONG_BREAK")
    finally:
        client.post("/focus/stop")


def test_focus_ignores_clock_set_back(client, monkeypatch):
    """Atrasar o relógio do Windows não muda o tempo que falta."""
    from securedeck.modules.focus import focus
    wall, awake = [0.0], [0.0]
    _focus_clocks(monkeypatch, wall, awake)
    client.put("/focus/settings", json={"focusDuration": 25, "autoStartBreaks": False})
    client.post("/focus/start")
    try:
        wall[0] = -3600.0  # relógio atrasado em 1 hora
        time.sleep(1.5)
        assert focus.phase == "FOCUS" and 20 * 60 < focus.time_left() <= 25 * 60
    finally:
        client.post("/focus/stop")


def test_quick_controls(client):
    q = client.get("/quick").json()
    assert set(q) == {"adblock", "phishing", "social", "focus", "killswitch", "autoupdate"}
    assert client.post("/quick/phishing", json={"enabled": False}).json()["phishing"] is False
    client.post("/quick/phishing", json={"enabled": True})
    assert client.post("/quick/nao-existe", json={"enabled": True}).status_code == 404


def test_module_restart(client):
    assert client.post("/modules/adblock/restart").status_code == 200
    assert str(query("example.com").rr[0].rdata) == "93.184.216.34"


def test_focus_overrides_whitelist_and_tracks_ips(client):
    from securedeck.modules.dnsfilter import service as dns

    client.post("/adblock/custom", json={"domain": "youtube.com", "kind": "allow"})
    dns.clear_cache()
    assert str(query("www.youtube.com").rr[0].rdata) == "93.184.216.34"  # liberado e IP registrado
    client.post("/focus/start")
    try:
        assert str(query("www.youtube.com").rr[0].rdata) == "0.0.0.0"  # foco vence a whitelist
        exclusive, shared = dns.ips_now_blocked()
        assert "93.184.216.34" in exclusive + shared
    finally:
        client.post("/focus/stop")
        client.delete("/adblock/custom", params={"domain": "youtube.com", "kind": "allow"})
    assert str(query("www.youtube.com").rr[0].rdata) == "93.184.216.34"


def test_temporary_enforcement_rules(client):
    from securedeck.modules.firewall import firewall

    firewall.temp_block_ips = ["203.0.113.7"]
    firewall.temp_block_until = time.time() + 60
    try:
        _set_profile(client, "HOME")
        rules = {r.name: r for r in system.rules}
        held = next(r for n, r in rules.items() if n.startswith("Enforce new blocks"))
        assert held.remote == ["203.0.113.7"]
        assert any(n.startswith("Reset QUIC sessions") for n in rules)
    finally:
        firewall.temp_block_ips, firewall.temp_block_until = [], 0
        _set_profile(client, "HOME")
    assert not any(n.startswith(("Enforce new blocks", "Reset QUIC")) for n in _rule_names())


def test_focus_block_uses_short_ttl(client):
    """Bloqueios do foco expiram rápido no cache do navegador: ao parar o foco o site volta na hora."""
    client.post("/focus/start")
    try:
        r = query("www.instagram.com")
        assert str(r.rr[0].rdata) == "0.0.0.0" and r.rr[0].ttl <= 10
    finally:
        client.post("/focus/stop")


def test_switchable_domains_get_short_ttl_when_allowed(client):
    """Sites que o foco pode bloquear chegam ao navegador com validade curta (bloqueio em segundos)."""
    from securedeck.modules.dnsfilter import service as dns

    dns.clear_cache()
    assert query("www.youtube.com").rr[0].ttl <= 10
    assert query("example-normal-site.org").rr[0].ttl == 300


def test_focus_session_survives_service_restart(client):
    from securedeck.modules.focus import FocusService, focus

    client.post("/focus/start")
    try:
        fresh = FocusService()  # simula o serviço reiniciado
        fresh.restore()
        assert fresh.phase == "FOCUS" and fresh.running and fresh.blocking()
        assert abs(fresh.time_left() - focus.time_left()) <= 2
    finally:
        client.post("/focus/stop")
    fresh = FocusService()
    fresh.restore()
    assert fresh.phase == "IDLE" and not fresh.blocking()


def test_focus_blocks_whole_site_family(client):
    """YouTube aberto continua tocando vídeo se só youtube.com for bloqueado: a família inteira entra."""
    client.put("/focus/settings", json={"focusDuration": 25, "shortBreak": 5, "autoStartBreaks": False,
                                        "blockSocial": False})
    assert str(query("rr5---sn-abc.googlevideo.com").rr[0].rdata) == "93.184.216.34"
    client.post("/focus/start")
    try:
        for name in ("rr5---sn-abc.googlevideo.com", "i.ytimg.com", "youtubei.googleapis.com",
                     "scontent.cdninstagram.com", "ipv4-c001.nflxvideo.net"):
            assert str(query(name).rr[0].rdata) == "0.0.0.0", name
        # o resto do Google continua liberado
        assert str(query("www.googleapis.com").rr[0].rdata) == "93.184.216.34"
        assert str(query("www.google.com").rr[0].rdata) == "93.184.216.34"
    finally:
        client.post("/focus/stop")
    assert str(query("i.ytimg.com").rr[0].rdata) == "93.184.216.34"


def test_shared_ipv6_sessions_are_reset_briefly(client):
    from securedeck.modules.firewall import firewall

    firewall.reset_ips = ["2800:3f0:4001:83c::200e"]
    firewall.reset_until = time.time() + 60
    try:
        _set_profile(client, "HOME")
        rules = {r.name: r for r in system.rules}
        rst = next(r for n, r in rules.items() if n.startswith("Reset IPv6 sessions"))
        assert rst.remote == ["2800:3f0:4001:83c::200e"] and rst.action == "Block"
    finally:
        firewall.reset_ips, firewall.reset_until = [], 0
        _set_profile(client, "HOME")
    assert not any(n.startswith("Reset IPv6") for n in _rule_names())
