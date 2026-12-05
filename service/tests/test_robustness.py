"""Robustez da API: entradas inválidas nunca podem derrubar o serviço (erro 500).

Roda por último (ordem alfabética dos arquivos) e devolve o estado ao padrão no final.
"""
import pytest
from fastapi.routing import APIRoute

from conftest import query
from securedeck.app import app

BAD_BODIES = [
    {},
    [],
    "texto",
    123,
    None,
    {"domain": "'; DROP TABLE threats;--", "kind": "block"},
    {"domain": "a" * 5000, "name": "b" * 5000, "url": "c" * 5000},
    {"enabled": "talvez", "profile": "<script>alert(1)</script>", "ports": "99999-1"},
    {"cache_size": "abc", "cache_ttl": [], "log_retention_days": {"x": 1}, "upstream": 42},
    {"focusDuration": "muito", "shortBreak": None, "sessionsPerCycle": -5, "blockSocial": "sim"},
    {"protocol": "ICMP", "direction": "SIDEWAYS", "action": "MAYBE", "ports": "abc"},
    {"task": {"nested": True}, "domain": ["lista"], "url": "file:///C:/Windows/win.ini", "category": "ads"},
]
PATH_VALUES = ["999999", "abc", "-1", "0"]


def _routes():
    out = []
    for r in app.routes:
        if not isinstance(r, APIRoute) or r.path in ("/docs", "/openapi.json", "/redoc"):
            continue
        for m in r.methods - {"HEAD", "OPTIONS"}:
            out.append((m, r.path))
    return sorted(out)


def _fill(path: str, value: str) -> str:
    import re

    return re.sub(r"\{[^}]+\}", value, path)


@pytest.mark.parametrize("method,path", _routes())
def test_no_server_error_on_bad_input(client, method, path):
    paths = {_fill(path, v) for v in PATH_VALUES} if "{" in path else {path}
    for p in paths:
        if method in ("GET", "DELETE"):
            for params in ({}, {"limit": "abc", "domain": "%%%", "kind": "x", "period": "x", "status": "x"}):
                r = client.request(method, p, params=params)
                assert r.status_code < 500, (method, p, params, r.status_code, r.text[:200])
        else:
            for body in BAD_BODIES:
                r = client.request(method, p, json=body)
                assert r.status_code < 500, (method, p, body if len(str(body)) < 200 else "...", r.status_code,
                                             r.text[:200])


def test_specific_validation(client):
    assert client.post("/adblock/custom", json={"domain": "not a domain", "kind": "block"}).status_code == 400
    assert client.post("/adblock/custom", json={"domain": "ok.example", "kind": "maybe"}).status_code == 400
    rule = {"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "500-100"}
    assert client.post("/firewall/rules", json=rule).status_code == 400  # intervalo invertido
    for url in ("http://127.0.0.1:8000/status", "http://localhost/x", "http://192.168.0.1/list.txt",
                "file:///C:/Windows/win.ini", "http://[::1]/x"):
        r = client.post("/adblock/lists", json={"name": "x", "url": url, "category": "ads"})
        assert r.status_code == 400, url
    assert client.put("/dns/settings", json={"cache_size": "abc"}).status_code == 400
    assert client.put("/dns/settings", json={"upstream": "nao-existe"}).status_code == 400


def test_string_booleans_are_understood(client):
    client.put("/dns/settings", json={"log_queries": "false"})
    assert client.get("/dns/settings").json()["settings"]["log_queries"] is False
    client.put("/dns/settings", json={"log_queries": "true"})
    assert client.get("/dns/settings").json()["settings"]["log_queries"] is True


def test_hosts_file_override_is_detected(client):
    from securedeck import app as app_mod
    from securedeck.winsys import system

    system.hosts_text = "127.0.0.1 localhost\n142.250.1.1 www.facebook.com # tentativa de burlar\n"
    client.post("/firewall/profile", json={"profile": "PUBLIC"})  # PUBLIC bloqueia redes sociais
    try:
        found = app_mod.check_hosts_overrides()
        assert any(f["domain"] == "www.facebook.com" and f["ip"] == "142.250.1.1" for f in found)
        assert any("Hosts file overrides" in l["msg"] for l in client.get("/logs?limit=50").json()["logs"])
    finally:
        system.hosts_text = ""
        client.post("/firewall/profile", json={"profile": "HOME"})
    assert app_mod.check_hosts_overrides() == []


def test_state_restored_after_fuzzing(client):
    """Deixa o ambiente limpo depois da bateria acima."""
    client.post("/firewall/killswitch/disable")
    client.post("/focus/stop")
    client.post("/dns/settings/reset")
    client.post("/firewall/profile", json={"profile": "HOME"})
    st = client.get("/status").json()
    assert st["profile"] == "HOME" and not st["kill_switch"]
    assert str(query("example.com").rr[0].rdata) == "93.184.216.34"
