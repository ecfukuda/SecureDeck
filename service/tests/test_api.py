"""Testes da API Gateway, autenticação e métricas."""
import time

from fastapi.testclient import TestClient

from securedeck import auth
from securedeck.app import app


def test_requires_token():
    with TestClient(app) as c:
        assert c.get("/status").status_code == 401
        assert c.get("/health").status_code == 200
        assert c.post("/auth/token", json={"api_key": "errada"}).status_code == 401


def test_websocket_rejects_without_token():
    with TestClient(app) as c:
        try:
            with c.websocket_connect("/ws") as ws:
                ws.receive_json()
            raise AssertionError("conexão sem token deveria ser recusada")
        except Exception as e:  # noqa: BLE001
            assert "4401" in repr(e) or "WebSocketDisconnect" in type(e).__name__


def test_status_lists_all_modules(client):
    data = client.get("/status").json()
    assert [m["name"] for m in data["modules"]] == [
        "Network Monitor", "AdBlock Service", "Threat Detection", "Firewall Service", "Focus Service", "API Gateway"]
    assert data["dns"]["running"] is True


def test_network_stats_has_real_metrics(client):
    data = client.get("/network/stats").json()
    assert 0 <= data["cpu_percent"] <= 100
    assert 0 < data["ram_used"] <= data["ram_total"]
    assert 0 < data["disk_used"] <= data["disk_total"]
    assert data["host"]


def test_websocket_streams_metrics(client):
    tok = client.headers["Authorization"][7:]
    with client.websocket_connect(f"/ws?token={tok}") as ws:
        deadline = time.time() + 5
        seen = set()
        while time.time() < deadline and not {"metrics", "focus", "quick"} <= seen:  # a ordem dos eventos varia
            seen.add(ws.receive_json()["type"])
        assert {"metrics", "focus", "quick"} <= seen


def test_logs_persisted(client):
    logs = client.get("/logs").json()["logs"]
    assert any("started" in line["msg"] for line in logs)


def test_cors_allows_electron_origin(client):
    r = client.get("/health", headers={"Origin": "app://securedeck"})
    assert r.headers.get("access-control-allow-origin") == "app://securedeck"


def test_cors_rejects_other_sites(client):
    r = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers


def test_api_key_file_created():
    from securedeck import config
    assert config.API_KEY_PATH.exists()
    assert auth.api_key() == config.API_KEY_PATH.read_text().strip()


def test_status_latencies_are_measured(client):
    mods = {m["name"]: m for m in client.get("/status").json()["modules"]}
    for name in ("Network Monitor", "Threat Detection", "Firewall Service", "Focus Service", "API Gateway"):
        ms = mods[name]["latency_ms"]
        assert isinstance(ms, (int, float)) and ms >= 0  # medido a cada consulta
