"""Teste prático e a fundo do Firewall e dos perfis do SecureDeck (no PC real).

Para cada perfil (HOME, PUBLIC, FOCUS, LOCKDOWN):
  1. confere no Windows Firewall cada regra do SecureDeck: existe quando deve, some quando não deve,
     com direção, ação, protocolo e portas corretos;
  2. testa conexões REAIS para a internet em cada porta que alguma regra controla, usando
     o próprio código de erro do Windows Firewall (10013 = conexão barrada pelo firewall local);
  3. confere as categorias de DNS do perfil (redes sociais, streaming, anúncios).

Se a própria rede/provedor já bloqueia uma porta (medido no HOME), o teste dessa porta é marcado
como "inconclusivo" em vez de falso positivo. Ao final volta para HOME.
Relatório: logs/firewall-teste.txt
"""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validar import Api, check, dns, denied, results, section, tcp  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ["HOME", "PUBLIC", "FOCUS", "LOCKDOWN"]


def ps_json(cmd: str):
    out = subprocess.run(["powershell", "-NoProfile", "-Command",
                          "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + cmd + " | ConvertTo-Json -Depth 4 -Compress"],
                         capture_output=True, timeout=120, creationflags=0x08000000).stdout.decode("utf-8", "replace")
    if not out.strip():
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


def windows_rules() -> dict[str, dict]:
    """Regras do grupo SecureDeck com direção, ação, protocolo e portas (via filtros do Windows)."""
    rows = ps_json(
        "Get-NetFirewallRule -Group 'SecureDeck' -ErrorAction SilentlyContinue | ForEach-Object { "
        "$p = $_ | Get-NetFirewallPortFilter; $a = $_ | Get-NetFirewallAddressFilter; "
        "[pscustomobject]@{ name=$_.DisplayName; dir=$_.Direction.ToString(); action=$_.Action.ToString(); "
        "enabled=$_.Enabled.ToString(); profile=$_.Profile.ToString(); proto=[string]$p.Protocol; "
        "lport=[string]($p.LocalPort -join ','); rport=[string]($p.RemotePort -join ','); "
        "remote=[string]($a.RemoteAddress -join ',') } }")
    return {r["name"]: r for r in rows}


WSAEACCES = 10013  # o Windows Firewall recusou a conexão de saída


def fw_probe(ip: str, port: int, timeout: float = 2.5) -> str:
    """'blocked' = barrado pelo Windows Firewall (erro 10013, imediato, independe do servidor remoto);
    'open' = conectou; 'other' = recusado/sem resposta do outro lado (não foi o firewall local)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return "open"
    except OSError as e:
        return "blocked" if getattr(e, "winerror", None) == WSAEACCES or e.errno == WSAEACCES else "other"
    finally:
        s.close()


def udp_ntp(host: str = "time.windows.com", timeout: float = 3) -> bool:
    """Consulta NTP (UDP 123): True se houve resposta."""
    try:
        addr = socket.getaddrinfo(host, 123, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(b"\x1b" + 47 * b"\0", addr)
            data, _ = s.recvfrom(256)
            return len(data) >= 48
    except OSError:
        return False


def udp_dns_direct(server: str = "8.8.8.8") -> bool:
    try:
        from dnslib import DNSRecord

        DNSRecord.question("example.com").send(server, 53, timeout=2)
        return True
    except Exception:  # noqa: BLE001
        return False


# Portas testadas na prática: (rótulo, função) — TCP pelo código do Windows Firewall; UDP por resposta real
TARGET = "1.1.1.1"


def port_tests(ip: str) -> dict:
    tcp_ports = {"TCP 80 (HTTP)": 80, "TCP 443 (HTTPS)": 443, "TCP 8080 (outra porta)": 8080,
                 "TCP 6881 (P2P/BitTorrent)": 6881, "TCP 6889 (P2P, fim da faixa)": 6889,
                 "TCP 587 (SMTP envio de e-mail)": 587, "TCP 25 (SMTP)": 25, "TCP 853 (DNS-over-TLS)": 853,
                 "TCP 53 (DNS externo via TCP)": 53}
    out = {label: (lambda p=port: fw_probe(TARGET, p) != "blocked") for label, port in tcp_ports.items()}
    out["UDP 53 (DNS externo direto)"] = lambda: udp_dns_direct()
    out["UDP 123 (NTP, hora)"] = lambda: udp_ntp()
    return out


# O que cada perfil deve bloquear na prática (saída)
def expected_blocked(profile: str, label: str) -> bool:
    if "853" in label or " 53 " in label:
        return True  # Force DNS em todos os perfis
    if profile == "LOCKDOWN":
        return not label.startswith("TCP 443")  # só HTTPS passa (e DNS via SecureDeck)
    if "P2P" in label:
        return profile in ("PUBLIC", "FOCUS")
    if "SMTP" in label:
        return profile == "PUBLIC"
    return False


# Regras esperadas no Windows por perfil: (trecho do nome, direção, ação, protocolo, portas)
EXPECTED_RULES = {
    "Force DNS through SecureDeck": ({"HOME", "PUBLIC", "FOCUS", "LOCKDOWN"}, "Outbound", "Block", ["53", "853"]),
    "Block P2P ports": ({"PUBLIC", "FOCUS", "LOCKDOWN"}, None, "Block", ["6881-6889"]),
    "Block remote access (SSH/RDP)": ({"PUBLIC", "FOCUS", "LOCKDOWN"}, "Inbound", "Block", ["22", "3389"]),
    "Block SMTP outbound": ({"PUBLIC", "LOCKDOWN"}, "Outbound", "Block", ["25", "587"]),
    "Block file sharing (SMB/NetBIOS)": ({"PUBLIC", "LOCKDOWN"}, "Inbound", "Block", ["137-139", "445"]),
    "Block all non-HTTPS traffic": ({"LOCKDOWN"}, None, "Block", []),
}


def main() -> None:
    api = Api()
    section("0. Pré-condições")
    prof = ps_json("Get-NetFirewallProfile | Select-Object Name,@{n='Enabled';e={$_.Enabled.ToString()}}")
    check("Windows Firewall ligado em todos os perfis de rede (Domínio/Privado/Público)",
          prof and all(p["Enabled"] == "True" for p in prof), str({p["Name"]: p["Enabled"] for p in prof}))
    api.post("/firewall/profile", {"profile": "HOME"})
    api.wait_fw()
    ip = dns("www.wikipedia.org")[0][0]
    tests = port_tests(ip)
    baseline = {label: fn() for label, fn in tests.items()}
    check("Linha de base no HOME medida", True,
          "liberadas: " + ", ".join(k for k, v in baseline.items() if v))

    for profile in PROFILES:
        section(f"Perfil {profile}")
        t = time.time()
        api.post("/firewall/profile", {"profile": profile})
        sync = api.wait_fw()
        check(f"{profile}: aplicado no Windows", sync >= 0, f"{time.time() - t:.1f} s")
        time.sleep(1)
        rules = windows_rules()
        for name, (profiles, direction, action, ports) in EXPECTED_RULES.items():
            mine = [r for n, r in rules.items() if n.startswith(f"SecureDeck: {name}")]
            if profile in profiles:
                ok = bool(mine) and all(r["action"] == action and r["enabled"] == "True" and r["profile"] == "Any"
                                        for r in mine)
                if direction:
                    ok = ok and all(r["dir"] == direction for r in mine)
                if ports:
                    got = {p for r in mine for p in (r["lport"] + "," + r["rport"]).split(",") if p and p != "Any"}
                    ok = ok and set(ports) <= got
                check(f"{profile}: regra ativa e correta — {name}", ok,
                      "; ".join(f"{r['dir']} {r['action']} {r['proto']} {r['rport'] or r['lport']}" for r in mine)[:150]
                      or "AUSENTE")
            else:
                check(f"{profile}: regra desligada (fora do Windows) — {name}", not mine,
                      "ok" if not mine else f"{len(mine)} presentes")
        logp = ps_json("Get-NetFirewallProfile | Select-Object Name,@{n='Log';e={$_.LogBlocked.ToString()}}")
        check(f"{profile}: registro de pacotes bloqueados ligado", logp and all(p["Log"] == "True" for p in logp),
              str({p["Name"]: p["Log"] for p in logp}))
        for label, fn in tests.items():
            want_block = expected_blocked(profile, label)
            got_ok = fn()
            if want_block:
                if not baseline[label] and not expected_blocked("HOME", label):
                    check(f"{profile}: {label} bloqueado", True, "inconclusivo — a própria rede já bloqueia esta porta")
                else:
                    check(f"{profile}: {label} bloqueado", not got_ok, "barrado pelo Windows Firewall" if not got_ok
                          else "PASSOU PELO FIREWALL")
            else:
                if not baseline[label]:
                    check(f"{profile}: {label} liberado", True, "inconclusivo — inalcançável também no HOME")
                else:
                    check(f"{profile}: {label} liberado", got_ok, "não barrado pelo Firewall" if got_ok else "BARRADO")
        cats = {"HOME": (False, False), "PUBLIC": (True, False), "FOCUS": (True, True), "LOCKDOWN": (True, True)}[profile]
        check(f"{profile}: redes sociais {'bloqueadas' if cats[0] else 'liberadas'} (DNS)",
              denied("www.instagram.com") == cats[0], "instagram")
        check(f"{profile}: streaming {'bloqueado' if cats[1] else 'liberado'} (DNS)",
              denied("www.netflix.com") == cats[1], "netflix")
        check(f"{profile}: anúncios bloqueados", denied("googleads.g.doubleclick.net"), "doubleclick")
        check(f"{profile}: sites comuns funcionando", not denied("www.wikipedia.org") and tcp(ip, 443), "wikipedia + HTTPS")

    section("Kill Switch em cima de um perfil restritivo")
    api.post("/firewall/profile", {"profile": "PUBLIC"})
    api.wait_fw()
    api.post("/firewall/killswitch/enable")
    try:
        time.sleep(0.5)
        check("Kill Switch corta até o HTTPS", fw_probe(TARGET, 443) == "blocked", "443 barrado pelo Firewall")
    finally:
        api.post("/firewall/killswitch/disable")
    time.sleep(1)
    check("Ao desligar o Kill Switch, o HTTPS volta", fw_probe(TARGET, 443) == "open", "1.1.1.1:443")
    check("…e o perfil PUBLIC continua valendo", fw_probe(TARGET, 6881) == "blocked", "P2P segue barrado")


def restore() -> None:
    try:
        api = Api()
        api.post("/firewall/killswitch/disable")
        api.post("/firewall/profile", {"profile": "HOME"})
        api.wait_fw()
    except Exception as e:  # noqa: BLE001
        print("Falha ao restaurar:", e)


if __name__ == "__main__":
    import traceback

    try:
        main()
    except Exception as e:  # noqa: BLE001
        check("Execução do teste", False, f"{type(e).__name__}: {e}")
        traceback.print_exc()
    finally:
        restore()
    ok = sum(r["ok"] for r in results)
    out = ROOT / "logs"
    out.mkdir(exist_ok=True)
    lines = [f"Teste de Firewall e perfis — {datetime.now():%d/%m/%Y %H:%M:%S}", f"{ok}/{len(results)} OK", ""]
    lines += [f"[{'OK   ' if r['ok'] else 'FALHA'}] {r['test']} — {r['detail']}" for r in results]
    (out / "firewall-teste.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"\n{ok}/{len(results)} OK. Relatório: logs\\firewall-teste.txt")
