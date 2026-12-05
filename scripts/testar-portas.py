"""Teste prático e a fundo das REGRAS PERSONALIZADAS de porta do SecureDeck (no PC real).

Cria regras pela mesma API usada pela tela "Firewall & Profiles" e confere, para cada uma:
  * se a regra aparece no Windows Defender Firewall com nome, direção, ação, protocolo e portas corretos;
  * se a conexão REAL para a internet naquela porta passa a ser barrada pelo Windows Firewall
    (erro 10013 do Windows) e se as portas vizinhas continuam liberadas;
  * edição, liga/desliga, troca de perfil, exclusão, validação de entradas, muitas regras de uma vez,
    nomes com acentos e aspas, regra de entrada (IN), UDP, TCP/UDP, ALLOW e interação com o Kill Switch.

Tudo o que é criado começa com "SDTEST" e é removido no final, mesmo se algo falhar.
Relatório: logs/portas-teste.txt
"""
from __future__ import annotations

import socket
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validar import Api, check, dns, results, section  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("testar_firewall", Path(__file__).resolve().parent / "testar-firewall.py")
_tf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tf)
fw_probe, udp_ntp, windows_rules = _tf.fw_probe, _tf.udp_ntp, _tf.windows_rules

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "SDTEST"


def target_ip() -> str:
    """portquiz.net responde em todas as portas TCP: uma porta liberada conecta de verdade."""
    try:
        ips, _ = dns("portquiz.net")
        ips = [i for i in ips if i not in ("0.0.0.0", "::")]
        if ips:
            return ips[0]
    except Exception:  # noqa: BLE001
        pass
    return "1.1.1.1"


IP = "1.1.1.1"


def blocked(port: int) -> bool:
    return fw_probe(IP, port) == "blocked"


def mine(rules: dict, name: str) -> list[dict]:
    return [r for n, r in rules.items() if n.startswith(f"SecureDeck: {name} [")]


def describe(rs: list[dict]) -> str:
    return "; ".join(f"{r['dir']} {r['action']} {r['proto']} {(r['rport'] if r['dir'] == 'Outbound' else r['lport']) or '*'}"
                     for r in rs)[:160] \
        or "AUSENTE no Windows"


def ports_of(r: dict) -> set[str]:
    raw = (r["rport"] if r["dir"] == "Outbound" else r["lport"]) or ""
    return {p.strip() for p in raw.split(",") if p.strip() and p.strip() != "Any"}


def add(api: Api, **rule) -> int:
    r = api.post("/firewall/rules", rule)
    api.wait_fw()
    return r["rule"]["id"]


def find_rule(api: Api, rid: int) -> dict | None:
    return next((r for r in api.get("/firewall/rules")["rules"] if r["id"] == rid), None)


def main() -> None:
    global IP
    api = Api()
    section("0. Pré-condições")
    api.post("/firewall/killswitch/disable")
    api.post("/firewall/profile", {"profile": "HOME"})
    api.wait_fw()
    IP = target_ip()
    check("Destino de teste resolvido pelo SecureDeck", IP != "1.1.1.1", f"portquiz.net = {IP}")
    probe_ports = [8080, 8081, 8443, 2222, 5555, 8999, 9000, 9005, 9010, 9011, 9100, 443]
    base = {p: fw_probe(IP, p) for p in probe_ports}
    check("Linha de base: nenhuma das portas de teste é barrada pelo Windows no HOME",
          all(v != "blocked" for v in base.values()),
          ", ".join(f"{p}={v}" for p, v in base.items()))
    ntp0 = udp_ntp()
    check("Linha de base: NTP (UDP 123) responde", ntp0, "time.windows.com")

    # ------------------------------------------------------------------ 1
    section("1. Bloqueio de uma porta TCP de saída")
    t = time.time()
    r1 = add(api, name=f"{PREFIX} Bloquear 8080", protocol="TCP", direction="OUT", action="BLOCK", ports="8080")
    dt = time.time() - t
    rs = mine(windows_rules(), f"{PREFIX} Bloquear 8080")
    check("Regra criada no Windows Firewall", len(rs) == 1, describe(rs))
    check("Direção Saída, ação Bloquear, protocolo TCP, porta remota 8080",
          len(rs) == 1 and rs[0]["dir"] == "Outbound" and rs[0]["action"] == "Block" and rs[0]["proto"] == "TCP"
          and ports_of(rs[0]) == {"8080"}, describe(rs))
    check("Regra ligada e válida em todos os perfis de rede do Windows",
          len(rs) == 1 and rs[0]["enabled"] == "True" and rs[0]["profile"] == "Any", rs[0]["profile"] if rs else "-")
    check("Aplicada em menos de 3 s", dt < 3, f"{dt:.2f} s")
    check("Conexão real na porta 8080 é barrada", blocked(8080), "erro 10013 do Windows Firewall")
    check("Porta vizinha 8081 continua liberada", not blocked(8081), fw_probe(IP, 8081))
    check("HTTPS (443) continua liberado", not blocked(443), fw_probe(IP, 443))
    row = find_rule(api, r1)
    check("Regra aparece na lista da interface, ativa no perfil atual",
          bool(row) and row["enabled"] and not row["builtin"], str({k: row[k] for k in ("name", "ports", "enabled")})
          if row else "não listada")
    comp = api.get("/firewall/profiles")["comparison"]
    line = next((c for c in comp if c["rule"] == f"{PREFIX} Bloquear 8080"), None)
    check("Tabela de comparação: ativa só no HOME", bool(line) and line["HOME"] and not
          (line["PUBLIC"] or line["FOCUS"] or line["LOCKDOWN"]), str(line))

    # ------------------------------------------------------------------ 2
    section("2. Edição da regra (troca de porta)")
    api.put(f"/firewall/rules/{r1}", {"ports": "8443"})
    api.wait_fw()
    rs = mine(windows_rules(), f"{PREFIX} Bloquear 8080")
    check("Windows atualizado para a porta 8443", len(rs) == 1 and ports_of(rs[0]) == {"8443"}, describe(rs))
    check("Porta antiga (8080) volta a funcionar", not blocked(8080), fw_probe(IP, 8080))
    check("Porta nova (8443) passa a ser barrada", blocked(8443), "10013")
    api.put(f"/firewall/rules/{r1}", {"name": f"{PREFIX} Renomeada", "ports": "8080, 8443, 2222"})
    api.wait_fw()
    w = windows_rules()
    rs = mine(w, f"{PREFIX} Renomeada")
    check("Renomear troca a regra no Windows (sem sobrar a antiga)",
          len(rs) == 1 and not mine(w, f"{PREFIX} Bloquear 8080"), describe(rs))
    check("Várias portas separadas por vírgula ficam na regra", len(rs) == 1 and ports_of(rs[0]) == {"8080", "8443", "2222"},
          describe(rs))
    check("As três portas são barradas na prática", all(blocked(p) for p in (8080, 8443, 2222)),
          ", ".join(f"{p}={fw_probe(IP, p)}" for p in (8080, 8443, 2222)))
    check("Outra porta (5555) segue liberada", not blocked(5555), fw_probe(IP, 5555))

    # ------------------------------------------------------------------ 3
    section("3. Desligar e religar a regra")
    api.post(f"/firewall/rules/{r1}/toggle", {"enabled": False})
    api.wait_fw()
    check("Desligada: some do Windows", not mine(windows_rules(), f"{PREFIX} Renomeada"), "ok")
    check("Desligada: portas liberadas na prática", not any(blocked(p) for p in (8080, 8443, 2222)), "ok")
    api.post(f"/firewall/rules/{r1}/toggle", {"enabled": True})
    api.wait_fw()
    check("Religada: volta ao Windows", len(mine(windows_rules(), f"{PREFIX} Renomeada")) == 1, "ok")
    check("Religada: portas barradas de novo", all(blocked(p) for p in (8080, 8443, 2222)), "ok")
    for i in range(6):  # liga/desliga rápido, como cliques seguidos
        api.c.post(f"/firewall/rules/{r1}/toggle", json={"enabled": i % 2 == 1})
    api.wait_fw()
    time.sleep(1)
    api.wait_fw()
    rs = mine(windows_rules(), f"{PREFIX} Renomeada")
    row = find_rule(api, r1)
    check("Após 6 cliques rápidos, Windows e interface concordam (regra ligada)",
          bool(row) and row["enabled"] and len(rs) == 1 and blocked(8080), describe(rs))

    # ------------------------------------------------------------------ 4
    section("4. Regra personalizada x perfis")
    api.post("/firewall/profile", {"profile": "PUBLIC"})
    api.wait_fw()
    check("No PUBLIC (onde não foi ativada) a regra sai do Windows",
          not mine(windows_rules(), f"{PREFIX} Renomeada"), "ok")
    check("No PUBLIC a porta 8080 fica liberada", not blocked(8080), fw_probe(IP, 8080))
    api.post(f"/firewall/rules/{r1}/toggle", {"enabled": True})
    api.wait_fw()
    check("Ativar também no PUBLIC aplica no Windows", blocked(8080) and blocked(2222), "ok")
    check("…junto com as regras do próprio PUBLIC (P2P 6881 barrado)", blocked(6881), "ok")
    api.post("/firewall/profile", {"profile": "HOME"})
    api.wait_fw()
    check("De volta ao HOME a regra continua valendo", blocked(8080), "ok")
    comp = api.get("/firewall/profiles")["comparison"]
    line = next((c for c in comp if c["rule"] == f"{PREFIX} Renomeada"), None)
    check("Comparação mostra HOME e PUBLIC ativos", bool(line) and line["HOME"] and line["PUBLIC"]
          and not line["FOCUS"], str(line))

    # ------------------------------------------------------------------ 5
    section("5. Intervalo de portas")
    r2 = add(api, name=f"{PREFIX} Faixa 9000-9010", protocol="TCP", direction="OUT", action="BLOCK", ports="9000-9010")
    rs = mine(windows_rules(), f"{PREFIX} Faixa 9000-9010")
    check("Faixa registrada no Windows", len(rs) == 1 and ports_of(rs[0]) == {"9000-9010"}, describe(rs))
    check("Início, meio e fim da faixa barrados (9000, 9005, 9010)", all(blocked(p) for p in (9000, 9005, 9010)), "ok")
    check("Fora da faixa liberado (8999 e 9011)", not blocked(8999) and not blocked(9011),
          f"8999={fw_probe(IP, 8999)}, 9011={fw_probe(IP, 9011)}")

    # ------------------------------------------------------------------ 6
    section("6. UDP de saída")
    r3 = add(api, name=f"{PREFIX} Bloquear NTP", protocol="UDP", direction="OUT", action="BLOCK", ports="123")
    rs = mine(windows_rules(), f"{PREFIX} Bloquear NTP")
    check("Regra UDP no Windows", len(rs) == 1 and rs[0]["proto"] == "UDP" and ports_of(rs[0]) == {"123"}, describe(rs))
    if ntp0:
        check("NTP (UDP 123) deixa de responder", not udp_ntp(), "time.windows.com")
    else:
        check("NTP (UDP 123) deixa de responder", True, "inconclusivo — a rede já bloqueava NTP")
    check("A regra UDP não afeta o HTTPS", not blocked(443), "443 ok")
    api.delete(f"/firewall/rules/{r3}")
    api.wait_fw()
    check("Excluída: some do Windows", not mine(windows_rules(), f"{PREFIX} Bloquear NTP"), "ok")
    if ntp0:
        check("Excluída: NTP volta a responder", udp_ntp(), "time.windows.com")

    # ------------------------------------------------------------------ 7
    section("7. TCP/UDP nos dois sentidos e regra de entrada")
    r4 = add(api, name=f"{PREFIX} Ambos 5555", protocol="TCP/UDP", direction="BOTH", action="BLOCK", ports="5555")
    rs = mine(windows_rules(), f"{PREFIX} Ambos 5555")
    combos = {(r["dir"], r["proto"]) for r in rs}
    check("TCP/UDP + BOTH gera 4 regras no Windows (TCP/UDP x entrada/saída)",
          combos == {("Inbound", "TCP"), ("Inbound", "UDP"), ("Outbound", "TCP"), ("Outbound", "UDP")}, describe(rs))
    check("Todas com a porta 5555 (remota na saída, local na entrada)",
          len(rs) == 4 and all(ports_of(r) == {"5555"} for r in rs), describe(rs))
    check("Saída TCP 5555 barrada na prática", blocked(5555), "10013")
    r5 = add(api, name=f"{PREFIX} Entrada 3390", protocol="TCP", direction="IN", action="BLOCK", ports="3390")
    rs = mine(windows_rules(), f"{PREFIX} Entrada 3390")
    check("Regra de entrada: Inbound, Block, porta LOCAL 3390",
          len(rs) == 1 and rs[0]["dir"] == "Inbound" and rs[0]["action"] == "Block" and rs[0]["lport"] == "3390",
          describe(rs))
    check("Regra de entrada não afeta conexões de saída na mesma porta", not blocked(3390), fw_probe(IP, 3390))

    # ------------------------------------------------------------------ 8
    section("8. Regra ALLOW e precedência do bloqueio")
    r6 = add(api, name=f"{PREFIX} Permitir 9100", protocol="TCP", direction="OUT", action="ALLOW", ports="9100")
    rs = mine(windows_rules(), f"{PREFIX} Permitir 9100")
    check("Regra ALLOW criada como Allow no Windows", len(rs) == 1 and rs[0]["action"] == "Allow", describe(rs))
    check("Porta 9100 liberada", not blocked(9100), fw_probe(IP, 9100))
    api.post("/firewall/killswitch/enable")
    try:
        time.sleep(0.8)
        check("Kill Switch vence a regra ALLOW (9100 barrada)", blocked(9100), "bloqueio tem precedência no Windows")
        check("Kill Switch barra também as portas das regras personalizadas e o HTTPS", blocked(443) and blocked(8080), "ok")
    finally:
        api.post("/firewall/killswitch/disable")
        api.wait_fw()
    time.sleep(0.8)
    check("Kill Switch desligado: HTTPS volta e a regra personalizada segue valendo",
          not blocked(443) and blocked(8080) and not blocked(9100), "ok")

    # ------------------------------------------------------------------ 9
    section("9. Nomes com acentos, aspas e símbolos")
    nome = f"{PREFIX} Ção d'Água \"teste\" & $x"
    r7 = add(api, name=nome, protocol="TCP", direction="OUT", action="BLOCK", ports="7777")
    rs = mine(windows_rules(), nome)
    check("Nome com acentos/aspas/símbolos chega intacto ao Windows", len(rs) == 1, describe(rs))
    check("…e bloqueia a porta 7777", blocked(7777), "ok")
    api.delete(f"/firewall/rules/{r7}")
    api.wait_fw()
    check("…e é removido sem sobrar nada", not mine(windows_rules(), nome), "ok")

    # ------------------------------------------------------------------ 10
    section("10. Validação de entradas (devem ser recusadas)")
    invalid = [
        ({"name": "", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "80"}, "nome vazio"),
        ({"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "0"}, "porta 0"),
        ({"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "65536"}, "porta 65536"),
        ({"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "abc"}, "porta com letras"),
        ({"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "500-100"}, "faixa invertida"),
        ({"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK", "ports": "-5"}, "porta negativa"),
        ({"name": "x", "protocol": "ANY", "direction": "OUT", "action": "BLOCK", "ports": "80"}, "ANY com porta"),
        ({"name": "x", "protocol": "ICMP", "direction": "OUT", "action": "BLOCK", "ports": "*"}, "protocolo inválido"),
        ({"name": "x", "protocol": "TCP", "direction": "SIDE", "action": "BLOCK", "ports": "80"}, "direção inválida"),
        ({"name": "x", "protocol": "TCP", "direction": "OUT", "action": "DROPALL", "ports": "80"}, "ação inválida"),
    ]
    before = len(api.get("/firewall/rules")["rules"])
    for body, label in invalid:
        r = api.c.post("/firewall/rules", json=body)
        check(f"Recusa: {label}", r.status_code == 400, f"HTTP {r.status_code}")
    check("Nenhuma regra inválida foi gravada", len(api.get("/firewall/rules")["rules"]) == before, "ok")
    r = api.c.put(f"/firewall/rules/{r1}", json={"ports": "70000"})
    check("Edição com porta inválida é recusada", r.status_code == 400, f"HTTP {r.status_code}")
    row = find_rule(api, r1)
    check("…e a regra original fica intacta", bool(row) and row["ports"] == "8080, 8443, 2222", row["ports"] if row else "-")
    edge = add(api, name=f"{PREFIX} Limites", protocol="TCP", direction="OUT", action="BLOCK", ports="1, 65535")
    rs = mine(windows_rules(), f"{PREFIX} Limites")
    check("Portas-limite 1 e 65535 aceitas e aplicadas", len(rs) == 1 and ports_of(rs[0]) == {"1", "65535"}, describe(rs))
    api.delete(f"/firewall/rules/{edge}")
    builtin = next(r for r in api.get("/firewall/rules")["rules"] if r["builtin"])
    r = api.c.delete(f"/firewall/rules/{builtin['id']}")
    check("Regra padrão não pode ser excluída", r.status_code == 400, f"HTTP {r.status_code} ({builtin['name']})")
    r = api.c.delete("/firewall/rules/999999")
    check("Excluir regra inexistente responde 404", r.status_code == 404, f"HTTP {r.status_code}")
    noauth = __import__("httpx").post("http://127.0.0.1:8000/firewall/rules", timeout=5, trust_env=False,
                                      json={"name": "x", "protocol": "TCP", "direction": "OUT", "action": "BLOCK",
                                            "ports": "1"})
    check("Criar regra sem token é recusado", noauth.status_code in (401, 403), f"HTTP {noauth.status_code}")

    # ------------------------------------------------------------------ 11
    section("11. Muitas regras de uma vez")
    ids = []
    t = time.time()
    for i in range(20):
        ids.append(api.post("/firewall/rules", {"name": f"{PREFIX} Lote {i:02d}", "protocol": "TCP",
                                                "direction": "OUT", "action": "BLOCK", "ports": str(20001 + i)})["rule"]["id"])
    api.wait_fw()
    dt = time.time() - t
    w = windows_rules()
    got = sum(len(mine(w, f"{PREFIX} Lote {i:02d}")) for i in range(20))
    check("20 regras criadas em sequência chegam todas ao Windows", got == 20, f"{got}/20 em {dt:.1f} s")
    check("Amostra das 20 portas barrada na prática", all(blocked(20001 + i) for i in (0, 9, 19)), "20001, 20010, 20020")
    t = time.time()
    for rid in ids:
        api.delete(f"/firewall/rules/{rid}")
    api.wait_fw()
    w = windows_rules()
    left = sum(len(mine(w, f"{PREFIX} Lote {i:02d}")) for i in range(20))
    check("Excluir as 20 remove todas do Windows", left == 0, f"sobraram {left} ({time.time() - t:.1f} s)")
    check("Portas do lote liberadas", not blocked(20001) and not blocked(20020), "ok")

    # ------------------------------------------------------------------ 12
    section("12. Reaplicação pelo serviço")
    api.post("/modules/firewall/restart")
    api.wait_fw()
    check("Reiniciar o módulo de firewall mantém as regras personalizadas",
          len(mine(windows_rules(), f"{PREFIX} Renomeada")) == 1 and blocked(8080), "ok")

    # ------------------------------------------------------------------ 13
    section("13. Exclusão e limpeza")
    for rid in (r1, r2, r4, r5, r6):
        api.delete(f"/firewall/rules/{rid}")
    api.wait_fw()
    w = windows_rules()
    sobras = [n for n in w if PREFIX in n]
    check("Nenhuma regra de teste sobrou no Windows", not sobras, ", ".join(sobras)[:160] or "ok")
    check("Nenhuma regra de teste sobrou no SecureDeck",
          not [r for r in api.get("/firewall/rules")["rules"] if r["name"].startswith(PREFIX)], "ok")
    check("Todas as portas de teste liberadas de novo",
          not any(blocked(p) for p in (8080, 8443, 2222, 5555, 9000, 9010, 9100)), "ok")
    check("HTTPS funcionando no final", fw_probe(IP, 443) == "open", f"{IP}:443")


def cleanup() -> None:
    try:
        api = Api()
        api.post("/firewall/killswitch/disable")
        api.post("/firewall/profile", {"profile": "HOME"})
        for r in api.get("/firewall/rules")["rules"]:
            if r["name"].startswith(PREFIX):
                api.delete(f"/firewall/rules/{r['id']}")
        api.wait_fw()
    except Exception as e:  # noqa: BLE001
        print("Falha na limpeza:", e)


if __name__ == "__main__":
    import traceback

    try:
        main()
    except Exception as e:  # noqa: BLE001
        check("Execução do teste", False, f"{type(e).__name__}: {e}")
        traceback.print_exc()
    finally:
        cleanup()
    ok = sum(r["ok"] for r in results)
    out = ROOT / "logs"
    out.mkdir(exist_ok=True)
    lines = [f"Teste de regras personalizadas de porta — {datetime.now():%d/%m/%Y %H:%M:%S}",
             f"{ok}/{len(results)} OK", ""]
    lines += [f"[{'OK   ' if r['ok'] else 'FALHA'}] {r['test']} — {r['detail']}" for r in results]
    (out / "portas-teste.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"\n{ok}/{len(results)} OK. Relatório: logs\\portas-teste.txt")
    sys.exit(0 if ok == len(results) else 1)
