"""Firewall Service (RF05, RF12, RF13) — Windows Defender Firewall.

As regras do SecureDeck ficam no grupo "SecureDeck" do Firewall do Windows e são
recriadas a cada mudança (perfil, ativação, edição). Perfis guardam quais regras
ficam ativas e quais categorias o DNS bloqueia. O Kill Switch adiciona regras de
bloqueio total (bloqueio tem precedência sobre permissão no Windows); o tráfego de
loopback continua liberado, então a interface segue funcionando.
"""
from __future__ import annotations

import threading
import time

from .. import syslog
from ..db import db, get_setting, set_setting
from ..winsys import FwRule, system

PROFILES = ["HOME", "PUBLIC", "FOCUS", "LOCKDOWN"]

# (name, protocol, ports, direction, action, kind, priority, danger, {perfil: ativa})
DEFAULT_RULES = [
    ("Allow HTTP/HTTPS", "TCP", "80, 443", "OUT", "ALLOW", "standard", 10, 0,
     {"HOME": 1, "PUBLIC": 1, "FOCUS": 1, "LOCKDOWN": 1}),
    ("Force DNS through SecureDeck", "TCP/UDP", "53, 853", "OUT", "BLOCK", "force_dns", 5, 0,
     {"HOME": 1, "PUBLIC": 1, "FOCUS": 1, "LOCKDOWN": 1}),
    ("Block P2P ports", "TCP/UDP", "6881-6889", "BOTH", "BLOCK", "standard", 20, 0,
     {"HOME": 0, "PUBLIC": 1, "FOCUS": 1, "LOCKDOWN": 1}),
    ("Block remote access (SSH/RDP)", "TCP", "22, 3389", "IN", "BLOCK", "standard", 15, 0,
     {"HOME": 0, "PUBLIC": 1, "FOCUS": 1, "LOCKDOWN": 1}),
    ("Block SMTP outbound", "TCP", "25, 587", "OUT", "BLOCK", "standard", 30, 0,
     {"HOME": 0, "PUBLIC": 1, "FOCUS": 0, "LOCKDOWN": 1}),
    ("Block file sharing (SMB/NetBIOS)", "TCP/UDP", "137-139, 445", "IN", "BLOCK", "standard", 25, 0,
     {"HOME": 0, "PUBLIC": 1, "FOCUS": 0, "LOCKDOWN": 1}),
    ("Log dropped packets", "ANY", "*", "BOTH", "LOG", "log_dropped", 99, 0,
     {"HOME": 1, "PUBLIC": 1, "FOCUS": 1, "LOCKDOWN": 1}),
    ("Block all non-HTTPS traffic", "ANY", "*", "BOTH", "BLOCK", "https_only", 100, 1,
     {"HOME": 0, "PUBLIC": 0, "FOCUS": 0, "LOCKDOWN": 1}),
]

PROFILE_INFO = {
    "HOME": {"dns": {"ads": True, "trackers": True, "social": False, "streaming": False}},
    "PUBLIC": {"dns": {"ads": True, "trackers": True, "social": True, "streaming": False}},
    "FOCUS": {"dns": {"ads": True, "trackers": True, "social": True, "streaming": True}},
    "LOCKDOWN": {"dns": {"ads": True, "trackers": True, "social": True, "streaming": True}},
}


def _split_ports(ports: str) -> list[str]:
    ports = ports.strip()
    if ports in ("", "*"):
        return []
    return [p.strip() for p in ports.replace(";", ",").split(",") if p.strip()]


def _protocols(protocol: str) -> list[str]:
    p = protocol.upper()
    if p in ("TCP/UDP", "BOTH"):
        return ["TCP", "UDP"]
    if p in ("ANY", "ALL"):
        return ["Any"]
    return [p]


def _directions(direction: str) -> list[str]:
    d = direction.upper()
    return ["Inbound", "Outbound"] if d == "BOTH" else (["Inbound"] if d == "IN" else ["Outbound"])


def validate_rule(data: dict) -> dict:
    name = str(data.get("name", "")).strip()[:80]
    protocol = str(data.get("protocol", "TCP")).upper()
    direction = str(data.get("direction", "OUT")).upper()
    action = str(data.get("action", "BLOCK")).upper()
    ports = str(data.get("ports", "*")).strip() or "*"
    if not name:
        raise ValueError("Informe um nome para a regra")
    if protocol not in ("TCP", "UDP", "TCP/UDP", "ANY"):
        raise ValueError("Protocolo inválido")
    if direction not in ("IN", "OUT", "BOTH"):
        raise ValueError("Direção inválida")
    if action not in ("ALLOW", "BLOCK"):
        raise ValueError("Ação inválida")
    for p in _split_ports(ports):
        lo, _, hi = p.partition("-")
        for v in (lo, hi or lo):
            if not v.isdigit() or not 0 < int(v) <= 65535:
                raise ValueError(f"Porta inválida: {p}")
        if hi and int(hi) < int(lo):
            raise ValueError(f"Intervalo de portas invertido: {p}")
    if protocol == "ANY" and ports != "*":
        raise ValueError("Portas só podem ser definidas para TCP ou UDP")
    return {"name": name, "protocol": protocol, "direction": direction, "action": action, "ports": ports,
            "priority": max(1, min(1000, int(data.get("priority", 50))))}


class FirewallService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_error: str | None = None
        self.last_sync: float | None = None
        self.windows_rules = 0
        self.syncing = False
        # bloqueio temporário de IPs de domínios que acabaram de ser bloqueados (derruba conexões abertas)
        self.temp_block_ips: list[str] = []
        self.temp_block_until = 0.0
        # IPv6 compartilhados (ex.: Google serve YouTube e Busca nos mesmos IPs): o Windows não tem API para
        # derrubar uma conexão TCP IPv6 aberta; uma trava de poucos segundos no firewall faz o Windows
        # reavaliar e encerrar essas conexões, e o navegador reconecta já passando pelo bloqueio de DNS
        self.reset_ips: list[str] = []
        self.reset_until = 0.0
        # quando o Kill Switch mudou: falhas de DNS nesse período são esperadas, não um defeito do upstream
        self.kill_switch_changed = 0.0

    # ------------------------------------------------------------------
    def seed(self) -> None:
        if db.scalar("SELECT COUNT(*) FROM firewall_rules") == 0:
            for name, proto, ports, direction, action, kind, prio, danger, states in DEFAULT_RULES:
                cur = db.execute(
                    "INSERT INTO firewall_rules(name, protocol, ports, direction, action, kind, priority, builtin, danger) "
                    "VALUES (?,?,?,?,?,?,?,1,?)", (name, proto, ports, direction, action, kind, prio, danger))
                for prof, on in states.items():
                    db.execute("INSERT INTO profile_rules(profile, rule_id, enabled) VALUES (?,?,?)", (prof, cur.lastrowid, on))

    def profile(self) -> str:
        p = get_setting("profile")
        return p if p in PROFILES else "HOME"

    def rules(self, profile: str | None = None) -> list[dict]:
        profile = profile or self.profile()
        rows = db.all(
            "SELECT r.*, COALESCE(p.enabled, 0) AS enabled FROM firewall_rules r "
            "LEFT JOIN profile_rules p ON p.rule_id = r.id AND p.profile = ? ORDER BY r.priority, r.id",
            (profile,))
        for r in rows:
            r["enabled"] = bool(r["enabled"])
            r["builtin"] = bool(r["builtin"])
            r["danger"] = bool(r["danger"])
        return rows

    def comparison(self) -> list[dict]:
        rules = db.all("SELECT id, name FROM firewall_rules ORDER BY priority, id")
        states = db.all("SELECT profile, rule_id, enabled FROM profile_rules")
        m = {(s["profile"], s["rule_id"]): bool(s["enabled"]) for s in states}
        out = [{"rule": r["name"], **{p: m.get((p, r["id"]), False) for p in PROFILES}} for r in rules]
        # Mesma leitura das outras linhas: ✔ = bloqueio ativo naquele perfil
        for cat, label in (("social", "Block social media (DNS)"), ("streaming", "Block streaming (DNS)")):
            out.append({"rule": label, **{p: bool(PROFILE_INFO[p]["dns"][cat]) for p in PROFILES}})
        return out

    # ------------------------------------------------------------------
    def windows_rules_for(self, rules: list[dict], kill: bool) -> tuple[list[FwRule], dict]:
        """Traduz o modelo do SecureDeck para regras concretas do Windows Firewall."""
        out: list[FwRule] = []
        profile_settings = {"LogBlocked": "False"}
        for r in rules:
            if not r["enabled"]:
                continue
            kind = r["kind"]
            if kind == "log_dropped":
                profile_settings["LogBlocked"] = "True"
                continue
            if kind == "force_dns" and not get_setting("dns_applied"):
                # Sem o DNS do Windows apontando para o SecureDeck, bloquear a porta 53 deixaria o PC sem internet
                continue
            if kind == "https_only":
                # Bloqueia toda saída exceto TCP/UDP 443 (HTTPS e QUIC) e DHCP; bloqueia novas conexões de entrada
                out.append(FwRule(f"{r['name']} (TCP out)", "Outbound", "Block", "TCP", ["1-442", "444-65535"]))
                out.append(FwRule(f"{r['name']} (UDP out)", "Outbound", "Block", "UDP", ["1-66", "69-442", "444-65535"]))
                out.append(FwRule(f"{r['name']} (inbound)", "Inbound", "Block", "TCP", []))
                out.append(FwRule(f"{r['name']} (UDP inbound)", "Inbound", "Block", "UDP", ["1-67", "69-65535"]))
                continue
            action = "Allow" if r["action"] == "ALLOW" else "Block"
            for d in _directions(r["direction"]):
                for proto in _protocols(r["protocol"]):
                    label = f"{r['name']} [{proto} {'in' if d == 'Inbound' else 'out'}]"
                    out.append(FwRule(label, d, action, proto, _split_ports(r["ports"]) if proto != "Any" else []))
        import time as _t
        if self.temp_block_ips and _t.time() < self.temp_block_until:
            out.append(FwRule("Enforce new blocks (temporary)", "Outbound", "Block", "Any",
                              remote=self.temp_block_ips[:1000]))
        if self.reset_ips and _t.time() < self.reset_until:
            out.append(FwRule("Reset IPv6 sessions (temporary)", "Outbound", "Block", "Any",
                              remote=self.reset_ips[:1000]))
        if _t.time() < self.temp_block_until:
            # QUIC (HTTP/3 sobre UDP 443) mantém sessões abertas por muito tempo; bloqueá-lo por alguns
            # segundos força o navegador a reconectar por TCP, já passando pelo novo bloqueio de DNS
            out.append(FwRule("Reset QUIC sessions (temporary)", "Outbound", "Block", "UDP", ["443"]))
        if kill:
            out.append(FwRule("KILL SWITCH - block all outbound", "Outbound", "Block", "Any"))
            out.append(FwRule("KILL SWITCH - block all inbound", "Inbound", "Block", "Any"))
        return out, profile_settings

    def sync(self) -> None:
        """Aplica no Windows o estado atual (perfil + regras + kill switch)."""
        with self._lock:
            if not system.is_admin():
                self.last_error = "Administrator rights required to manage Windows Firewall"
                raise PermissionError(self.last_error)
            profile = self.profile()
            rules = self.rules(profile)
            kill = bool(get_setting("kill_switch"))
            fw_rules, prof_settings = self.windows_rules_for(rules, kill)
            try:
                if not get_setting("fw_original"):
                    original = system.firewall_profiles()
                    set_setting("fw_original", {n: {"logBlocked": p.get("logBlocked")} for n, p in original.items()})
                system.replace_rules(fw_rules)
                system.set_firewall_profiles(**prof_settings)
                self.windows_rules = len(fw_rules)
                self.last_error = None
                import time as _t
                self.last_sync = _t.time()
            except Exception as e:  # noqa: BLE001
                self.last_error = str(e)[:300]
                syslog.log("CRIT", "firewall", f"Failed to apply firewall rules: {self.last_error}")
                raise
        syslog.log("INFO", "firewall", f"Rules reloaded: {sum(r['enabled'] for r in rules)} active rules"
                   f" ({self.windows_rules} Windows rules, profile {profile}{', KILL SWITCH' if kill else ''})")

    def remove_all(self) -> None:
        """Remove todas as regras do SecureDeck e restaura o log do perfil (desinstalação)."""
        if not system.is_admin():
            raise PermissionError("Administrator rights required")
        system.replace_rules([])
        original = get_setting("fw_original") or {}
        log_blocked = next((v.get("logBlocked") for v in original.values() if v.get("logBlocked")), "False")
        system.set_firewall_profiles(LogBlocked=log_blocked if log_blocked in ("True", "False") else "False")
        set_setting("fw_original", {})
        set_setting("kill_switch", False)
        syslog.log("INFO", "firewall", "All SecureDeck firewall rules removed")

    def force_dns_active(self) -> bool:
        """True quando alguma regra aplicada no Windows bloqueia DNS comum (porta 53): o resolvedor
        do SecureDeck precisa então usar DNS-over-HTTPS (porta 443) para consultar o upstream."""
        if not system.is_admin():
            return False
        rules = self.rules()
        if any(r["kind"] == "https_only" and r["enabled"] for r in rules):
            return True
        return bool(get_setting("dns_applied")) and any(r["kind"] == "force_dns" and r["enabled"] for r in rules)

    def force_dns_wanted(self) -> bool:
        """Como force_dns_active(), mas ignorando se o DNS do Windows já foi aplicado: indica se,
        depois de aplicar, o upstream terá de ser DNS-over-HTTPS (usado no teste prévio)."""
        if not system.is_admin():
            return False
        return any(r["kind"] in ("force_dns", "https_only") and r["enabled"] for r in self.rules())

    # ------------------------------------------------------------------
    def set_profile(self, profile: str) -> None:
        if profile not in PROFILES:
            raise ValueError("Perfil inválido")
        set_setting("profile", profile)
        syslog.log("INFO", "firewall", f"Security profile changed to {profile}")

    def toggle_rule(self, rule_id: int, enabled: bool) -> None:
        profile = self.profile()
        db.execute("INSERT INTO profile_rules(profile, rule_id, enabled) VALUES (?,?,?) "
                   "ON CONFLICT(profile, rule_id) DO UPDATE SET enabled = excluded.enabled",
                   (profile, rule_id, int(enabled)))

    def add_rule(self, data: dict) -> dict:
        v = validate_rule(data)
        cur = db.execute(
            "INSERT INTO firewall_rules(name, protocol, ports, direction, action, kind, priority, builtin, danger) "
            "VALUES (?,?,?,?,?, 'standard', ?, 0, 0)",
            (v["name"], v["protocol"], v["ports"], v["direction"], v["action"], v["priority"]))
        current = self.profile()
        for p in PROFILES:
            db.execute("INSERT INTO profile_rules(profile, rule_id, enabled) VALUES (?,?,?)",
                       (p, cur.lastrowid, int(p == current)))
        return db.one("SELECT * FROM firewall_rules WHERE id = ?", (cur.lastrowid,))

    def update_rule(self, rule_id: int, data: dict) -> str:
        row = db.one("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,))
        if not row:
            raise KeyError("Regra não encontrada")
        if row["kind"] != "standard":
            # regras especiais: só o nome e a prioridade são editáveis
            v = {"name": str(data.get("name", row["name"])).strip()[:80] or row["name"],
                 "priority": min(1000, max(1, int(data.get("priority", row["priority"]))))}
            db.execute("UPDATE firewall_rules SET name = ?, priority = ? WHERE id = ?", (v["name"], v["priority"], rule_id))
            return v["name"]
        v = validate_rule({**row, **data})
        db.execute("UPDATE firewall_rules SET name=?, protocol=?, ports=?, direction=?, action=?, priority=? WHERE id=?",
                   (v["name"], v["protocol"], v["ports"], v["direction"], v["action"], v["priority"], rule_id))
        return v["name"]

    def delete_rule(self, rule_id: int) -> str:
        row = db.one("SELECT builtin, name FROM firewall_rules WHERE id = ?", (rule_id,))
        if not row:
            raise KeyError("Regra não encontrada")
        if row["builtin"]:
            raise ValueError("Regras padrão não podem ser excluídas (desative-as)")
        db.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))
        db.execute("DELETE FROM profile_rules WHERE rule_id = ?", (rule_id,))
        return row["name"]

    def reset_profile(self) -> None:
        """Volta as regras padrão do perfil atual ao estado original."""
        profile = self.profile()
        for name, *_rest, states in DEFAULT_RULES:
            row = db.one("SELECT id FROM firewall_rules WHERE name = ? AND builtin = 1", (name,))
            if row:
                self.toggle_rule(row["id"], bool(states[profile]))

    def set_kill_switch(self, on: bool) -> None:
        set_setting("kill_switch", bool(on))
        self.kill_switch_changed = time.time()
        syslog.log("CRIT" if on else "WARN", "firewall",
                   "KILL SWITCH ACTIVATED — all network traffic blocked" if on else "Kill switch deactivated")

    def status(self) -> dict:
        return {
            "admin": system.is_admin(),
            "profile": self.profile(),
            "kill_switch": bool(get_setting("kill_switch")),
            "windows_rules": self.windows_rules,
            "last_sync": self.last_sync,
            "error": self.last_error,
            "syncing": self.syncing,
        }


firewall = FirewallService()
