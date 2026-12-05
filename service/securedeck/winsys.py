"""Integração com o Windows: DNS dos adaptadores e Windows Defender Firewall.

Tudo passa pelo PowerShell (módulos NetAdapter, DnsClient e NetSecurity, nativos
do Windows 10/11). Essas operações exigem privilégio de administrador — o
serviço roda como SYSTEM pela tarefa agendada instalada por instalar-servico.bat.

Fora do Windows (ou em modo de teste) é usada FakeSystem, que só registra as
chamadas, para que a lógica possa ser testada automaticamente.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
from dataclasses import dataclass, field
from typing import Any

from . import config

SDK_GROUP = "SecureDeck"


@dataclass
class FwRule:
    """Regra concreta do Windows Firewall."""
    name: str
    direction: str  # Inbound | Outbound
    action: str  # Allow | Block
    protocol: str  # TCP | UDP | Any
    ports: list[str] = field(default_factory=list)  # vazio = todas
    remote: list[str] = field(default_factory=list)  # vazio = todos


def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _ps_list(items: list[str]) -> str:
    return "@(" + ",".join(_ps_quote(i) for i in items) + ")"


class SystemError_(RuntimeError):
    pass


class WindowsSystem:
    name = "windows"

    def is_admin(self) -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False

    def run_ps(self, script: str, timeout: int = 60) -> str:
        flags = 0x08000000  # CREATE_NO_WINDOW
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
             "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
             # erros "silenciados" (-ErrorAction SilentlyContinue, ex.: remover regras de um grupo vazio)
             # deixariam o código de saída em 1; erros reais interrompem o script antes desta linha
             + "\nexit 0"],
            capture_output=True, timeout=timeout, creationflags=flags,
        )
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        if proc.returncode != 0:
            raise SystemError_(err or out or f"PowerShell retornou {proc.returncode}")
        return out

    # ---------------- DNS ----------------
    def list_adapters(self) -> list[dict]:
        script = r"""
$res = @()
foreach ($a in (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
  $guid = $a.InterfaceGuid
  $ns4 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
  $ns6 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
  $v4 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
  $v6 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
  $res += [pscustomobject]@{ index=[int]$a.ifIndex; alias=$a.Name; description=$a.InterfaceDescription;
    static4=[string]$ns4; static6=[string]$ns6; v4=@($v4); v6=@($v6) }
}
ConvertTo-Json -InputObject @($res) -Depth 4 -Compress
"""
        out = self.run_ps(script)
        data = json.loads(out) if out else []
        if isinstance(data, dict):
            data = [data]
        return data

    def set_dns(self, index: int, servers: list[str]) -> None:
        self.run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(index)} -ServerAddresses {_ps_list(servers)}")

    def reset_dns(self, index: int) -> None:
        self.run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(index)} -ResetServerAddresses")

    def flush_dns_cache(self) -> None:
        try:
            self.run_ps("Clear-DnsClientCache")
        except SystemError_:
            pass

    # ---------------- Firewall ----------------
    def firewall_profiles(self) -> dict:
        out = self.run_ps(
            "Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ name=$_.Name; "
            "inbound=$_.DefaultInboundAction.ToString(); outbound=$_.DefaultOutboundAction.ToString(); "
            "allowInboundRules=$_.AllowInboundRules.ToString(); logBlocked=$_.LogBlocked.ToString(); "
            "enabled=$_.Enabled.ToString() } } | ConvertTo-Json -Compress"
        )
        data = json.loads(out) if out else []
        if isinstance(data, dict):
            data = [data]
        return {p["name"]: p for p in data}

    _last_profile_settings: dict | None = None
    _last_rules: list | None = None

    def set_firewall_profiles(self, **kw: str) -> None:
        """kw: LogBlocked='True', DefaultInboundAction='Block', AllowInboundRules='False' ...
        Só chama o PowerShell quando algo mudou desde a última aplicação."""
        if kw == self._last_profile_settings:
            return
        args = " ".join(f"-{k} {v}" for k, v in kw.items())
        self.run_ps(f"Set-NetFirewallProfile -Name Domain,Private,Public {args}")
        self._last_profile_settings = dict(kw)

    # constantes da API COM do Windows Firewall (INetFwRule)
    _PROTO = {"TCP": 6, "UDP": 17, "Any": 256}
    _DIR = {"Inbound": 1, "Outbound": 2}
    _ACT = {"Block": 0, "Allow": 1}

    def replace_rules(self, rules: list[FwRule]) -> None:
        """Deixa o grupo SecureDeck do Windows Firewall igual às regras informadas, numa única chamada.

        Usa a interface COM do Windows Firewall (HNetCfg.FwPolicy2): cada regra leva milissegundos,
        enquanto os cmdlets New/Remove-NetFirewallRule levam centenas de ms cada. Quando o conjunto
        pedido é idêntico ao último aplicado com sucesso, nada é feito."""
        wanted = [(r.name, r.direction, r.action, r.protocol, tuple(r.ports), tuple(r.remote)) for r in rules]
        if wanted == self._last_rules:
            return
        g = _ps_quote(SDK_GROUP)
        # Atualização sem "janela aberta": regras que não mudaram ficam como estão, as que mudaram são
        # trocadas uma a uma e as que sobraram só são removidas no final. (Remover tudo e recriar deixava
        # o PC sem nenhuma regra — inclusive sem o Kill Switch — por algumas centenas de milissegundos.)
        lines = [
            "$fw = New-Object -ComObject HNetCfg.FwPolicy2",
            "$existing = @{}",
            f"foreach ($x in $fw.Rules) {{ if ($x.Grouping -eq {g}) {{ $existing[$x.Name] = $x }} }}",
            "$keep = @{}",
            "function N($v) { if (-not $v -or $v -eq '*') { '' } else { [string]$v } }",
            "function A($n, $d, $a, $p, $ports, $remote) {",
            "  $keep[$n] = 1",
            "  $e = $existing[$n]",
            "  if ($e) {",
            "    $eports = if ($d -eq 2) { $e.RemotePorts } else { $e.LocalPorts }",
            "    if (-not $remote -and $e.Enabled -and $e.Direction -eq $d -and $e.Action -eq $a -and $e.Protocol -eq $p "
            "-and (N $eports) -eq (N $ports) -and (N $e.RemoteAddresses) -eq '') { return }",
            "    $fw.Rules.Remove($n)",
            "  }",
            "  $r = New-Object -ComObject HNetCfg.FWRule",
            f"  $r.Name = $n; $r.Grouping = {g}; $r.Direction = $d; $r.Action = $a; $r.Protocol = $p",
            "  if ($ports) { if ($d -eq 2) { $r.RemotePorts = $ports } else { $r.LocalPorts = $ports } }",
            "  if ($remote) { $r.RemoteAddresses = $remote }",
            "  $r.Profiles = 2147483647; $r.Enabled = $true",
            "  $fw.Rules.Add($r)",
            "}",
        ]
        for r in rules:
            ports = ",".join(r.ports) if r.ports and r.protocol in ("TCP", "UDP") else ""
            lines.append(" ".join([
                "A", _ps_quote("SecureDeck: " + r.name), str(self._DIR[r.direction]), str(self._ACT[r.action]),
                str(self._PROTO.get(r.protocol, 256)), _ps_quote(ports), _ps_quote(",".join(r.remote)),
            ]))
        lines.append("foreach ($n in @($existing.Keys)) { if (-not $keep.ContainsKey($n)) { $fw.Rules.Remove($n) } }")
        self._last_rules = None  # se falhar no meio, a próxima chamada refaz tudo
        self.run_ps("\n".join(lines), timeout=120)
        self._last_rules = wanted

    # ---------------- Arquivo hosts ----------------
    HOSTS_PATH = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")

    def read_hosts(self) -> list[tuple[str, str]]:
        try:
            with open(self.HOSTS_PATH, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            return []
        return parse_hosts(text)

    def kill_tcp_connections(self, ips: list[str]) -> int:
        """Derruba conexões TCP (IPv4) abertas para os IPs informados — SetTcpEntry com DELETE_TCB.
        Usado quando um domínio passa a ser bloqueado e o navegador ainda tem conexão aberta com ele."""
        targets = {ip for ip in ips if ":" not in ip}
        if not targets or not self.is_admin():
            return 0
        import socket
        import struct
        from ctypes import wintypes

        iphlpapi = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
        size = wintypes.DWORD(0)
        AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS = 2, 4
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = wintypes.DWORD(len(buf))
        if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0):
            return 0

        class MIB_TCPROW(ctypes.Structure):
            _fields_ = [("dwState", wintypes.DWORD), ("dwLocalAddr", wintypes.DWORD), ("dwLocalPort", wintypes.DWORD),
                        ("dwRemoteAddr", wintypes.DWORD), ("dwRemotePort", wintypes.DWORD)]

        count = struct.unpack_from("<I", buf, 0)[0]
        killed = 0
        for i in range(count):
            state, laddr, lport, raddr, rport, _pid = struct.unpack_from("<6I", buf, 4 + i * 24)
            if socket.inet_ntoa(struct.pack("<I", raddr)) not in targets:
                continue
            row = MIB_TCPROW(12, laddr, lport, raddr, rport)  # 12 = MIB_TCP_STATE_DELETE_TCB
            if iphlpapi.SetTcpEntry(ctypes.byref(row)) == 0:
                killed += 1
        return killed

    def list_group_rules(self) -> list[str]:
        out = self.run_ps(
            f"Get-NetFirewallRule -Group {_ps_quote(SDK_GROUP)} -ErrorAction SilentlyContinue | "
            "Select-Object -ExpandProperty DisplayName | ConvertTo-Json -Compress"
        )
        if not out:
            return []
        data = json.loads(out)
        return [data] if isinstance(data, str) else list(data)


class FakeSystem:
    """Implementação simulada para testes e para rodar fora do Windows."""
    name = "fake"

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.admin = True
        self.adapters = [
            {"index": 12, "alias": "Wi-Fi", "description": "Fake Wi-Fi", "static4": "", "static6": "",
             "v4": ["192.168.0.1"], "v6": []},
        ]
        self.profiles = {
            n: {"name": n, "inbound": "NotConfigured", "outbound": "NotConfigured", "allowInboundRules": "NotConfigured",
                "logBlocked": "False", "enabled": "True"}
            for n in ("Domain", "Private", "Public")
        }
        self.rules: list[FwRule] = []

    def is_admin(self) -> bool:
        return self.admin

    def list_adapters(self) -> list[dict]:
        return json.loads(json.dumps(self.adapters))

    def set_dns(self, index: int, servers: list[str]) -> None:
        self.calls.append(("set_dns", (index, servers)))
        for a in self.adapters:
            if a["index"] == index:
                a["v4"] = [s for s in servers if ":" not in s]
                a["v6"] = [s for s in servers if ":" in s]
                a["static4"] = ",".join(a["v4"])

    def reset_dns(self, index: int) -> None:
        self.calls.append(("reset_dns", index))
        for a in self.adapters:
            if a["index"] == index:
                a["v4"], a["v6"], a["static4"] = ["192.168.0.1"], [], ""

    def flush_dns_cache(self) -> None:
        self.calls.append(("flush", None))

    def firewall_profiles(self) -> dict:
        return json.loads(json.dumps(self.profiles))

    def set_firewall_profiles(self, **kw: str) -> None:
        self.calls.append(("set_profiles", kw))
        mapping = {"LogBlocked": "logBlocked", "DefaultInboundAction": "inbound",
                   "DefaultOutboundAction": "outbound", "AllowInboundRules": "allowInboundRules"}
        for p in self.profiles.values():
            for k, v in kw.items():
                if k in mapping:
                    p[mapping[k]] = v

    def replace_rules(self, rules: list[FwRule]) -> None:
        self.calls.append(("replace_rules", [r.name for r in rules]))
        self.rules = list(rules)

    hosts_text = ""

    def read_hosts(self) -> list[tuple[str, str]]:
        return parse_hosts(self.hosts_text)

    def kill_tcp_connections(self, ips: list[str]) -> int:
        self.calls.append(("kill_tcp", sorted(ips)))
        return 0

    def list_group_rules(self) -> list[str]:
        return ["SecureDeck: " + r.name for r in self.rules]


def parse_hosts(text: str) -> list[tuple[str, str]]:
    """Linhas 'IP nome [nome...]' do arquivo hosts (comentários ignorados)."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        for name in parts[1:]:
            out.append((parts[0], name.strip().rstrip(".").lower()))
    return out


def _make_system():
    if os.name == "nt" and not config.TEST_MODE:
        return WindowsSystem()
    return FakeSystem()


system = _make_system()
