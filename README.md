<div align="center">

<img src="docs/readme/title.svg" alt="securedeck" width="90%">

**endpoint network defense for windows**

[![release](https://img.shields.io/github/v/release/ecfukuda/SecureDeck?style=flat-square&color=0D1117&labelColor=161B22&label=release&logo=github)](../../releases/latest)
![windows](https://img.shields.io/badge/windows-10%20%7C%2011-0D1117?style=flat-square&labelColor=161B22&logo=windows)
![checks](https://img.shields.io/badge/checks-562%2F562-3FB950?style=flat-square&labelColor=161B22)
![runs as](https://img.shields.io/badge/runs%20as-SYSTEM-FF7B72?style=flat-square&labelColor=161B22)

<img src="docs/readme/terminal.svg" alt="SecureDeck system log" width="90%">

</div>

---

## `0x01` overview

SecureDeck moves network defense onto the endpoint. A service running as **SYSTEM** intercepts every DNS query on the host, scores it for phishing, sinkholes known-bad domains and drives **Windows Defender Firewall**. An unprivileged tray app shows everything live.

| capability | detail |
|---|---|
| **dns sinkhole** | resolver on `127.0.0.1:53` / `[::1]:53` · ~490k domains · upstream over DoH |
| **phishing detection** | threat-intel feeds + homoglyph / Levenshtein / entropy heuristics · score 0–100 |
| **firewall control** | native COM (`HNetCfg.FwPolicy2`) · 4 profiles · custom port rules · kill switch |
| **focus mode** | Pomodoro with DNS-level distraction blocking |
| **telemetry** | CPU / RAM / disk / network · DNS log · module health · over WebSocket |

## `0x02` detection pipeline

```
 dns query ──▶ ┌─────────────────────┐
               │ 1. allow/block list │──▶ hit ──▶ sinkhole (0.0.0.0 / NXDOMAIN)
               └──────────┬──────────┘
                          ▼
               ┌─────────────────────┐   Phishing Army (PhishTank, OpenPhish, CERT.PL)
               │ 2. reputation O(1)  │◀─ URLhaus · StevenBlack · OISD · Hagezi
               └──────────┬──────────┘
                          ▼
               ┌─────────────────────┐   homoglyph normalization   paypa1 → paypal
               │ 3. heuristics       │   levenshtein vs 70+ brands
               │                     │   shannon entropy (DGA)
               │                     │   suspicious TLD · keywords · subdomain depth
               └──────────┬──────────┘
                          ▼
                 score ≥ 60 ─▶ BLOCK + alert       40–59 ─▶ flag as suspicious
                 else       ─▶ forward over DoH ─▶ 1.1.1.1 / 8.8.8.8 / 9.9.9.9
```

Official brand domains and CDN alias targets (Akamai, Cloudflare, Fastly, Azure…) are excluded to keep false positives down.

## `0x03` firewall profiles

| rule | `HOME` | `PUBLIC` | `FOCUS` | `LOCKDOWN` |
|---|:-:|:-:|:-:|:-:|
| force DNS through SecureDeck (53/853) | ● | ● | ● | ● |
| block inbound SSH / RDP (22, 3389) | | ● | ● | ● |
| block P2P (6881–6889) | | ● | ● | ● |
| block inbound SMB / NetBIOS (137–139, 445) | | ● | | ● |
| block outbound SMTP (25, 587) | | ● | | ● |
| block all non-HTTPS | | | | ● |
| block social media (DNS) | | ● | ● | ● |
| block streaming (DNS) | | | ● | ● |

`KILL SWITCH` blocks every packet except loopback, so the UI stays reachable.

## `0x04` attack surface & hardening

| surface | mitigation |
|---|---|
| privileged service | only the service is elevated. The UI is Electron with `contextIsolation`, `sandbox` and a minimal preload |
| local API | loopback only · random local key exchanged for an HS256 JWT (12 h) on every REST call and the WebSocket |
| custom blocklist URLs | internal / loopback targets rejected (SSRF) |
| lockout risk | DNS-force rule applied only while Windows really points to SecureDeck · `restaurar-rede.bat` reverts everything |

## `0x05` screenshots

<details open>
<summary><b>dashboard · threat intelligence</b></summary>
<br>
<img src="docs/screenshots/01-dashboard.png" width="49%"> <img src="docs/screenshots/02-threat-intelligence.png" width="49%">
</details>

<details>
<summary><b>firewall · dns & adblock</b></summary>
<br>
<img src="docs/screenshots/03-firewall.png" width="49%"> <img src="docs/screenshots/04-dns-adblock.png" width="49%">
</details>

<details>
<summary><b>focus mode · system logs</b></summary>
<br>
<img src="docs/screenshots/05-focus-mode.png" width="49%"> <img src="docs/screenshots/06-system-logs.png" width="49%">
</details>

## `0x06` deploy

```bat
:: binary
SecureDeck-Setup-1.0.0.exe          &:: from Releases — unsigned, SmartScreen will warn

:: source  (Windows 10/11 · Python 3.11+ · Node.js LTS)
git clone https://github.com/ecfukuda/SecureDeck.git && cd SecureDeck
setup.bat                            &:: venv, deps, ui build, electron
instalar-servico.bat                 &:: register SYSTEM service (UAC once)
iniciar.bat                          &:: launch tray app

:: break glass
restaurar-rede.bat                   &:: restore DNS, drop all SecureDeck rules
```

## `0x07` validation

Every check runs against the live Windows stack, with nothing mocked.

```
 pytest            unit + integration ..................... 111/111  PASS
 validar           end-to-end on windows .................. 135/135  PASS
 testar-firewall   profiles + kill switch, real traffic .... 97/97   PASS
 testar-portas     custom port rules ........................ 77/77   PASS
 auditoria         ui × database × behavior ............... 142/142  PASS
 ──────────────────────────────────────────────────────────────────────────
 footprint         service ≈ 32 MB RAM · 0.1 % CPU
```

## `0x08` stack

`python 3.12` · `fastapi` · `dnslib` · `httpx` · `psutil` · `sqlite (wal)` · `react 18` · `vite` · `tailwind` · `electron` · `pyinstaller` · `nsis`

---

<div align="center">
<sub>capstone project (TCC) · computer science · UNIP · supervised by Prof. Saulo Zambotti</sub><br>
<sub><a href="https://www.linkedin.com/in/eduardofukuda">eduardo fukuda</a> · cybersecurity</sub>
</div>
