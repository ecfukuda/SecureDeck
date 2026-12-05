<div align="center">

<img src="desktop/assets/icon.png" width="96" alt="SecureDeck logo">

# SecureDeck

**Firewall, DNS filtering and anti-phishing for Windows — in one tray app.**

A local security suite that runs as a SYSTEM service: it filters every DNS query on the machine,
detects phishing domains with heuristics and threat-intel feeds, manages Windows Defender Firewall
through security profiles, and blocks distractions during Pomodoro focus sessions.

![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-REST%20%2B%20WebSocket-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![Electron](https://img.shields.io/badge/Electron-tray%20app-47848F?logo=electron&logoColor=white)
![Tests](https://img.shields.io/badge/tests-111%20passing-3FB950)

[**Download the installer**](../../releases/latest) · [Features](#features) · [Architecture](#architecture) · [Getting started](#getting-started) · [Testing](#testing--validation)

<img src="docs/screenshots/01-dashboard.png" alt="SecureDeck dashboard" width="900">

</div>

---

## Why SecureDeck

Most home users have no visibility into what their computer talks to. SecureDeck puts a
DNS sinkhole, a phishing detector and a firewall manager on the endpoint itself, without
extra hardware or a router change. Everything runs locally and uses **real data**:
real blocklists, real DNS traffic, real Windows Firewall rules. Nothing is simulated.

## Features

### DNS filtering & AdBlock
- Local DNS server on `127.0.0.1:53` and `[::1]:53`. All active network adapters point to it, and the original DNS is restored when the service stops.
- Upstream over **DNS-over-HTTPS** (Cloudflare, Google or Quad9) with automatic fallback, so queries are encrypted and ISP-level DNS blocking is bypassed.
- Public blocklists merged and de-duplicated, about **490k unique domains**: StevenBlack, OISD, Hagezi Pro/Ultimate, Hagezi Windows Telemetry, Phishing Army and URLhaus. Lists refresh automatically every 24 h.
- Custom blocklist and whitelist, plus three block modes: `0.0.0.0`, NXDOMAIN or a custom IP.
- Every query is logged to SQLite with a configurable retention period.

### Phishing & threat detection
A scoring pipeline (0–100) runs on every DNS query. Domains scoring **≥ 60 are blocked** and those scoring 40–59 are flagged as suspicious.
1. **Reputation:** O(1) lookups against the Phishing Army (PhishTank, OpenPhish, CERT.PL…) and URLhaus feeds.
2. **Brand impersonation:** homoglyph normalization (`paypa1` → `paypal`) and Levenshtein distance against 70+ brands, including Brazilian banks.
3. **DGA detection:** Shannon entropy of the registrable label.
4. **Structure signals:** suspicious TLDs, phishing keywords, subdomain depth and unusual patterns.
5. **False-positive control:** official brand domains and CDN alias targets (Akamai, Cloudflare, Fastly, Azure…) are excluded.

Manual domain checks also query **RDAP** for the domain age. Desktop notifications fire when a threat is blocked.

### Firewall & security profiles
- Manages **Windows Defender Firewall** through its native COM interface (`HNetCfg.FwPolicy2`). All rules live in their own `SecureDeck` group and are synced incrementally.
- Four one-click profiles:

| Rule | HOME | PUBLIC | FOCUS | LOCKDOWN |
|---|:-:|:-:|:-:|:-:|
| Force DNS through SecureDeck (block 53/853 to other resolvers) | ✔ | ✔ | ✔ | ✔ |
| Block inbound SSH/RDP (22, 3389) | | ✔ | ✔ | ✔ |
| Block P2P ports (6881–6889) | | ✔ | ✔ | ✔ |
| Block inbound SMB/NetBIOS (137–139, 445) | | ✔ | | ✔ |
| Block outbound SMTP (25, 587) | | ✔ | | ✔ |
| Block all non-HTTPS traffic | | | | ✔ |
| Block social media (DNS) | | ✔ | ✔ | ✔ |
| Block streaming (DNS) | | | ✔ | ✔ |

- Custom port rules: TCP/UDP, inbound/outbound, allow or block, single ports, lists and ranges.
- **Kill Switch** for emergencies: it blocks all traffic except loopback, so the UI keeps working.

### Focus mode (Pomodoro)
- Timer runs inside the service, so it survives closing the window. While a focus phase runs, a distraction list is blocked via DNS.
- Configurable durations and cycles, with session history, streak and a weekly heatmap.
- Resilient to sleep/hibernate and to the system clock being set back.

### Monitoring
- CPU, RAM, disk, page file, network throughput and uptime are streamed live over WebSocket.
- Live DNS log, per-module health with restart buttons, and the service event log.

## Screenshots

| Threat Intelligence | Firewall & Profiles |
|---|---|
| <img src="docs/screenshots/02-threat-intelligence.png" alt="Threat Intelligence"> | <img src="docs/screenshots/03-firewall.png" alt="Firewall and profiles"> |
| **DNS & AdBlock** | **Focus Mode** |
| <img src="docs/screenshots/04-dns-adblock.png" alt="DNS and AdBlock"> | <img src="docs/screenshots/05-focus-mode.png" alt="Focus mode"> |

<p align="center"><img src="docs/screenshots/06-system-logs.png" alt="System logs" width="900"></p>

## Architecture

```
                       HTTP + WebSocket (JWT)
 Tray app (Electron) ───────────────────────────▶ SecureDeck Service (Python, runs as SYSTEM)
   unprivileged           127.0.0.1:8000          ├─ API Gateway ........ FastAPI, REST + WS
                                                  ├─ DNS filter ......... 127.0.0.1:53 ──DoH──▶ 1.1.1.1 / 8.8.8.8 / 9.9.9.9
 Windows resolver ──DNS──▶ 127.0.0.1:53           ├─ Threat detection ... feeds + heuristics + RDAP
                                                  ├─ Firewall ........... COM ──▶ Windows Defender Firewall
                                                  ├─ Focus (Pomodoro)
                                                  ├─ Network monitor .... psutil
                                                  └─ SQLite (WAL) ....... C:\ProgramData\SecureDeck
```

**Security design**
- **Least privilege:** only the service runs elevated. The UI is an unprivileged Electron app with `contextIsolation`, `sandbox` and a minimal preload bridge.
- **Local only:** the API and DNS listen only on loopback.
- **Authentication:** the UI reads a random local key (`C:\ProgramData\SecureDeck\api.key`) and exchanges it for an HS256 **JWT** valid for 12 h, which every REST call and the WebSocket require.
- **Input validation:** user-supplied blocklist URLs pointing to internal or loopback addresses are rejected (SSRF protection). Firewall rule fields are validated before they reach Windows.
- **Fail-safe network:** the "force DNS" rule only applies while Windows DNS actually points to SecureDeck, so the PC never loses internet. `restaurar-rede.bat` restores DNS and removes every SecureDeck rule.

## Getting started

### Option 1 — Installer (recommended)
Download **`SecureDeck-Setup-1.0.0.exe`** from [Releases](../../releases/latest) and run it. It installs the app, registers the background service and adds the tray icon.

> Windows SmartScreen may warn because the installer is not code-signed. Click **More info → Run anyway**.

### Option 2 — From source
Requirements: **Windows 10/11**, **Python 3.11+** (3.12 recommended), **Node.js LTS**.

```bat
git clone https://github.com/<your-user>/SecureDeck.git
cd SecureDeck
setup.bat               :: Python venv + dependencies, UI build, Electron
instalar-servico.bat    :: registers the service as a SYSTEM scheduled task (asks for admin once)
iniciar.bat             :: opens the tray app
```

Without `instalar-servico.bat` the app still starts the service unprivileged. Monitoring, blocklists, Pomodoro and the DNS server all work, but Windows DNS and the firewall are left untouched, and the UI shows a banner saying so.

To build the installer yourself, run `gerar-instalador.bat`. It runs the test suite first, then packages the service with PyInstaller and the app with electron-builder (NSIS).

### Helper scripts
| Script | Purpose |
|---|---|
| `restaurar-rede.bat` | **Emergency:** restores the original DNS and removes all SecureDeck firewall rules, including the Kill Switch |
| `desinstalar-servico.bat` | Stops and removes the service, restoring DNS and firewall |
| `dev.bat` | Development mode with UI hot reload |
| `diagnostico-dns.bat` | DNS troubleshooting report |
| `medir-recursos.bat` | Measures CPU and memory usage of the service and the app |

## Testing & validation

Every feature is tested against the real Windows environment, not mocks. Results from the final validation run (November 2026):

| Suite | What it covers | Result |
|---|---|:-:|
| `testes.bat` (pytest) | DNS filter, threat scoring, firewall model, Pomodoro clock handling, API and WebSocket, robustness | **111 / 111** |
| `validar.bat` | End-to-end on Windows: adapters' DNS, real blocking, TTLs, lists, alerts | **135 / 135** |
| `testar-firewall.bat` | The 4 profiles and the Kill Switch, using real outbound connections | **97 / 97** |
| `testar-portas.bat` | Custom port rules (single, lists, ranges, TCP/UDP, IN/OUT) | **77 / 77** |
| `auditoria.bat` | UI vs. database, quick controls, settings, profiles vs. actual behavior, phishing check (17 legit and 6 scam domains) | **142 / 142** |

`bateria-completa.bat` runs all five suites in sequence (about 20 min). It saves your settings first and restores them at the end.

**Footprint:** the service uses about **32 MB RAM** and **0.1 % CPU** on average (measured on a Ryzen 7 4800H).

## API

Interactive docs (Swagger) are available at `http://127.0.0.1:8000/docs` while the service runs. All routes require `Authorization: Bearer <jwt>` except `/health` and `/auth/token`.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/auth/token` | Exchange the local key for a JWT |
| GET | `/status`, `/stats/summary` | Module health, today's blocks and categories |
| GET | `/dns/log` · GET/PUT `/dns/settings` | Query log and DNS configuration |
| GET/POST/PATCH/DELETE | `/adblock/lists`, `/adblock/custom` | Blocklist sources, custom block/allow |
| GET | `/threat/events`, `/threat/stats` | Detected threats |
| POST | `/threat/check` | Manual domain check (heuristics + RDAP) |
| GET/POST/PUT/DELETE | `/firewall/rules` · POST `/firewall/profile` | Rules and profiles |
| POST | `/firewall/killswitch/enable` · `/disable` | Kill Switch |
| GET/POST | `/focus/status`, `/focus/{start,pause,stop,skip}` | Pomodoro |
| WS | `/ws?token=` | Live events: `metrics`, `dns`, `threat`, `focus`, `firewall`, `log` |

## Project structure

```
SecureDeck/
├── service/            Core service (Python 3.12, FastAPI, dnslib, httpx, psutil, SQLite)
│   ├── securedeck/
│   │   ├── app.py          API gateway (REST, WebSocket, JWT)
│   │   ├── winsys.py       Windows integration (adapter DNS, firewall COM)
│   │   └── modules/        dnsfilter · blocklists · threat · firewall · focus · network
│   └── tests/          pytest suite
├── ui/                 Interface (React 18, Vite, Tailwind CSS)
├── desktop/            Tray app and installer (Electron, electron-builder/NSIS)
├── scripts/            Service install, validation, audit and test scripts
└── docs/screenshots/
```

## Background

SecureDeck was developed as my undergraduate capstone project (TCC) for the **Computer Science** program at **UNIP**, under the supervision of Prof. Saulo Zambotti.

## Author

**Eduardo Fukuda** — Cybersecurity · [LinkedIn](https://www.linkedin.com/in/eduardofukuda)
