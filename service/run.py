"""Ponto de entrada do SecureDeck Service.

    python run.py            inicia o serviço (API 127.0.0.1:8000 + DNS 127.0.0.1:53)
    python run.py --restore  emergência/desinstalação: devolve o DNS original do Windows
                             e remove todas as regras de firewall do SecureDeck

A API e o DNS escutam apenas no próprio computador (loopback).
"""
import os
import sys

import uvicorn


def restore() -> int:
    from securedeck import syslog
    from securedeck.db import db, set_setting
    from securedeck.modules.dnsfilter import system_dns
    from securedeck.modules.firewall import firewall

    db.open()
    ok = True
    try:
        st = system_dns.restore()
        print("DNS do Windows restaurado:", ", ".join(st.get("protected_adapters", [])) or "ok")
    except Exception as e:  # noqa: BLE001
        ok = False
        print("Falha ao restaurar DNS:", e)
    try:
        firewall.remove_all()
        print("Regras de firewall do SecureDeck removidas.")
    except Exception as e:  # noqa: BLE001
        ok = False
        print("Falha ao remover regras de firewall:", e)
    set_setting("system_dns_enabled", True)
    syslog.log("WARN", "system", "Network settings restored by run.py --restore")
    db.close()
    return 0 if ok else 1


def _setup_logging() -> None:
    """Configura o log do serviço.

    - securedeck.log na pasta de dados (ProgramData/SecureDeck) e logs/service.log na pasta do projeto
      (eventos, avisos e erros com traceback);
    - sob pythonw.exe (tarefa agendada) não há console: a saída bruta vai para service.log.
    """
    import logging
    import threading
    from logging.handlers import RotatingFileHandler

    from securedeck import config

    config.ensure_dirs()
    if sys.stderr is None or sys.stdout is None:
        path = config.DATA_DIR / "service.log"
        if path.exists() and path.stat().st_size > 2_000_000:
            path.replace(path.with_suffix(".log.1"))
        f = open(path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        sys.stdout = sys.stderr = f

    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    targets = [config.DATA_DIR / "securedeck.log"]
    if not config.TEST_MODE:
        targets.append(config.PROJECT_LOG_DIR / "service.log")
    for path in targets:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            h = RotatingFileHandler(path, maxBytes=2_000_000, backupCount=2, encoding="utf-8")
            h.setFormatter(fmt)
            root.addHandler(h)
        except OSError:
            pass
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    def _excepthook(exc_type, exc, tb):
        logging.getLogger("securedeck").critical("Unhandled exception", exc_info=(exc_type, exc, tb))

    sys.excepthook = _excepthook
    threading.excepthook = lambda a: _excepthook(a.exc_type, a.exc_value, a.exc_traceback)


def selftest(report_path: str) -> int:
    """Teste do executável compilado sem tocar no sistema: dados em pasta temporária, modo de teste
    (DNS/Firewall do Windows intocados), API numa porta livre. Verifica imports, API, autenticação,
    WebSocket, resolvedor DNS, DNS-over-HTTPS real e leitura dos adaptadores do Windows."""
    import json
    import socket
    import threading
    import time
    import traceback

    lines, ok = [], True

    def check(name, cond, detail=""):
        nonlocal ok
        ok = ok and bool(cond)
        lines.append(f"[{'OK   ' if cond else 'FALHA'}] {name} {detail}")

    try:
        from securedeck import auth, config
        from securedeck.app import app
        from securedeck.modules import dnsfilter

        check("Imports do serviço", True, f"(frozen={config.FROZEN}, python={sys.version.split()[0]})")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        threading.Thread(target=server.run, daemon=True).start()
        import httpx

        base = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                if httpx.get(f"{base}/health", timeout=1, trust_env=False).status_code == 200:
                    break
            except Exception:  # noqa: BLE001
                time.sleep(0.2)
        h = httpx.get(f"{base}/health", timeout=5, trust_env=False)
        check("API inicia e responde /health", h.status_code == 200, h.text[:80])
        tok = httpx.post(f"{base}/auth/token", json={"api_key": auth.api_key()}, timeout=5, trust_env=False).json()
        hdr = {"Authorization": f"Bearer {tok['access_token']}"}
        st = httpx.get(f"{base}/status", headers=hdr, timeout=10, trust_env=False)
        check("Autenticação + /status", st.status_code == 200,
              f"{len(st.json().get('modules', []))} módulos" if st.status_code == 200 else st.text[:120])
        from websockets.sync.client import connect

        with connect(f"ws://127.0.0.1:{port}/ws?token={tok['access_token']}", open_timeout=5) as ws:
            msg = json.loads(ws.recv(timeout=5))
        check("WebSocket", bool(msg.get("type")), msg.get("type", ""))
        from dnslib import DNSRecord

        udp = dnsfilter.service.udp_port()
        r = DNSRecord.parse(DNSRecord.question("localhost").send("127.0.0.1", udp, timeout=3))
        check("Servidor DNS embutido", bool(r.rr), f"porta de teste {udp}")
        t0 = time.time()
        data = dnsfilter.service.forward(DNSRecord.question("www.google.com"), force_doh=True)
        ans = [str(x.rdata) for x in DNSRecord.parse(data).rr]
        check("DNS-over-HTTPS real (certificados TLS)", bool(ans), f"{ans[:1]} em {(time.time() - t0) * 1000:.0f} ms")
        from securedeck.winsys import WindowsSystem

        if os.name == "nt":
            ad = WindowsSystem().list_adapters()
            check("Leitura dos adaptadores do Windows (PowerShell)", isinstance(ad, list), f"{len(ad)} ativos")
        server.should_exit = True
    except Exception:  # noqa: BLE001
        check("Execução do autoteste", False, "\n" + traceback.format_exc())
    lines.insert(0, f"Autoteste do serviço compilado — {'APROVADO' if ok else 'REPROVADO'}")
    text = "\n".join(lines)
    try:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    except OSError:
        pass
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        import os
        import tempfile

        os.environ["SECUREDECK_TEST"] = "1"
        os.environ["SECUREDECK_DATA_DIR"] = tempfile.mkdtemp(prefix="securedeck-selftest-")
        idx = sys.argv.index("--selftest")
        report = sys.argv[idx + 1] if len(sys.argv) > idx + 1 else "selftest.txt"
        _setup_logging()
        os._exit(selftest(report))
    _setup_logging()
    if "--restore" in sys.argv:
        sys.exit(restore())
    from securedeck.app import app
    from securedeck.config import API_HOST, API_PORT

    uvicorn.run(app, host=API_HOST, port=API_PORT, log_level="warning")
