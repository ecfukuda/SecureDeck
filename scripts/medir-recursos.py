"""Mede memória e CPU do SecureDeck (serviço + app) por 60 s e grava logs/recursos.txt."""
import time
from datetime import datetime
from pathlib import Path

import psutil

ALVOS = {"securedeck-service.exe": "Serviço (securedeck-service.exe)", "SecureDeck.exe": "App da bandeja (SecureDeck.exe)"}
DURACAO, INTERVALO = 60, 2


def procs():
    out = {k: [] for k in ALVOS}
    for p in psutil.process_iter(["name"]):
        if p.info["name"] in ALVOS:
            out[p.info["name"]].append(p)
    return out


ps = procs()
for lst in ps.values():
    for p in lst:
        try:
            p.cpu_percent(None)
        except psutil.Error:
            pass
amostras = {k: {"mem": [], "cpu": []} for k in ALVOS}
ncpu = psutil.cpu_count() or 1
print(f"Medindo por {DURACAO} s...")
fim = time.time() + DURACAO
while time.time() < fim:
    time.sleep(INTERVALO)
    for nome, lst in ps.items():
        mem = cpu = 0.0
        for p in lst:
            try:
                mem += p.memory_info().rss / 1024 / 1024
                cpu += p.cpu_percent(None) / ncpu
            except psutil.Error:
                pass
        if lst:
            amostras[nome]["mem"].append(mem)
            amostras[nome]["cpu"].append(cpu)

linhas = [f"Recursos do SecureDeck — {datetime.now():%d/%m/%Y %H:%M:%S} — {DURACAO} s, amostra a cada {INTERVALO} s",
          f"CPU lógicas: {ncpu}; RAM total: {psutil.virtual_memory().total / 1024**3:.1f} GB", ""]
for nome, rotulo in ALVOS.items():
    m, c = amostras[nome]["mem"], amostras[nome]["cpu"]
    if not m:
        linhas.append(f"{rotulo}: não encontrado")
        continue
    linhas.append(f"{rotulo}: {len(ps[nome])} processo(s)")
    linhas.append(f"  memória (working set): média {sum(m)/len(m):.1f} MB, máx {max(m):.1f} MB")
    linhas.append(f"  CPU (% do total da máquina): média {sum(c)/len(c):.2f}%, máx {max(c):.2f}%")
out = Path(__file__).resolve().parents[1] / "logs" / "recursos.txt"
out.write_text("\n".join(linhas), encoding="utf-8")
print("\n".join(linhas))
