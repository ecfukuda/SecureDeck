"""Network Monitor — métricas do computador e tráfego de rede.

Substitui o antigo Network Service da bridge (que lia /proc/net/dev no Raspberry).
Agora mede o próprio PC com psutil: CPU, RAM, disco, arquivo de paginação e
a taxa de upload/download somada de todas as interfaces físicas.
"""
from __future__ import annotations

import asyncio
import os
import platform
import socket
import time
from collections import deque
from pathlib import Path

import psutil
from fastapi import APIRouter

from ..config import METRICS_INTERVAL_S, TRAFFIC_HISTORY_MIN
from ..events import broker
from .. import syslog

router = APIRouter(prefix="/network", tags=["network"])

_SERVICE_START = time.time()
_LOOPBACK_PREFIXES = ("lo", "loopback", "loopback pseudo-interface")


def _cpu_model() -> str:
    """Nome comercial do processador (ex.: 'Intel(R) Core(TM) i5-1135G7')."""
    if os.name == "nt":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            )
            name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            return " ".join(str(name).split())
        except OSError:
            pass
    else:
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or platform.machine()


def _system_drive() -> str:
    if os.name == "nt":
        return os.environ.get("SystemDrive", "C:") + "\\"
    return "/"


def _net_bytes() -> tuple[int, int]:
    """(bytes enviados, bytes recebidos) somando interfaces não-loopback."""
    sent = recv = 0
    for name, c in psutil.net_io_counters(pernic=True).items():
        if name.lower().startswith(_LOOPBACK_PREFIXES):
            continue
        sent += c.bytes_sent
        recv += c.bytes_recv
    return sent, recv


class NetworkMonitor:
    def __init__(self) -> None:
        self.cpu_model = _cpu_model()
        self.host = socket.gethostname()
        self.os = f"{platform.system()} {platform.release()}"
        self.latest: dict | None = None
        # Histórico por minuto: {"t": epoch_minuto, "up_bps": ..., "down_bps": ...}
        self.history: deque[dict] = deque(maxlen=TRAFFIC_HISTORY_MIN)
        self._minute: int | None = None
        self._minute_sent = 0
        self._minute_recv = 0
        self._minute_secs = 0.0
        self._task: asyncio.Task | None = None

    # ------------------------------------------------------------------
    def snapshot(self, up_bps: float, down_bps: float) -> dict:
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        du = psutil.disk_usage(_system_drive())
        return {
            "host": self.host,
            "os": self.os,
            "cpu_percent": psutil.cpu_percent(interval=None),
            "cpu_model": self.cpu_model,
            "ram_used": vm.total - vm.available,
            "ram_total": vm.total,
            "disk_used": du.used,
            "disk_total": du.total,
            "swap_used": sw.used,
            "swap_total": sw.total,
            "up_bps": round(up_bps),
            "down_bps": round(down_bps),
            "system_uptime_s": int(time.time() - psutil.boot_time()),
            "service_uptime_s": int(time.time() - _SERVICE_START),
        }

    def _current_minute_point(self) -> dict | None:
        if self._minute is None or self._minute_secs <= 0:
            return None
        return {
            "t": self._minute,
            "up_bps": round(self._minute_sent / self._minute_secs),
            "down_bps": round(self._minute_recv / self._minute_secs),
        }

    async def _accumulate(self, sent: int, recv: int, secs: float) -> None:
        minute = int(time.time() // 60) * 60
        if self._minute is not None and minute != self._minute:
            point = self._current_minute_point()
            if point:
                self.history.append(point)
                await broker.publish("traffic_minute", point)
            self._minute_sent = self._minute_recv = 0
            self._minute_secs = 0.0
        self._minute = minute
        self._minute_sent += sent
        self._minute_recv += recv
        self._minute_secs += secs

    async def run(self) -> None:
        psutil.cpu_percent(interval=None)  # primeira leitura descartada (referência)
        last_sent, last_recv = _net_bytes()
        last_t = time.monotonic()
        syslog.log("INFO", "network", f"Monitoring {self.host} ({self.os})")
        while True:
            await asyncio.sleep(METRICS_INTERVAL_S)
            now = time.monotonic()
            sent, recv = _net_bytes()
            dt = max(now - last_t, 1e-6)
            # max(0, ...) protege contra contadores reiniciados (adaptador reconectado)
            d_sent, d_recv = max(0, sent - last_sent), max(0, recv - last_recv)
            last_sent, last_recv, last_t = sent, recv, now

            self.latest = self.snapshot(d_sent / dt, d_recv / dt)
            await self._accumulate(d_sent, d_recv, dt)
            await broker.publish("metrics", self.latest)

    def start(self) -> None:
        self._task = asyncio.create_task(self.run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass


monitor = NetworkMonitor()


@router.get("/stats")
async def network_stats() -> dict:
    """Métricas atuais do computador (mesmo conteúdo do evento 'metrics')."""
    return monitor.latest or monitor.snapshot(0, 0)


@router.get("/history")
async def network_history() -> dict:
    """Tráfego médio por minuto nos últimos 60 minutos (inclui o minuto em andamento)."""
    points = list(monitor.history)
    current = monitor._current_minute_point()
    if current:
        points.append(current)
    return {"interval_s": 60, "points": points}
