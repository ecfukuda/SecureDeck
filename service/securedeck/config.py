"""Configurações centrais do serviço."""
import os
import sys
from pathlib import Path

API_HOST = "127.0.0.1"
API_PORT = 8000

DNS_LISTEN = [("127.0.0.1", 53), ("::1", 53)]

# Origens que podem chamar a API: o app Electron (protocolo app://securedeck)
# e o servidor de desenvolvimento do Vite.
ALLOWED_ORIGINS = ["app://securedeck", "http://localhost:5173", "http://127.0.0.1:5173"]

# Dados persistentes (SQLite, listas de bloqueio, chave da API).
# SECUREDECK_DATA_DIR permite isolar os dados nos testes automatizados.
if os.environ.get("SECUREDECK_DATA_DIR"):
    DATA_DIR = Path(os.environ["SECUREDECK_DATA_DIR"])
elif os.name == "nt":
    DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "SecureDeck"
else:
    DATA_DIR = Path.home() / ".securedeck"

DB_PATH = DATA_DIR / "securedeck.db"
# Cópia do log do serviço dentro da pasta do projeto (fácil de abrir sem permissão de administrador)
# (na versão instalada, compilada com PyInstaller, fica em ProgramData\SecureDeck\logs)
FROZEN = bool(getattr(sys, "frozen", False))
PROJECT_LOG_DIR = DATA_DIR / "logs" if FROZEN else Path(__file__).resolve().parents[2] / "logs"
LISTS_DIR = DATA_DIR / "lists"
API_KEY_PATH = DATA_DIR / "api.key"
JWT_SECRET_PATH = DATA_DIR / "jwt.secret"

METRICS_INTERVAL_S = 1.0  # frequência de envio das métricas pelo WebSocket
TRAFFIC_HISTORY_MIN = 60  # minutos mantidos no gráfico de tráfego
LOG_BUFFER_SIZE = 500  # linhas de log mantidas em memória
JWT_TTL_S = 12 * 3600  # validade do token de acesso
LIST_UPDATE_INTERVAL_S = 24 * 3600  # atualização automática das listas (RF03)

# Modo de testes: não altera DNS/firewall do sistema nem baixa listas da internet
TEST_MODE = os.environ.get("SECUREDECK_TEST") == "1"


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LISTS_DIR.mkdir(parents=True, exist_ok=True)
