"""Autenticação da API (RNF06) — chave local + token JWT.

1. Na primeira execução o serviço gera uma chave aleatória em
   %PROGRAMDATA%\\SecureDeck\\api.key (legível só por usuários do próprio PC).
2. O app da bandeja lê essa chave e troca por um JWT em POST /auth/token.
3. Todas as rotas (exceto /health e /auth/token) exigem "Authorization: Bearer <jwt>";
   o WebSocket recebe o token em ?token=.

Isso impede que páginas da internet abertas no navegador usem a API local
(elas não têm acesso ao arquivo da chave).
"""
from __future__ import annotations

import hmac
import secrets
import time

import jwt
from fastapi import Depends, HTTPException, Request, WebSocket, status

from . import config

_api_key: str | None = None
_jwt_secret: str | None = None


def _load_or_create(path, nbytes: int) -> str:
    config.ensure_dirs()
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = secrets.token_urlsafe(nbytes)
    path.write_text(value, encoding="utf-8")
    return value


def api_key() -> str:
    global _api_key
    if _api_key is None:
        _api_key = _load_or_create(config.API_KEY_PATH, 32)
    return _api_key


def _secret() -> str:
    global _jwt_secret
    if _jwt_secret is None:
        _jwt_secret = _load_or_create(config.JWT_SECRET_PATH, 48)
    return _jwt_secret


def issue_token(key: str) -> dict:
    if not hmac.compare_digest(key.strip(), api_key()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Chave de API inválida")
    now = int(time.time())
    exp = now + config.JWT_TTL_S
    token = jwt.encode({"sub": "securedeck-ui", "iat": now, "exp": exp}, _secret(), algorithm="HS256")
    return {"access_token": token, "token_type": "bearer", "expires_at": exp}


def verify_token(token: str) -> bool:
    try:
        jwt.decode(token, _secret(), algorithms=["HS256"])
        return True
    except jwt.PyJWTError:
        return False


async def require_auth(request: Request) -> None:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer ") or not verify_token(header[7:].strip()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token ausente ou inválido",
                            headers={"WWW-Authenticate": "Bearer"})


def websocket_authorized(ws: WebSocket) -> bool:
    token = ws.query_params.get("token", "")
    return bool(token) and verify_token(token)


AuthDep = Depends(require_auth)
