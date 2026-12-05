@echo off
chcp 65001 >nul
cd /d "%~dp0"
title SecureDeck - Teste das regras personalizadas de porta
echo Testando regras personalizadas de porta com conexoes reais (3-4 minutos)...
"service\.venv\Scripts\python.exe" -X utf8 scripts\testar-portas.py
timeout /t 30
