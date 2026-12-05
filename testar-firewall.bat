@echo off
chcp 65001 >nul
cd /d "%~dp0"
title SecureDeck - Teste do Firewall e perfis
echo Testando o Firewall e os 4 perfis com conexoes reais (3-5 minutos)...
"service\.venv\Scripts\python.exe" -X utf8 scripts\testar-firewall.py
timeout /t 30
