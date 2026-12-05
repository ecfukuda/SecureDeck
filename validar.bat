@echo off
chcp 65001 >nul
cd /d "%~dp0"
title SecureDeck - Validacao completa
echo Executando a bateria de testes do SecureDeck (leva 2-3 minutos)...
echo A internet pode cair por alguns segundos durante o teste do Kill Switch.
echo.
"service\.venv\Scripts\python.exe" -X utf8 scripts\validar.py
echo.
echo Relatorio salvo em logs\validacao.txt
pause
