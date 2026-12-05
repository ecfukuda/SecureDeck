@echo off
chcp 65001 >nul
cd /d "%~dp0"
title SecureDeck - Auditoria completa
echo Auditoria completa do SecureDeck (2 a 3 minutos). Suas configuracoes sao devolvidas no final.
"service\.venv\Scripts\python.exe" -X utf8 scripts\auditoria.py
timeout /t 60
