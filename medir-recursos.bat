@echo off
chcp 65001 >nul
cd /d "%~dp0"
title SecureDeck - Medicao de recursos
"service\.venv\Scripts\python.exe" -X utf8 scripts\medir-recursos.py
timeout /t 15
