@echo off
cd /d "%~dp0"
"service\.venv\Scripts\python.exe" -X utf8 scripts\snapshot-ui.py
