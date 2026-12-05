@echo off
rem Roda os testes automatizados do servico. Resultado tambem em logs\testes.txt
cd /d "%~dp0service"
if not exist ".venv\Scripts\python.exe" (
  echo Rode setup.bat primeiro.
  pause
  exit /b 1
)
if not exist "..\logs" mkdir "..\logs"
".venv\Scripts\python.exe" -X utf8 -m pytest -q -rf --tb=short -p no:cacheprovider > "..\logs\testes.txt" 2>&1
type "..\logs\testes.txt"
timeout /t 20
