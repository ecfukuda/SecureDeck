@echo off
rem Pede permissao de administrador (UAC) e executa scripts\instalar-servico.ps1
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\instalar-servico.ps1"
echo.
pause
