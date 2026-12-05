@echo off
chcp 65001 >nul
rem Gera SecureDeck-Setup-<versao>.exe (testes + servico compilado + interface + instalador).
rem Pede permissao de administrador: o empacotador precisa criar links simbolicos ao extrair suas ferramentas.
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
title SecureDeck - Gerando o instalador
echo Gerando o instalador do SecureDeck (leva de 5 a 15 minutos)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\gerar-instalador.ps1"
echo.
pause
