@echo off
rem Modo desenvolvimento: interface com recarga automatica (Vite) + Electron + servico Python.
cd /d "%~dp0"
start "SecureDeck UI (Vite)" cmd /k "cd /d ui && npm run dev"
echo Aguardando o Vite iniciar...
timeout /t 4 /nobreak >nul
cd desktop
call npm run dev
