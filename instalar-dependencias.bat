@echo off
setlocal
title SecureDeck - instalando dependencias de desenvolvimento
cd /d "%~dp0"

echo ==========================================================
echo   SecureDeck - instalacao das ferramentas de desenvolvimento
echo   Node.js LTS, Python 3.12 e Git (via winget)
echo   O Windows pode pedir permissao de administrador: clique em Sim.
echo ==========================================================
echo.

where winget >nul 2>&1
if errorlevel 1 (
  echo [ERRO] winget nao encontrado. Instale o "Instalador de Aplicativo" pela Microsoft Store.
  goto :falha
)

set "WG=--exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"

rem --- Node.js LTS --------------------------------------------------------
where node >nul 2>&1
if errorlevel 1 (
  echo [1/3] Instalando Node.js LTS...
  winget install --id OpenJS.NodeJS.LTS %WG%
) else (
  echo [1/3] Node.js ja instalado.
)

rem --- Python 3.12 (com o launcher "py" e no PATH) ------------------------
set "HASPY="
where py >nul 2>&1 && py -3 --version >nul 2>&1 && set "HASPY=1"
if not defined HASPY (
  echo [2/3] Instalando Python 3.12...
  winget install --id Python.Python.3.12 %WG% --override "/quiet InstallAllUsers=0 PrependPath=1 Include_launcher=1 Include_test=0"
) else (
  echo [2/3] Python ja instalado.
)

rem --- Git ----------------------------------------------------------------
where git >nul 2>&1
if errorlevel 1 (
  echo [3/3] Instalando Git...
  winget install --id Git.Git %WG%
) else (
  echo [3/3] Git ja instalado.
)

rem --- Recarrega o PATH sem precisar abrir outra janela -------------------
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')"`) do set "PATH=%%P"

echo.
echo Versoes instaladas:
call node --version
call npm --version
py -3 --version
git --version
echo.

rem --- Dependencias do projeto (Python, interface e Electron) ------------
call "%~dp0setup.bat"
exit /b %errorlevel%

:falha
echo.
pause
exit /b 1
