@echo off
setlocal
title SecureDeck - instalacao do ambiente
cd /d "%~dp0"

echo ============================================
echo   SecureDeck - instalacao do ambiente
echo ============================================
echo.

rem --- Node.js -------------------------------------------------------------
where node >nul 2>&1
if errorlevel 1 (
  echo [ERRO] Node.js nao encontrado. Instale a versao LTS em https://nodejs.org
  goto :falha
)

rem --- Python (prefere o launcher "py") ------------------------------------
set "PY="
where py >nul 2>&1 && set "PY=py -3"
if not defined PY (
  where python >nul 2>&1 && set "PY=python"
)
if not defined PY (
  echo [ERRO] Python nao encontrado. Instale o Python 3.11+ em https://www.python.org
  echo        e marque a opcao "Add python.exe to PATH" no instalador.
  goto :falha
)

echo [1/3] Servico Python: criando ambiente virtual e instalando dependencias...
pushd service
rem .venv copiado de outro PC (ou de antes de formatar) aponta para um Python que nao existe mais
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -c "import sys" >nul 2>&1
  if errorlevel 1 (
    echo        Ambiente antigo invalido: recriando .venv...
    rmdir /s /q .venv
  )
)
if not exist ".venv\Scripts\python.exe" (
  %PY% -m venv .venv
  if errorlevel 1 ( popd & goto :falha )
)
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 ( popd & goto :falha )
popd

echo.
echo [2/3] Interface: instalando dependencias e gerando o build...
pushd ui
call npm install
if errorlevel 1 ( popd & goto :falha )
call npm run build
if errorlevel 1 ( popd & goto :falha )
popd

echo.
echo [3/3] App da bandeja: instalando o Electron...
pushd desktop
rem fecha o app se estiver aberto (o Windows nao deixa atualizar o electron.exe em uso)
if exist "node_modules\electron\dist\electron.exe" (
  start "" /wait "node_modules\electron\dist\electron.exe" . --quit
  timeout /t 3 /nobreak >nul
)
call npm install
if errorlevel 1 ( popd & goto :falha )
rem npm 11 bloqueia scripts de instalacao: baixa o executavel do Electron explicitamente
if not exist "node_modules\electron\dist\electron.exe" (
  echo Baixando o executavel do Electron...
  call node node_modules\electron\install.js
  if not exist "node_modules\electron\dist\electron.exe" ( popd & goto :falha )
)
popd

echo.
echo ============================================
echo   Pronto! Rode iniciar.bat para abrir o SecureDeck.
echo ============================================
pause
exit /b 0

:falha
echo.
echo A instalacao falhou. Copie as mensagens acima e envie para analise.
pause
exit /b 1
