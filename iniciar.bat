@echo off
rem Abre o SecureDeck (o app sobe o servico Python automaticamente se ele nao estiver rodando).
cd /d "%~dp0desktop"
if not exist "node_modules\electron\dist\electron.exe" (
  echo Rode setup.bat primeiro.
  pause
  exit /b 1
)
if not exist "..\ui\dist\index.html" (
  echo Build da interface nao encontrado. Rode setup.bat primeiro.
  pause
  exit /b 1
)
start "" "node_modules\electron\dist\electron.exe" .
