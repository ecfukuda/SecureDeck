@echo off
rem Fecha o app da bandeja (se estiver aberto) e abre de novo - use depois de atualizar a interface.
cd /d "%~dp0desktop"
if not exist "node_modules\electron\dist\electron.exe" (
  echo Rode setup.bat primeiro.
  pause
  exit /b 1
)
start "" /wait "node_modules\electron\dist\electron.exe" . --quit
timeout /t 3 /nobreak >nul
start "" "node_modules\electron\dist\electron.exe" .
