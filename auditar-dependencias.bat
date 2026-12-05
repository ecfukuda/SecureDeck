@echo off
rem Verifica vulnerabilidades conhecidas nas dependencias (npm audit) e grava em logs\
cd /d "%~dp0"
if not exist logs mkdir logs
pushd ui
call npm audit --json > "..\logs\npm-audit-ui.json" 2>&1
popd
pushd desktop
call npm audit --json > "..\logs\npm-audit-desktop.json" 2>&1
popd
echo Auditoria gravada em logs\npm-audit-ui.json e logs\npm-audit-desktop.json
