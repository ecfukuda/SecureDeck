@echo off
rem Compila o servico e testa o executavel em modo isolado (nao altera DNS/Firewall).
cd /d "%~dp0"
title SecureDeck - Teste do servico compilado
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\testar-servico-compilado.ps1"
timeout /t 15
