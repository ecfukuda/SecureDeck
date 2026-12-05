@echo off
chcp 65001 >nul
cd /d "%~dp0"
title SecureDeck - Bateria completa de testes
if not exist logs mkdir logs
echo ============================================================
echo  SecureDeck - Bateria completa (cerca de 20 minutos)
echo  A internet pode cair por alguns segundos nos testes do Kill Switch.
echo  Suas configuracoes sao salvas no inicio e devolvidas no final.
echo  Nao feche esta janela.
echo ============================================================
echo.
"service\.venv\Scripts\python.exe" -X utf8 scripts\auditoria.py --salvar
echo [1/5] Testes automatizados (pytest)...
pushd service
".venv\Scripts\python.exe" -X utf8 -m pytest -q -rf --tb=short -p no:cacheprovider > "..\logs\testes.txt" 2>&1
popd
echo.
echo [2/5] Validacao de ponta a ponta no Windows...
"service\.venv\Scripts\python.exe" -X utf8 scripts\validar.py
echo.
echo [3/5] Firewall e os 4 perfis, com conexoes reais...
"service\.venv\Scripts\python.exe" -X utf8 scripts\testar-firewall.py
echo.
echo [4/5] Regras personalizadas de porta...
"service\.venv\Scripts\python.exe" -X utf8 scripts\testar-portas.py
echo.
echo [5/5] Auditoria: interface x banco, controles, configuracoes, perfis, Pomodoro, dados reais...
"service\.venv\Scripts\python.exe" -X utf8 scripts\auditoria.py
echo.
echo Devolvendo as suas configuracoes...
"service\.venv\Scripts\python.exe" -X utf8 scripts\auditoria.py --restaurar
echo.
(
  echo Bateria completa - %date% %time%
  echo.
  echo [pytest]
  powershell -NoProfile -Command "(Get-Content 'logs\testes.txt' -Tail 3) -join [Environment]::NewLine"
  echo.
  echo [validacao]
  powershell -NoProfile -Command "(Get-Content 'logs\validacao.txt' -TotalCount 2)[1]"
  echo.
  echo [firewall]
  powershell -NoProfile -Command "(Get-Content 'logs\firewall-teste.txt' -TotalCount 2)[1]"
  echo.
  echo [portas]
  powershell -NoProfile -Command "(Get-Content 'logs\portas-teste.txt' -TotalCount 2)[1]"
  echo.
  echo [auditoria]
  powershell -NoProfile -Command "(Get-Content 'logs\auditoria.txt' -Encoding UTF8 -TotalCount 2)[1]"
) > logs\bateria-completa.txt
type logs\bateria-completa.txt
echo.
echo CONCLUIDO
timeout /t 120
