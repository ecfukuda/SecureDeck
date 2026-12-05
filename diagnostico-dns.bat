@echo off
rem Diagnostico de rede/DNS do SecureDeck - grava em logs\diagnostico-dns.txt
cd /d "%~dp0"
if not exist logs mkdir logs
set OUT=logs\diagnostico-dns.txt
echo ===== %date% %time% ===== > %OUT%
echo. >> %OUT%
echo ===== ipconfig /all ===== >> %OUT%
ipconfig /all >> %OUT% 2>&1
echo. >> %OUT%
echo ===== Servidores DNS por adaptador ===== >> %OUT%
powershell -NoProfile -Command "Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses} | Format-Table InterfaceAlias,AddressFamily,ServerAddresses -AutoSize | Out-String -Width 200" >> %OUT% 2>&1
echo ===== Resolucao normal (deve responder pelo SecureDeck) ===== >> %OUT%
nslookup google.com >> %OUT% 2>&1
nslookup www.youtube.com >> %OUT% 2>&1
echo ===== Anuncio (deve retornar 0.0.0.0) ===== >> %OUT%
nslookup googleads.g.doubleclick.net >> %OUT% 2>&1
echo ===== Phishing de teste (deve retornar 0.0.0.0) ===== >> %OUT%
nslookup paypa1-account-verify.top >> %OUT% 2>&1
echo ===== Consulta direta ao resolvedor 127.0.0.1 ===== >> %OUT%
nslookup github.com 127.0.0.1 >> %OUT% 2>&1
echo ===== Porta 53 (quem escuta) ===== >> %OUT%
netstat -ano | findstr ":53 " >> %OUT% 2>&1
echo ===== Regras de firewall do SecureDeck ===== >> %OUT%
powershell -NoProfile -Command "Get-NetFirewallRule -Group 'SecureDeck' -ErrorAction SilentlyContinue | Format-Table DisplayName,Direction,Action,Enabled -AutoSize | Out-String -Width 200" >> %OUT% 2>&1
echo ===== Cache DNS do Windows (amostra) ===== >> %OUT%
powershell -NoProfile -Command "Get-DnsClientCache | Select-Object -First 15 Entry,Data,TimeToLive | Format-Table -AutoSize | Out-String -Width 200" >> %OUT% 2>&1
echo Diagnostico gravado em %OUT%
