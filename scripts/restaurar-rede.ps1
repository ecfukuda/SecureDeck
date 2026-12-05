# Emergência: devolve o DNS original do Windows e remove as regras de firewall do SecureDeck
# (inclusive o Kill Switch). Use se ficar sem internet com o serviço parado.
param([switch]$NoStop)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$svc  = Join-Path $root 'service'
$py   = Join-Path $svc '.venv\Scripts\python.exe'

if (-not $NoStop) {
  Write-Host "Parando o SecureDeck Service..."
  Stop-ScheduledTask -TaskName 'SecureDeck Service' -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*run.py*' } |
    ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate -ErrorAction SilentlyContinue | Out-Null }
  Start-Sleep -Seconds 1
}

$done = $false
if (Test-Path $py) {
  Push-Location $svc
  & $py run.py --restore
  $done = ($LASTEXITCODE -eq 0)
  Pop-Location
}
if (-not $done) {
  Write-Host "Restauracao pelo Python falhou - usando PowerShell (DNS volta para automatico/DHCP)..." -ForegroundColor Yellow
  Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses
    if ($dns -contains '127.0.0.1') { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }
  }
  Remove-NetFirewallRule -Group 'SecureDeck' -ErrorAction SilentlyContinue
}
Clear-DnsClientCache
Write-Host "Rede restaurada." -ForegroundColor Green
if (-not $NoStop) { Write-Host "Para religar a protecao, reinicie o PC ou rode instalar-servico.bat." }
