# Remove a tarefa do SecureDeck Service e devolve DNS e firewall ao estado original.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$svc  = Join-Path $root 'service'
$py   = Join-Path $svc '.venv\Scripts\python.exe'
$name = 'SecureDeck Service'

Write-Host "Parando o servico..."
Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
  Where-Object { $_.CommandLine -like '*run.py*' } |
  ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate -ErrorAction SilentlyContinue | Out-Null }
Start-Sleep -Seconds 1

& (Join-Path $PSScriptRoot 'restaurar-rede.ps1') -NoStop

Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "Servico removido." -ForegroundColor Green
