# Registra o SecureDeck Service como tarefa agendada do Windows:
#  - roda como SYSTEM (privilégio de administrador para DNS e Firewall)
#  - inicia junto com o Windows, antes do login
#  - reinicia automaticamente se cair
# Reinstalação segura: a rede é devolvida ao normal ANTES de parar o serviço antigo, e o
# serviço novo só aponta o DNS do Windows para si depois de testar que a internet responde.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$svc  = Join-Path $root 'service'
$py   = Join-Path $svc '.venv\Scripts\pythonw.exe'
$name = 'SecureDeck Service'
$logDir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Start-Transcript -Path (Join-Path $logDir 'instalar-servico.log') -Force | Out-Null

try {
  if (-not (Test-Path $py)) { throw "Ambiente Python não encontrado ($py). Rode setup.bat primeiro." }

  Write-Host "Parando o serviço antigo e devolvendo a rede ao normal..."
  & (Join-Path $PSScriptRoot 'restaurar-rede.ps1')
  $ErrorActionPreference = 'Stop'

  Write-Host "Registrando a tarefa '$name' (SYSTEM, ao iniciar o Windows)..."
  $action    = New-ScheduledTaskAction -Execute $py -Argument 'run.py' -WorkingDirectory $svc
  $trigger   = New-ScheduledTaskTrigger -AtStartup
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                 -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
                 -StartWhenAvailable -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'SecureDeck - DNS filtering, threat detection, firewall profiles and focus mode' -Force | Out-Null

  Write-Host "Iniciando o serviço..."
  Start-ScheduledTask -TaskName $name

  $ok = $false
  foreach ($i in 1..45) {
    Start-Sleep -Seconds 1
    try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 2; if ($r.ok) { $ok = $true; break } } catch {}
  }
  if ($ok) {
    Write-Host ""
    Write-Host "SecureDeck Service rodando com privilegios de administrador." -ForegroundColor Green
    Write-Host "O DNS do Windows sera apontado para o SecureDeck assim que o teste de internet passar."
    Write-Host "Se o DNS externo falhar, o servico devolve o DNS original sozinho."
  } else {
    Write-Host "O servico nao respondeu em 45 s - a rede continua no modo normal do Windows." -ForegroundColor Yellow
    Write-Host "Detalhes em $logDir\service.log"
  }
}
catch {
  Write-Host "Erro: $_" -ForegroundColor Red
  Write-Host "Garantindo que a rede fique no modo normal..."
  & (Join-Path $PSScriptRoot 'restaurar-rede.ps1') -NoStop
}
finally {
  Stop-Transcript | Out-Null
}
