# SecureDeck instalado (Arquivos de Programas): registra, remove ou restaura o serviço.
# Chamado pelo instalador/desinstalador (já elevado) e pelo menu "Restaurar rede" do app.
#   -Action install    substitui qualquer versão anterior, registra a tarefa SYSTEM e inicia
#   -Action uninstall  para o serviço, devolve DNS/firewall originais e remove a tarefa
#   -Action restore    emergência: para o serviço e devolve DNS/firewall originais
param([Parameter(Mandatory = $true)][ValidateSet('install', 'uninstall', 'restore')][string]$Action)

$ErrorActionPreference = 'Continue'
$name    = 'SecureDeck Service'
$base    = Split-Path -Parent $PSScriptRoot              # ...\resources
$exe     = Join-Path $base 'service\securedeck-service.exe'
$svcDir  = Split-Path -Parent $exe
$logDir  = Join-Path $env:ProgramData 'SecureDeck\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Start-Transcript -Path (Join-Path $logDir "servico-$Action.log") -Force | Out-Null

function Stop-SecureDeckService {
  Write-Host "Parando o SecureDeck Service..."
  Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
  # versão instalada (exe) e versão de desenvolvimento (python run.py)
  Get-CimInstance Win32_Process |
    Where-Object { $_.Name -eq 'securedeck-service.exe' -or (($_.Name -in 'python.exe', 'pythonw.exe') -and $_.CommandLine -like '*run.py*') } |
    ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate -ErrorAction SilentlyContinue | Out-Null }
  Start-Sleep -Seconds 1
}

function Restore-Network {
  $ok = $false
  if (Test-Path $exe) {
    $p = Start-Process -FilePath $exe -ArgumentList '--restore' -WorkingDirectory $svcDir -Wait -PassThru -WindowStyle Hidden
    $ok = ($p.ExitCode -eq 0)
  }
  if (-not $ok) {
    Write-Host "Restauracao pelo servico falhou - usando PowerShell (DNS volta para automatico/DHCP)..."
    Get-NetAdapter | ForEach-Object {
      $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
      if ($dns -contains '127.0.0.1') { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }
    }
    Remove-NetFirewallRule -Group 'SecureDeck' -ErrorAction SilentlyContinue
  }
  Clear-DnsClientCache
  Write-Host "Rede restaurada."
}

function Remove-DevStartupEntries {
  # entradas "Iniciar com o Windows" da versão de desenvolvimento (electron.exe da pasta do projeto)
  $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
  $props = Get-ItemProperty -Path $run -ErrorAction SilentlyContinue
  if ($props) {
    $props.PSObject.Properties | Where-Object { $_.Value -is [string] -and $_.Value -like '*node_modules\electron\dist\electron.exe*' -and $_.Value -like '*SecureDeck*' } |
      ForEach-Object { Remove-ItemProperty -Path $run -Name $_.Name -ErrorAction SilentlyContinue; Write-Host "Removida inicializacao antiga: $($_.Name)" }
  }
  Get-Process electron -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '*SecureDeck*' } | Stop-Process -Force -ErrorAction SilentlyContinue

  # Atalhos antigos no Menu Iniciar do usuário com o mesmo ID de app (br.unip.securedeck): o "Electron.lnk"
  # que o Electron cria sozinho na versão de desenvolvimento e o "SecureDeck.lnk" de instalações antigas.
  # A barra de tarefas usa o ícone do atalho com esse ID — com eles, aparece o ícone do Electron.
  $menu  = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
  $shell = New-Object -ComObject WScript.Shell
  Get-ChildItem -Path $menu -Filter '*.lnk' -ErrorAction SilentlyContinue | ForEach-Object {
    $lnk = $_
    try {
      $target = $shell.CreateShortcut($lnk.FullName).TargetPath
      $bytes = [IO.File]::ReadAllBytes($lnk.FullName)
      # o ID fica em UTF-16 dentro do atalho, em posição par ou ímpar
      $sameId = ([Text.Encoding]::Unicode.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)).Contains('br.unip.securedeck')
      $devElectron = $target -like '*node_modules\electron\dist\electron.exe' -and $target -like '*SecureDeck*'
      $oldInstall  = $lnk.Name -eq 'SecureDeck.lnk' -and $target -like '*\SecureDeck\SecureDeck.exe'
      if ($sameId -and ($devElectron -or $oldInstall)) {
        Remove-Item -LiteralPath $lnk.FullName -Force
        Write-Host "Removido atalho antigo do Menu Iniciar: $($lnk.Name)"
      }
    } catch {}
  }
}

$failed = $false
try {
  switch ($Action) {
    'restore' {
      Stop-SecureDeckService
      Restore-Network
      Write-Host "Para religar a protecao, reinicie o PC ou reinstale o SecureDeck."
    }
    'uninstall' {
      Stop-SecureDeckService
      Restore-Network
      Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
      $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
      $props = Get-ItemProperty -Path $run -ErrorAction SilentlyContinue
      if ($props) {
        $props.PSObject.Properties | Where-Object { $_.Value -is [string] -and $_.Value -like '*SecureDeck.exe*' } |
          ForEach-Object { Remove-ItemProperty -Path $run -Name $_.Name -ErrorAction SilentlyContinue }
      }
      Write-Host "SecureDeck Service removido."
    }
    'install' {
      if (-not (Test-Path $exe)) { throw "Servico nao encontrado em $exe" }
      # a rede volta ao normal ANTES de trocar o serviço; o novo só reaplica o DNS após testar a internet
      Stop-SecureDeckService
      Restore-Network
      Remove-DevStartupEntries

      Write-Host "Registrando a tarefa '$name' (SYSTEM, ao iniciar o Windows)..."
      $taskAction = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $svcDir
      $trigger   = New-ScheduledTaskTrigger -AtStartup
      $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
      $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                     -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
                     -StartWhenAvailable -MultipleInstances IgnoreNew
      Register-ScheduledTask -TaskName $name -Action $taskAction -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'SecureDeck - DNS filtering, threat detection, firewall profiles and focus mode' -Force | Out-Null
      Start-ScheduledTask -TaskName $name
      # atualiza o cache de ícones do Windows (barra de tarefas/atalhos mostram o ícone novo do app).
      # Opcional: nunca pode fazer a instalação falhar. O instalador roda o PowerShell de 32 bits, que
      # enxerga System32 como SysWOW64 (onde o ie4uinit.exe não existe) — por isso tenta o Sysnative.
      try {
        $ie4 = @(@('Sysnative', 'System32') | ForEach-Object { Join-Path $env:SystemRoot "$_\ie4uinit.exe" } |
                 Where-Object { Test-Path $_ })[0]
        if ($ie4) { Start-Process -FilePath $ie4 -ArgumentList '-show' -WindowStyle Hidden -ErrorAction Stop }
      } catch { Write-Host "Aviso: cache de icones nao atualizado ($_)" }

      $ok = $false
      foreach ($i in 1..60) {
        Start-Sleep -Seconds 1
        try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 2; if ($r.ok) { $ok = $true; break } } catch {}
      }
      if ($ok) { Write-Host "SecureDeck Service rodando." } else { Write-Host "O servico ainda nao respondeu - ele continua iniciando em segundo plano." }
    }
  }
}
catch {
  $failed = $true
  Write-Host "Erro: $_"
  # instalação incompleta: não deixa o serviço rodando pela metade, e a internet fica no normal
  if ($Action -eq 'install') { Stop-SecureDeckService; Restore-Network }
}
finally {
  Stop-Transcript | Out-Null
}
if ($failed) { exit 1 }
exit 0
