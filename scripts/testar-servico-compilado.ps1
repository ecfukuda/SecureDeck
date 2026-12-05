# Compila o serviço (PyInstaller) e roda o autoteste do executável, sem tocar no DNS/Firewall do
# Windows e sem interferir no serviço que está rodando. Resultado em logs\selftest-servico.txt.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$svc  = Join-Path $root 'service'
$py   = Join-Path $svc '.venv\Scripts\python.exe'
$logs = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$report = Join-Path $logs 'selftest-servico.txt'
$buildLog = Join-Path $logs 'selftest-build.log'
Remove-Item $report -ErrorAction SilentlyContinue
try {
  Write-Host "Compilando o servico (1-3 min)..."
  Push-Location $svc
  $ErrorActionPreference = 'Continue'
  & $py -m pip install --disable-pip-version-check -q 'pyinstaller>=6.11' *> $buildLog
  & $py -m PyInstaller --noconfirm --clean --onedir --noconsole --name securedeck-service `
      --icon (Join-Path $root 'desktop\assets\icon.ico') `
      --collect-submodules securedeck --collect-submodules uvicorn --collect-submodules websockets `
      --distpath (Join-Path $svc 'dist') --workpath (Join-Path $svc 'build\pyinstaller') `
      --specpath (Join-Path $svc 'build') (Join-Path $svc 'run.py') *>> $buildLog
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  Pop-Location
  if ($code -ne 0) { throw "PyInstaller falhou ($code) - veja logs\selftest-build.log" }
  $exe = Join-Path $svc 'dist\securedeck-service\securedeck-service.exe'
  Write-Host "Rodando o autoteste do executavel..."
  $p = Start-Process -FilePath $exe -ArgumentList @('--selftest', "`"$report`"") -WorkingDirectory (Split-Path $exe) -Wait -PassThru
  if (-not (Test-Path $report)) { "Autoteste do servico compilado - REPROVADO`n[FALHA] O executavel encerrou sem gerar relatorio (codigo $($p.ExitCode))" | Set-Content $report -Encoding UTF8 }
  "codigo de saida: $($p.ExitCode)" | Add-Content $report -Encoding UTF8
  Get-Content $report
}
catch {
  "Autoteste do servico compilado - REPROVADO`n[FALHA] $_" | Set-Content $report -Encoding UTF8
  Write-Host "ERRO: $_" -ForegroundColor Red
}
