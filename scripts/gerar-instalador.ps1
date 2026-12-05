# Gera o instalador SecureDeck-Setup-<versao>.exe
#  1. roda os testes automatizados (para se algum falhar)
#  2. compila o serviço Python em securedeck-service.exe (PyInstaller)
#  3. compila a interface (Vite)
#  4. empacota app + interface + serviço num instalador do Windows (electron-builder / NSIS)
$ErrorActionPreference = 'Stop'
$root    = Split-Path -Parent $PSScriptRoot
$svc     = Join-Path $root 'service'
$ui      = Join-Path $root 'ui'
$desktop = Join-Path $root 'desktop'
$py      = Join-Path $svc '.venv\Scripts\python.exe'
$logDir  = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'gerar-instalador.log'
"==== $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ====" | Set-Content -Path $log -Encoding UTF8

function Step($text) {
  $line = "`n>>> $text"
  Write-Host $line -ForegroundColor Cyan
  $line | Add-Content -Path $log -Encoding UTF8
}

function Run($exe, [string[]]$arguments, $where) {
  Push-Location $where
  try {
    $ErrorActionPreference = 'Continue'
    & $exe @arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log -Append | Out-Host
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = 'Stop'
    Pop-Location
  }
  if ($code -ne 0) { throw "'$exe $($arguments -join ' ')' terminou com erro ($code). Detalhes em logs\gerar-instalador.log" }
}

try {
  # .venv copiado de outro PC (ou de antes de formatar) aponta para um Python que nao existe mais:
  # testa se ele roda de verdade e, se nao, recria o ambiente
  $venvOk = $false
  if (Test-Path $py) {
    $ErrorActionPreference = 'Continue'
    & $py -c "import sys" 2>&1 | Out-Null
    $venvOk = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = 'Stop'
  }
  if (-not $venvOk) {
    Step "0/5 Recriando o ambiente Python (.venv)"
    $venv = Join-Path $svc '.venv'
    if (Test-Path $venv) { Remove-Item -Recurse -Force $venv }
    if (Get-Command py -ErrorAction SilentlyContinue) { Run 'py' @('-3', '-m', 'venv', $venv) $svc }
    elseif (Get-Command python -ErrorAction SilentlyContinue) { Run 'python' @('-m', 'venv', $venv) $svc }
    else { throw "Python nao encontrado. Rode instalar-dependencias.bat primeiro." }
  }
  if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "Node.js/npm nao encontrado. Rode setup.bat primeiro." }

  Step "1/5 Testes automatizados do servico"
  Run $py @('-m', 'pip', 'install', '--disable-pip-version-check', '-q', '-r', 'requirements.txt') $svc
  Run $py @('-m', 'pytest', '-q') $svc

  Step "2/5 Compilando o servico (PyInstaller)"
  Run $py @('-m', 'pip', 'install', '--disable-pip-version-check', '-q', 'pyinstaller>=6.11') $svc
  $icon = Join-Path $desktop 'assets\icon.ico'
  Run $py @('-m', 'PyInstaller', '--noconfirm', '--clean', '--onedir', '--noconsole',
            '--name', 'securedeck-service', '--icon', $icon,
            '--collect-submodules', 'securedeck', '--collect-submodules', 'uvicorn', '--collect-submodules', 'websockets',
            '--distpath', (Join-Path $svc 'dist'), '--workpath', (Join-Path $svc 'build\pyinstaller'),
            '--specpath', (Join-Path $svc 'build'), (Join-Path $svc 'run.py')) $svc
  $svcExe = Join-Path $svc 'dist\securedeck-service\securedeck-service.exe'
  if (-not (Test-Path $svcExe)) { throw "securedeck-service.exe nao foi gerado." }

  Step "3/5 Compilando a interface (Vite)"
  Run 'npm' @('install', '--no-audit', '--no-fund') $ui
  Run 'npm' @('run', 'build') $ui

  Step "4/5 Preparando o empacotador (electron-builder)"
  Run 'npm' @('install', '--no-audit', '--no-fund') $desktop

  Step "5/5 Gerando o instalador"
  $out = Join-Path $root 'dist-instalador'
  if (Test-Path $out) { Remove-Item -Recurse -Force $out }
  Run 'npm' @('run', 'dist') $desktop
  $setup = Get-ChildItem -Path $out -Filter 'SecureDeck-Setup-*.exe' | Select-Object -First 1
  if (-not $setup) { throw "O instalador nao foi gerado." }
  Copy-Item $setup.FullName -Destination $root -Force

  $mb = [math]::Round($setup.Length / 1MB, 1)
  Write-Host "`nPronto: $($setup.Name) ($mb MB) na pasta do projeto." -ForegroundColor Green
  Write-Host "De dois cliques nele para instalar o SecureDeck."
  "OK: $($setup.Name) $mb MB" | Add-Content -Path $log -Encoding UTF8
}
catch {
  Write-Host "`nERRO: $_" -ForegroundColor Red
  "ERRO: $_" | Add-Content -Path $log -Encoding UTF8
  exit 1
}
