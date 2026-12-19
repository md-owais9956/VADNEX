<#
.SYNOPSIS
    One-time developer setup: API virtualenv + dependencies, database
    migrations and frontend dependencies.

.PARAMETER SkipWeb
    Do not run npm install for the dashboard.

.EXAMPLE
    PS> .\scripts\setup.ps1
#>
[CmdletBinding()]
param([switch]$SkipWeb)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_common.ps1"
$repo = Split-Path -Parent $PSScriptRoot
$api  = Join-Path $repo 'apps\api'
$web  = Join-Path $repo 'apps\web'
$py   = Join-Path $api '.venv\Scripts\python.exe'

if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'python not found on PATH (need 3.11+).' }

if (-not (Test-Path $py)) {
    Write-Host '==> Creating API virtual environment'
    Invoke-Native 'venv creation' { python -m venv (Join-Path $api '.venv') }
}

Write-Host '==> Installing API dependencies'
Invoke-Native 'pip install' { & $py -m pip install --disable-pip-version-check -q -r (Join-Path $api 'requirements-dev.txt') }

Write-Host '==> Applying database migrations'
Push-Location $api
try {
    Invoke-Native 'alembic upgrade' { & $py -m alembic upgrade head }
} finally { Pop-Location }

if (-not $SkipWeb) {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw 'npm not found on PATH (need Node.js 20.9+; 22 LTS recommended).' }
    Write-Host '==> Installing dashboard dependencies'
    Push-Location $web
    try {
        Invoke-Native 'npm ci' { npm ci --no-fund --no-audit }
    } finally { Pop-Location }
}

Write-Host ''
Write-Host 'Setup complete. Build the engine with .\scripts\build-engine.ps1, then run'
Write-Host '  .\scripts\dev-api.ps1   (terminal 1)'
Write-Host '  .\scripts\dev-web.ps1   (terminal 2)'
