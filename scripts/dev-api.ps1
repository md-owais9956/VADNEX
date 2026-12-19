<#
.SYNOPSIS
    Runs the NetScope API on http://127.0.0.1:8000 (settings from NETSCOPE_* / .env).
    Runs as the current user. Do NOT start this from an elevated (administrator) shell.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_common.ps1"
$api = Join-Path (Split-Path -Parent $PSScriptRoot) 'apps\api'
$py  = Join-Path $api '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { throw 'API virtualenv missing. Run .\scripts\setup.ps1 first.' }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning 'This shell is elevated. The API does not need administrator rights; prefer a normal shell.'
}

Push-Location $api
try {
    Invoke-Native 'alembic upgrade' { & $py -m alembic upgrade head }
    # Uvicorn logs to stderr. Do not let PowerShell 5.1 treat those lines as
    # terminating errors when output is redirected (audit P1-2). The server is
    # started directly (not piped) so it keeps the console for Ctrl+C.
    $ErrorActionPreference = 'Continue'
    & $py -m app
    exit $LASTEXITCODE
} finally { Pop-Location }
