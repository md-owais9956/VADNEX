<#
.SYNOPSIS
    Runs the dashboard dev server on http://127.0.0.1:3000.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$web = Join-Path (Split-Path -Parent $PSScriptRoot) 'apps\web'
if (-not (Test-Path (Join-Path $web 'node_modules'))) { throw 'Dashboard dependencies missing. Run .\scripts\setup.ps1 first.' }

Push-Location $web
try {
    # Next.js writes some messages to stderr; keep them non-fatal when output is
    # redirected under PowerShell 5.1 (audit P1-2).
    $ErrorActionPreference = 'Continue'
    npm run dev
    exit $LASTEXITCODE
} finally { Pop-Location }
