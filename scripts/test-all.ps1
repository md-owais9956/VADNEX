<#
.SYNOPSIS
    Runs every test suite: engine (ctest), API (pytest + ruff), dashboard
    (vitest + tsc). Exits non-zero if any suite fails, and reports each result.

.PARAMETER EnginePreset
    CMake preset for the engine (default windows-zig).
#>
[CmdletBinding()]
param(
    [ValidateSet('windows-zig', 'windows-zig-release', 'windows-msvc')]
    [string]$EnginePreset = 'windows-zig'
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_common.ps1"
$repo    = Split-Path -Parent $PSScriptRoot
$results = [ordered]@{}

function Invoke-Suite([string]$Name, [scriptblock]$Body) {
    Write-Host "`n==================== $Name ====================" -ForegroundColor Cyan
    try {
        & $Body
        $results[$Name] = 'PASSED'
    } catch {
        Write-Host $_ -ForegroundColor Red
        $results[$Name] = 'FAILED'
    }
}

Invoke-Suite 'engine' {
    & (Join-Path $PSScriptRoot 'build-engine.ps1') -Preset $EnginePreset
}

Invoke-Suite 'api' {
    Push-Location (Join-Path $repo 'apps\api')
    try {
        $py = '.venv\Scripts\python.exe'
        Invoke-Native 'ruff check'  { & $py -m ruff check . }
        Invoke-Native 'ruff format' { & $py -m ruff format --check . }
        Invoke-Native 'pytest'      { & $py -m pytest }
    } finally { Pop-Location }
}

Invoke-Suite 'web' {
    Push-Location (Join-Path $repo 'apps\web')
    try {
        Invoke-Native 'tsc'    { npm run typecheck }
        Invoke-Native 'vitest' { npm test }
    } finally { Pop-Location }
}

Write-Host "`n==================== summary ====================" -ForegroundColor Cyan
$results.GetEnumerator() | ForEach-Object { Write-Host ('{0,-8} {1}' -f $_.Key, $_.Value) }
if ($results.Values -contains 'FAILED') { exit 1 }
exit 0
