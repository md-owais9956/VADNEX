<#
.SYNOPSIS
    Configures, builds and (optionally) tests the C++ engine with a CMake preset.

.PARAMETER Preset
    windows-zig  (default; uses the toolchain from bootstrap-toolchain.ps1)
    windows-zig-release (optimised build; the API prefers this binary when it exists)
    windows-msvc (requires Visual Studio 2022 Build Tools with the C++ workload; not yet verified)

.PARAMETER NoTest
    Skip running ctest after the build.

.EXAMPLE
    PS> .\scripts\build-engine.ps1
    PS> .\scripts\build-engine.ps1 -Preset windows-msvc
    PS> .\scripts\build-engine.ps1 -Preset windows-zig-release
#>
[CmdletBinding()]
param(
    [ValidateSet('windows-zig', 'windows-zig-release', 'windows-msvc')]
    [string]$Preset = 'windows-zig',
    [switch]$NoTest
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_common.ps1"
$repo   = Split-Path -Parent $PSScriptRoot
$engine = Join-Path $repo 'engine'

# Prefer the project-local CMake/Ninja if bootstrap-toolchain.ps1 has been run.
$toolScripts = Join-Path $repo '.tools\venv\Scripts'
if (Test-Path (Join-Path $toolScripts 'cmake.exe')) {
    $env:PATH = "$toolScripts;$env:PATH"
}
if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    throw 'cmake not found. Run .\scripts\bootstrap-toolchain.ps1 or install CMake 3.24+.'
}

Push-Location $engine
try {
    Invoke-Native "CMake configure (preset $Preset)" { cmake --preset $Preset }
    Invoke-Native "Build (preset $Preset)" { cmake --build --preset $Preset }
    if (-not $NoTest) {
        Invoke-Native "Engine tests (preset $Preset)" { ctest --preset $Preset }
    }
}
finally {
    Pop-Location
}
