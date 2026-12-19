<#
.SYNOPSIS
    Installs an admin-free C++20 build toolchain (CMake, Ninja, Zig/clang) into
    <repo>\.tools and writes compiler wrapper scripts to <repo>\.tools\bin.

.DESCRIPTION
    Use this when Visual Studio 2022 Build Tools are not installed. Everything goes
    into the git-ignored .tools folder; nothing is installed system-wide and no
    administrator rights are needed. Requires Python 3.10+ on PATH.

.EXAMPLE
    PS> .\scripts\bootstrap-toolchain.ps1
    PS> .\scripts\build-engine.ps1 -Preset windows-zig
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_common.ps1"
$repo  = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $repo '.tools'
$venv  = Join-Path $tools 'venv'
$bin   = Join-Path $tools 'bin'
$py    = Join-Path $venv 'Scripts\python.exe'

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw 'python was not found on PATH. Install Python 3.10+ first (see docs/windows-setup.md).'
}

if (-not (Test-Path $py)) {
    Write-Host "Creating tools virtual environment in $venv"
    Invoke-Native 'tools venv creation' { python -m venv $venv }
}

Write-Host 'Installing CMake, Ninja and Zig from PyPI (pinned in scripts/toolchain-requirements.txt)'
Invoke-Native 'toolchain pip install' {
    & $py -m pip install --disable-pip-version-check -q -r (Join-Path $PSScriptRoot 'toolchain-requirements.txt')
}

$zig = & $py -c "import ziglang, pathlib; print(pathlib.Path(ziglang.__file__).parent / 'zig.exe')"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $zig)) { throw "zig.exe not found (looked for '$zig')." }

New-Item -ItemType Directory -Force $bin | Out-Null
$wrappers = @{
    'zig-cc.cmd'     = 'cc'
    'zig-c++.cmd'    = 'c++'
    'zig-ar.cmd'     = 'ar'
    'zig-ranlib.cmd' = 'ranlib'
}
foreach ($name in $wrappers.Keys) {
    $content = "@echo off`r`n`"$zig`" $($wrappers[$name]) %*`r`n"
    [IO.File]::WriteAllText((Join-Path $bin $name), $content, [Text.Encoding]::ASCII)
}

$scripts = Join-Path $venv 'Scripts'
Write-Host ''
Write-Host 'Toolchain ready:'
Write-Host ("  cmake : " + (& (Join-Path $scripts 'cmake.exe') --version | Select-Object -First 1))
Write-Host ("  ninja : " + (& (Join-Path $scripts 'ninja.exe') --version))
Write-Host ("  zig   : " + (& $zig version))
Write-Host ''
Write-Host 'Next: .\scripts\build-engine.ps1 -Preset windows-zig'
