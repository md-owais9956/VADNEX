# Shared helpers for NetScope PowerShell scripts. Dot-source it:  . "$PSScriptRoot\_common.ps1"

function Invoke-Native {
    <#
    .SYNOPSIS
        Runs native commands and fails only on a non-zero exit code.

    .DESCRIPTION
        Windows PowerShell 5.1 wraps every stderr line of a native program in an
        ErrorRecord whenever output is redirected (CI logs, `*> file`, `2>&1`).
        With $ErrorActionPreference = 'Stop' the first such line, even a harmless
        INFO log from alembic or a progress message from npm, aborts the script
        (audit finding P1-2). This helper turns those stderr records back into
        plain text and decides success by the exit code alone.

        Genuine PowerShell errors inside the block (for example a missing command)
        still fail the call.

    .EXAMPLE
        Invoke-Native 'alembic upgrade' { & $py -m alembic upgrade head }
    #>
    param(
        [Parameter(Mandatory)][string]$What,
        [Parameter(Mandatory)][scriptblock]$Command
    )

    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    $psErrors = New-Object System.Collections.Generic.List[string]
    try {
        & $Command 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                if ($_.FullyQualifiedErrorId -like 'NativeCommandError*') {
                    "$($_.Exception.Message)"     # a stderr line from the native program
                } else {
                    $psErrors.Add("$_")           # a real PowerShell error
                    Write-Host "$_" -ForegroundColor Red
                }
            } else {
                $_
            }
        } | Out-Host
    } finally {
        $ErrorActionPreference = $saved
    }

    if ($psErrors.Count -gt 0) { throw "$What failed: $($psErrors[0])" }
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}
