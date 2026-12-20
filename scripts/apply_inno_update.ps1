<#
.SYNOPSIS
Applies a SHA-256 verified Windows Setup (.exe) update and relaunches OMNI-VOICE cleanly.

.DESCRIPTION
Waits for running Hub, System Tray, and Floating HUD processes inside -InstallDir to exit,
executes the verified Inno Setup installer silently, optionally refreshes .venv dependencies
when uv.lock changed, and relaunches OMNI-VOICE.exe without losing .env, data, or models.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][int]$ParentPid,
    [Parameter(Mandatory = $true)][string]$InstallerExe,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [string]$RelaunchExe = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$resolvedInstall = (Resolve-Path -LiteralPath $InstallDir -ErrorAction Stop).Path
$resolvedInstaller = (Resolve-Path -LiteralPath $InstallerExe -ErrorAction Stop).Path

function Get-FileSha256OrEmpty {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return ""
    }
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $FilePath -ErrorAction Stop).Hash.ToLowerInvariant()
}

if ($ParentPid -gt 0) {
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $proc = Get-Process -Id $ParentPid -ErrorAction SilentlyContinue
        if ($null -eq $proc) {
            break
        }
        Start-Sleep -Milliseconds 300
    }
}

$normInstallPrefix = $resolvedInstall.TrimEnd('\') + '\'
$pyDeadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $pyDeadline) {
    $lockProcs = @()
    try {
        $lockProcs = @(Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" -ErrorAction SilentlyContinue | Where-Object {
            $_.ProcessId -ne $PID -and (
                ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($normInstallPrefix, [System.StringComparison]::OrdinalIgnoreCase)) -or
                ($_.CommandLine -and $_.CommandLine.IndexOf($resolvedInstall, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            )
        })
    } catch {
        $lockProcs = @()
    }
    if ($lockProcs.Count -eq 0) {
        break
    }
    Start-Sleep -Milliseconds 350
}

$oldLockHash = Get-FileSha256OrEmpty -FilePath (Join-Path $resolvedInstall "uv.lock")

$dirArg = '/DIR="' + $resolvedInstall + '"'
$setupArgs = @("/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS", $dirArg)
$setupProc = Start-Process -FilePath $resolvedInstaller -ArgumentList $setupArgs -WorkingDirectory $resolvedInstall -Wait -PassThru -ErrorAction Stop
if ($setupProc.ExitCode -ne 0) {
    exit $setupProc.ExitCode
}

$newLockHash = Get-FileSha256OrEmpty -FilePath (Join-Path $resolvedInstall "uv.lock")
if ($newLockHash -and ($oldLockHash -cne $newLockHash)) {
    $uvCmd = Get-Command -Name "uv" -ErrorAction SilentlyContinue
    if ($null -ne $uvCmd) {
        Push-Location -LiteralPath $resolvedInstall
        try {
            $env:UV_LINK_MODE = "copy"
            & $uvCmd.Source sync --locked --no-dev
        } finally {
            Pop-Location
        }
    }
}

$exeToLaunch = $RelaunchExe
if ([string]::IsNullOrWhiteSpace($exeToLaunch)) {
    $exeToLaunch = Join-Path $resolvedInstall "OMNI-VOICE.exe"
}
if (Test-Path -LiteralPath $exeToLaunch -PathType Leaf) {
    Start-Process -FilePath $exeToLaunch -WorkingDirectory $resolvedInstall | Out-Null
}
