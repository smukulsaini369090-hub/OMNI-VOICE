<#
.SYNOPSIS
Applies a SHA-256 verified portable ZIP update for OMNI-VOICE without touching user data.

.DESCRIPTION
Waits for the running Hub/Tray process to exit, mirrors updated application files into
-InstallDir while preserving .env, data, certs, models, logs, and .venv, optionally runs
uv sync --locked when uv.lock changed, relaunches OMNI-VOICE.exe, and cleans staging files.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][int]$ParentPid,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$StagingDir,
    [string]$RelaunchExe = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$resolvedInstall = (Resolve-Path -LiteralPath $InstallDir -ErrorAction Stop).Path
$resolvedStaging = (Resolve-Path -LiteralPath $StagingDir -ErrorAction Stop).Path
$preservedTopLevel = @(".env", "data", "certs", "models", "logs", ".venv")

function Get-FileSha256OrEmpty {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return ""
    }
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $FilePath -ErrorAction Stop).Hash.ToLowerInvariant()
}

if ($ParentPid -gt 0) {
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        $proc = Get-Process -Id $ParentPid -ErrorAction SilentlyContinue
        if ($null -eq $proc) {
            break
        }
        Start-Sleep -Milliseconds 350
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
$newLockHash = Get-FileSha256OrEmpty -FilePath (Join-Path $resolvedStaging "uv.lock")

$entries = Get-ChildItem -LiteralPath $resolvedStaging -Force
foreach ($entry in $entries) {
    if ($preservedTopLevel -contains $entry.Name) {
        continue
    }
    $targetPath = Join-Path $resolvedInstall $entry.Name
    if ($entry.PSIsContainer) {
        if (-not (Test-Path -LiteralPath $targetPath -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $targetPath -Force -ErrorAction Stop
        }
        $subItems = Get-ChildItem -LiteralPath $entry.FullName -Recurse -Force
        foreach ($sub in $subItems) {
            $rel = $sub.FullName.Substring($entry.FullName.Length).TrimStart('\', '/')
            if ([string]::IsNullOrWhiteSpace($rel)) {
                continue
            }
            $dst = Join-Path $targetPath $rel
            if ($sub.PSIsContainer) {
                if (-not (Test-Path -LiteralPath $dst -PathType Container)) {
                    $null = New-Item -ItemType Directory -Path $dst -Force -ErrorAction Stop
                }
            } else {
                $dstParent = Split-Path -Path $dst -Parent
                if ($dstParent -and -not (Test-Path -LiteralPath $dstParent -PathType Container)) {
                    $null = New-Item -ItemType Directory -Path $dstParent -Force -ErrorAction Stop
                }
                Copy-Item -LiteralPath $sub.FullName -Destination $dst -Force -ErrorAction Stop
            }
        }
    } else {
        Copy-Item -LiteralPath $entry.FullName -Destination $targetPath -Force -ErrorAction Stop
    }
}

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

if (Test-Path -LiteralPath $resolvedStaging -PathType Container) {
    Remove-Item -LiteralPath $resolvedStaging -Recurse -Force -ErrorAction SilentlyContinue
}
