<#
.SYNOPSIS
Restores the classic v2.9.1 OMNI-VOICE UI surfaces from the 'ui-classic-baseline' tag.

.DESCRIPTION
Checks out ONLY the 4 UI presentation files (launcher, native Floating HUD, Operator Console,
and Web Floating HUD) from the immutable 'ui-classic-baseline' git tag so the Guided Tour,
v2.9.1 bug fixes, Android checklist, and version parity remain completely intact.
Optionally rebuilds OMNI-VOICE.exe via scripts\build_windows_launcher.ps1.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "Medium")]
param(
    [string]$TagName = "ui-classic-baseline",
    [string]$RepoRoot = "",
    [switch]$RebuildLauncher = $true
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..") -ErrorAction Stop).Path
}
else {
    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot -ErrorAction Stop).Path
}

$targetFiles = @(
    "scripts/OmniVoiceLauncher.cs",
    "scripts/floating_hud.py",
    "core-hub/core_hub/console.py",
    "core-hub/core_hub/hud.py"
)

Push-Location -LiteralPath $RepoRoot
try {
    & git rev-parse --verify "refs/tags/$TagName" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Baseline tag '$TagName' was not found in this repository."
    }

    foreach ($relPath in $targetFiles) {
        if ($PSCmdlet.ShouldProcess($relPath, "Restore from git tag '$TagName'")) {
            & git checkout $TagName -- $relPath
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to restore '$relPath' from tag '$TagName' (exit code $LASTEXITCODE)."
            }
            Write-Output "Restored: $relPath"
        }
    }

    if ($RebuildLauncher) {
        $buildScript = Join-Path $RepoRoot "scripts\build_windows_launcher.ps1"
        if (Test-Path -LiteralPath $buildScript -PathType Leaf) {
            if ($PSCmdlet.ShouldProcess("OMNI-VOICE.exe", "Rebuild launcher via build_windows_launcher.ps1")) {
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $buildScript -RepoRoot $RepoRoot
                if ($LASTEXITCODE -ne 0) {
                    throw "Launcher rebuild failed with exit code $LASTEXITCODE."
                }
            }
        }
        else {
            Write-Warning "Launcher build script not found at '$buildScript'; skipping rebuild."
        }
    }

    Write-Output "Classic UI restore completed from tag '$TagName'."
}
finally {
    Pop-Location
}
