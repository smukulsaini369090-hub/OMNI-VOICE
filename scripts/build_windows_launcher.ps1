<#
.SYNOPSIS
Builds the zero-terminal native Windows GUI launcher (OMNI-VOICE.exe) and app icon.

.DESCRIPTION
Generates assets\omni_voice.ico from the canonical OMNI-VOICE waveform artwork and
compiles scripts\OmniVoiceLauncher.cs using the built-in .NET Framework C# compiler
(/target:winexe) so double-clicking OMNI-VOICE.exe opens the System Tray + Operator
Console with zero console/terminal window.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$OutputExe = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..") -ErrorAction Stop).Path
}
else {
    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot -ErrorAction Stop).Path
}

if ([string]::IsNullOrWhiteSpace($OutputExe)) {
    $OutputExe = Join-Path $RepoRoot "OMNI-VOICE.exe"
}

$venvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    throw "Virtual environment Python missing at '$venvPython'. Run 'uv sync --all-groups' first."
}

$assetsDir = Join-Path $RepoRoot "assets"
if (-not (Test-Path -LiteralPath $assetsDir -PathType Container)) {
    New-Item -ItemType Directory -Path $assetsDir -Force -ErrorAction Stop | Out-Null
}
$iconPath = Join-Path $assetsDir "omni_voice.ico"

$trayScript = Join-Path $RepoRoot "scripts\tray_app.py"
if (-not (Test-Path -LiteralPath $trayScript -PathType Leaf)) {
    throw "Tray script missing at '$trayScript'."
}
& $venvPython $trayScript --export-icon $iconPath
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $iconPath -PathType Leaf)) {
    throw "Failed to generate application icon at '$iconPath'."
}

$cscCandidates = @(
    (Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    (Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe")
)
$cscExe = $cscCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if ([string]::IsNullOrWhiteSpace($cscExe)) {
    throw "Built-in .NET Framework csc.exe was not found under '$env:WINDIR\Microsoft.NET'."
}

$sourceCs = Join-Path $RepoRoot "scripts\OmniVoiceLauncher.cs"
if (-not (Test-Path -LiteralPath $sourceCs -PathType Leaf)) {
    throw "Launcher C# source missing at '$sourceCs'."
}

$cscArgs = @(
    "/nologo",
    "/target:winexe",
    "/platform:anycpu",
    "/optimize+",
    "/win32icon:$iconPath",
    "/reference:System.Windows.Forms.dll",
    "/reference:System.Drawing.dll",
    "/out:$OutputExe",
    $sourceCs
)

& $cscExe @cscArgs
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutputExe -PathType Leaf)) {
    throw "csc.exe compilation failed with exit code $LASTEXITCODE."
}

$checkProc = Start-Process -FilePath $OutputExe -ArgumentList "--check" -WorkingDirectory $RepoRoot -Wait -PassThru -ErrorAction Stop
if ($checkProc.ExitCode -ne 0) {
    throw "Compiled launcher '$OutputExe' failed self-check (--check, exit code $($checkProc.ExitCode))."
}

Write-Output "Built native Windows GUI launcher cleanly: $OutputExe"
