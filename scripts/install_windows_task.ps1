<#
.SYNOPSIS
Registers or removes the OMNI-VOICE Core Hub Windows Scheduled Task.

.DESCRIPTION
Configures a non-elevated interactive logon Windows Scheduled Task running the
OMNI-VOICE FastAPI Core Hub via .venv\Scripts\uvicorn.exe (or -PythonExe / uv run)
with workspace member PYTHONPATH bindings and optional TLS/.env flags.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Uninstall,
    [string]$TaskName = "OMNI-VOICE-CoreHub",
    [string]$RepoRoot = "",
    [string]$PythonExe = "",
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8765,
    [string]$SslCertFile = "",
    [string]$SslKeyFile = "",
    [string]$EnvFile = "",
    [switch]$Tray,
    [switch]$InstallStartMenu,
    [switch]$InstallDesktop
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function ConvertTo-PsSingleQuoted {
    param([Parameter(Mandatory = $true)][string]$Value)
    return "'" + ($Value -replace "'", "''") + "'"
}

function New-OmniWindowsShortcut {
    param(
        [Parameter(Mandatory = $true)][string]$ShortcutPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [AllowEmptyString()][string]$Arguments = "",
        [AllowEmptyString()][string]$IconLocation = ""
    )
    $parentDir = Split-Path -Path $ShortcutPath -Parent
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir -PathType Container)) {
        New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $TargetPath
    if (-not [string]::IsNullOrWhiteSpace($Arguments)) {
        $sc.Arguments = $Arguments
    }
    $sc.WorkingDirectory = $WorkingDirectory
    if (-not [string]::IsNullOrWhiteSpace($IconLocation) -and (Test-Path -LiteralPath $IconLocation -PathType Leaf)) {
        $sc.IconLocation = "$IconLocation,0"
    }
    $sc.Description = "OMNI-VOICE Hands-Free Voice OS Controller"
    $sc.Save()
}

if ([string]::IsNullOrWhiteSpace($TaskName)) {
    throw [System.ArgumentException]::new("TaskName must not be empty.", "TaskName")
}

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Join-Path $PSScriptRoot ".."
}
$resolvedRepoRoot = (Resolve-Path -LiteralPath $RepoRoot -ErrorAction Stop).Path

if ($Uninstall) {
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existingTask) {
        Write-Output "Scheduled task '$TaskName' is not registered."
        return
    }
    if ($PSCmdlet.ShouldProcess($TaskName, "Unregister Windows Scheduled Task")) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        Write-Output "Unregistered scheduled task '$TaskName'."
    }
    return
}

if ($Port -lt 1 -or $Port -gt 65535) {
    throw [System.ArgumentOutOfRangeException]::new("Port", "Port must be between 1 and 65535.")
}

if ([string]::IsNullOrWhiteSpace($BindHost)) {
    throw [System.ArgumentException]::new("BindHost must not be empty.", "BindHost")
}

$runnerExe = ""
$runnerArgs = New-Object System.Collections.Generic.List[string]

if (-not [string]::IsNullOrWhiteSpace($PythonExe)) {
    if (Test-Path -LiteralPath $PythonExe -PathType Leaf) {
        $runnerExe = (Resolve-Path -LiteralPath $PythonExe -ErrorAction Stop).Path
    }
    else {
        $runnerExe = (Get-Command -Name $PythonExe -ErrorAction Stop).Source
    }

    if ($Tray) {
        $trayScript = Join-Path $resolvedRepoRoot "scripts\tray_app.py"
        $runnerArgs.AddRange([string[]]@($trayScript, "--launch-hub", "--bind-host", $BindHost, "--port", "$Port"))
    }
    elseif ($runnerExe -match 'uvicorn(?:\.exe)?$') {
        $runnerArgs.AddRange([string[]]@("core_hub.app:create_app", "--factory", "--no-proxy-headers", "--host", $BindHost, "--port", "$Port"))
    }
    else {
        $runnerArgs.AddRange([string[]]@("-m", "uvicorn", "core_hub.app:create_app", "--factory", "--no-proxy-headers", "--host", $BindHost, "--port", "$Port"))
    }
}
else {
    $venvPythonw = Join-Path $resolvedRepoRoot ".venv\Scripts\pythonw.exe"
    $venvUvicorn = Join-Path $resolvedRepoRoot ".venv\Scripts\uvicorn.exe"
    $venvPython = Join-Path $resolvedRepoRoot ".venv\Scripts\python.exe"
    if ($Tray -and ((Test-Path -LiteralPath $venvPythonw -PathType Leaf) -or (Test-Path -LiteralPath $venvPython -PathType Leaf))) {
        $runnerExe = if (Test-Path -LiteralPath $venvPythonw -PathType Leaf) { $venvPythonw } else { $venvPython }
        $trayScript = Join-Path $resolvedRepoRoot "scripts\tray_app.py"
        $runnerArgs.AddRange([string[]]@($trayScript, "--launch-hub", "--bind-host", $BindHost, "--port", "$Port"))
    }
    elseif (Test-Path -LiteralPath $venvUvicorn -PathType Leaf) {
        $runnerExe = $venvUvicorn
        $runnerArgs.AddRange([string[]]@("core_hub.app:create_app", "--factory", "--no-proxy-headers", "--host", $BindHost, "--port", "$Port"))
    }
    elseif (Test-Path -LiteralPath $venvPython -PathType Leaf) {
        $runnerExe = $venvPython
        $runnerArgs.AddRange([string[]]@("-m", "uvicorn", "core_hub.app:create_app", "--factory", "--no-proxy-headers", "--host", $BindHost, "--port", "$Port"))
    }
    else {
        $uvCmd = Get-Command -Name "uv" -ErrorAction Stop
        $runnerExe = $uvCmd.Source
        $runnerArgs.AddRange([string[]]@("run", "--no-sync", "uvicorn", "core_hub.app:create_app", "--factory", "--no-proxy-headers", "--host", $BindHost, "--port", "$Port"))
    }
}

$resolvedEnvFile = ""
if (-not [string]::IsNullOrWhiteSpace($EnvFile)) {
    $resolvedEnvFile = (Resolve-Path -LiteralPath $EnvFile -ErrorAction Stop).Path
}
else {
    $defaultEnvFile = Join-Path $resolvedRepoRoot ".env"
    if (Test-Path -LiteralPath $defaultEnvFile -PathType Leaf) {
        $resolvedEnvFile = $defaultEnvFile
    }
}

$hasCert = -not [string]::IsNullOrWhiteSpace($SslCertFile)
$hasKey = -not [string]::IsNullOrWhiteSpace($SslKeyFile)
if ($hasCert -xor $hasKey) {
    throw [System.ArgumentException]::new("Both -SslCertFile and -SslKeyFile must be specified together.")
}

$resolvedCertFile = ""
$resolvedKeyFile = ""
if ($hasCert -and $hasKey) {
    $resolvedCertFile = (Resolve-Path -LiteralPath $SslCertFile -ErrorAction Stop).Path
    $resolvedKeyFile = (Resolve-Path -LiteralPath $SslKeyFile -ErrorAction Stop).Path
}
else {
    $defaultCert = Join-Path $resolvedRepoRoot "certs\server.crt"
    $defaultKey = Join-Path $resolvedRepoRoot "certs\server.key"
    if ((Test-Path -LiteralPath $defaultCert -PathType Leaf) -and (Test-Path -LiteralPath $defaultKey -PathType Leaf)) {
        $resolvedCertFile = $defaultCert
        $resolvedKeyFile = $defaultKey
    }
}

$resolvedCaFile = ""
$defaultCaCert = Join-Path $resolvedRepoRoot "certs\ca.crt"
if (Test-Path -LiteralPath $defaultCaCert -PathType Leaf) {
    $resolvedCaFile = $defaultCaCert
}

if (-not $Tray) {
    if (-not [string]::IsNullOrWhiteSpace($resolvedEnvFile)) {
        $runnerArgs.Add("--env-file")
        $runnerArgs.Add($resolvedEnvFile)
    }

    if (-not [string]::IsNullOrWhiteSpace($resolvedCertFile) -and -not [string]::IsNullOrWhiteSpace($resolvedKeyFile)) {
        $runnerArgs.Add("--ssl-certfile")
        $runnerArgs.Add($resolvedCertFile)
        $runnerArgs.Add("--ssl-keyfile")
        $runnerArgs.Add($resolvedKeyFile)
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($resolvedCertFile) -and -not [string]::IsNullOrWhiteSpace($resolvedKeyFile)) {
    $runnerArgs.Add("--enable-tls")
    if (-not [string]::IsNullOrWhiteSpace($resolvedCaFile)) {
        $runnerArgs.Add("--ca-cert")
        $runnerArgs.Add($resolvedCaFile)
    }
}

$workspaceMemberPaths = @(
    "shared-contracts",
    "security-policy",
    "audio-pipeline",
    "core-hub",
    "workers",
    "mcp-adapters\windows"
) | ForEach-Object { Join-Path $resolvedRepoRoot $_ }
$pythonPathValue = $workspaceMemberPaths -join ";"

$quotedPythonPath = ConvertTo-PsSingleQuoted -Value $pythonPathValue
$quotedRepo = ConvertTo-PsSingleQuoted -Value $resolvedRepoRoot
$quotedExe = ConvertTo-PsSingleQuoted -Value $runnerExe
$quotedArgs = ($runnerArgs | ForEach-Object { ConvertTo-PsSingleQuoted -Value $_ }) -join " "

$innerCommand = "& { `$env:PYTHONPATH = $quotedPythonPath; Set-Location -LiteralPath $quotedRepo; & $quotedExe $quotedArgs }"
$psExe = (Get-Command -Name "powershell.exe" -ErrorAction Stop).Source
$psArguments = "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$innerCommand`""

$action = New-ScheduledTaskAction -Execute $psExe -Argument $psArguments -WorkingDirectory $resolvedRepoRoot -ErrorAction Stop
$trigger = New-ScheduledTaskTrigger -AtLogOn -ErrorAction Stop
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited -ErrorAction Stop
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable `
    -ErrorAction Stop

if ($PSCmdlet.ShouldProcess($TaskName, "Register Windows Scheduled Task for OMNI-VOICE Core Hub")) {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Description "OMNI-VOICE FastAPI Core Hub (non-elevated interactive session)" `
        -Force `
        -ErrorAction Stop | Out-Null

    Write-Output "Registered scheduled task '$TaskName' running '$runnerExe' from '$resolvedRepoRoot'."
}

if ($InstallStartMenu -or $InstallDesktop) {
    $launcherExe = Join-Path $resolvedRepoRoot "OMNI-VOICE.exe"
    $iconFile = Join-Path $resolvedRepoRoot "assets\omni_voice.ico"
    $scTarget = $launcherExe
    $scArgs = ""
    if (-not (Test-Path -LiteralPath $launcherExe -PathType Leaf)) {
        $venvPythonw = Join-Path $resolvedRepoRoot ".venv\Scripts\pythonw.exe"
        $venvPython = Join-Path $resolvedRepoRoot ".venv\Scripts\python.exe"
        $scTarget = if (Test-Path -LiteralPath $venvPythonw -PathType Leaf) { $venvPythonw } else { $venvPython }
        $scArgs = "`"$(Join-Path $resolvedRepoRoot 'scripts\tray_app.py')`" --launch-hub --open-console"
    }
    if ($InstallStartMenu) {
        $startMenuLink = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\OMNI-VOICE.lnk"
        if ($PSCmdlet.ShouldProcess($startMenuLink, "Create OMNI-VOICE Start Menu shortcut")) {
            New-OmniWindowsShortcut -ShortcutPath $startMenuLink -TargetPath $scTarget -WorkingDirectory $resolvedRepoRoot -Arguments $scArgs -IconLocation $iconFile
            Write-Output "Created Start Menu shortcut: $startMenuLink"
        }
    }
    if ($InstallDesktop) {
        $desktopDir = [Environment]::GetFolderPath("Desktop")
        $desktopLink = Join-Path $desktopDir "OMNI-VOICE.lnk"
        if ($PSCmdlet.ShouldProcess($desktopLink, "Create OMNI-VOICE Desktop shortcut")) {
            New-OmniWindowsShortcut -ShortcutPath $desktopLink -TargetPath $scTarget -WorkingDirectory $resolvedRepoRoot -Arguments $scArgs -IconLocation $iconFile
            Write-Output "Created Desktop shortcut: $desktopLink"
        }
    }
}
