[CmdletBinding()]
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8765,
    [switch]$SkipHealthCheck,
    [switch]$SmokeOnly,
    [switch]$NoBrowser,
    [switch]$NoAudio,
    [switch]$EnableTls,
    [switch]$Tray,
    [switch]$Background,
    [switch]$Watchdog,
    [switch]$NoWatchdog,
    [switch]$NoHud
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

function ConvertTo-QuotedWinArg {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    if ($Value -eq "") { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Join-QuotedProcessArgs {
    param([Parameter(Mandatory = $true)][string[]]$Values)
    return (($Values | ForEach-Object { ConvertTo-QuotedWinArg -Value $_ }) -join " ")
}

function Get-DotEnvKeys {
    param([Parameter(Mandatory = $true)][string]$Path)
    $keys = @{}
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $keys }
    foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -gt 0) {
            $k = $trimmed.Substring(0, $idx).Trim()
            $v = $trimmed.Substring($idx + 1).Trim()
            if ($v) { $keys[$k] = $true }
        }
    }
    return $keys
}

function Test-TcpPortListening {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$TargetPort
    )
    $probeHost = if ($TargetHost -in @("0.0.0.0", "::", "*")) { "127.0.0.1" } else { $TargetHost }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($probeHost, $TargetPort, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(250, $false)) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

# Merge existing session PATH with Machine and User PATH without duplicates
$existingEnvPath = if ($env:PATH) { $env:PATH } else { "" }
$rawSegments = @(
    ($existingEnvPath -split ";"),
    ([System.Environment]::GetEnvironmentVariable("Path", "Machine") -split ";"),
    ([System.Environment]::GetEnvironmentVariable("Path", "User") -split ";")
) | ForEach-Object { $_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
$seenPath = New-Object "System.Collections.Generic.HashSet[string]" ([System.StringComparer]::OrdinalIgnoreCase)
$mergedPath = New-Object System.Collections.Generic.List[string]
foreach ($seg in $rawSegments) {
    $norm = $seg.Trim().TrimEnd('\')
    if ($seenPath.Add($norm)) { $mergedPath.Add($seg.Trim()) }
}
$env:PATH = $mergedPath -join ";"

# Ensure all monorepo workspace packages resolve cleanly on Python sys.path
$workspacePkgs = @(
    (Join-Path $RepoRoot "shared-contracts"),
    (Join-Path $RepoRoot "security-policy"),
    (Join-Path $RepoRoot "audio-pipeline"),
    (Join-Path $RepoRoot "core-hub"),
    (Join-Path $RepoRoot "workers"),
    (Join-Path $RepoRoot "mcp-adapters\windows")
)
$existingPyPath = $env:PYTHONPATH
$env:PYTHONPATH = if ($existingPyPath) {
    ($workspacePkgs -join ";") + ";" + $existingPyPath
} else {
    $workspacePkgs -join ";"
}

# Never let stale GOOGLE_API_KEY / Vertex settings override Gemini Live key pool
if ($env:GEMINI_API_KEYS -or $env:GEMINI_API_KEY) {
    Remove-Item Env:\GOOGLE_API_KEY -ErrorAction SilentlyContinue
    Remove-Item Env:\GOOGLE_GENAI_USE_VERTEXAI -ErrorAction SilentlyContinue
}

$envFile = Join-Path $RepoRoot ".env"
$dotEnvKeys = Get-DotEnvKeys -Path $envFile

# Enable full live interactive voice experience for desktop & Android runs without clobbering .env
$env:OMNI_AUTO_REGISTER_HOST_SPOKE = "true"
if (-not $SmokeOnly) {
    if (-not $env:OMNI_AUTO_CONNECT_LIVE -and -not $dotEnvKeys.ContainsKey("OMNI_AUTO_CONNECT_LIVE")) {
        $env:OMNI_AUTO_CONNECT_LIVE = "true"
    }
    if (-not $env:OMNI_ENABLE_BACKGROUND_TRIAGE -and -not $dotEnvKeys.ContainsKey("OMNI_ENABLE_BACKGROUND_TRIAGE")) {
        $env:OMNI_ENABLE_BACKGROUND_TRIAGE = "true"
    }
    if (-not $env:OMNI_LISTENING_MODE -and -not $dotEnvKeys.ContainsKey("OMNI_LISTENING_MODE")) {
        $env:OMNI_LISTENING_MODE = "direct_talk"
    }
    if (-not $NoAudio) {
        if (-not $env:OMNI_ENABLE_DESKTOP_AUDIO -and -not $dotEnvKeys.ContainsKey("OMNI_ENABLE_DESKTOP_AUDIO")) {
            $env:OMNI_ENABLE_DESKTOP_AUDIO = "true"
        }
        if (-not $env:OMNI_ENABLE_HOTKEYS -and -not $dotEnvKeys.ContainsKey("OMNI_ENABLE_HOTKEYS")) {
            $env:OMNI_ENABLE_HOTKEYS = "true"
        }
        if (-not $env:OMNI_AUDIO_PROFILE -and -not $dotEnvKeys.ContainsKey("OMNI_AUDIO_PROFILE")) {
            $env:OMNI_AUDIO_PROFILE = "laptop_echo_safe"
        }
    } else {
        $env:OMNI_ENABLE_DESKTOP_AUDIO = "false"
    }
}

# Start local Ollama daemon if installed and not already listening
if (-not $env:OMNI_SKIP_OLLAMA_START) {
    $ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($null -ne $ollamaCmd) {
        try {
            $null = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2 -ErrorAction Stop
        } catch {
            Write-Host "Starting local Ollama daemon..."
            Start-Process -FilePath $ollamaCmd.Source -ArgumentList "serve" -WorkingDirectory $env:TEMP -WindowStyle Hidden -ErrorAction Stop
            Start-Sleep -Seconds 2
        }
    }
}

$venvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    throw "Virtual environment missing at $venvPython. Run 'uv sync --all-groups' first."
}
# Windows startup hygiene: run scripts against existing .venv directly (or 'uv run --no-sync') to avoid wheel uninstall file locks.

function Invoke-VenvPythonQuiet {
    param([Parameter(Mandatory = $true)][string[]]$ArgsList)
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $venvPython @ArgsList 2>$null
        return [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Output   = if ($null -ne $output) { ($output | Out-String).Trim() } else { "" }
        }
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

if (-not $SkipHealthCheck) {
    Write-Host "Running OMNI-VOICE pre-flight health check..."
    & $venvPython (Join-Path $RepoRoot "scripts/health_check.py")
    if ($LASTEXITCODE -ne 0) {
        throw "OMNI-VOICE pre-flight health check failed with exit code $LASTEXITCODE"
    }
}

if ($SmokeOnly) {
    Write-Host "Smoke check complete."
    exit 0
}

$env:OMNI_HUB_PORT = "$Port"
$uvicornArgs = @(
    "-m", "core_hub.server",
    "core_hub.app:create_app",
    "--factory",
    "--no-proxy-headers",
    "--host", $BindHost,
    "--port", "$Port"
)
if (Test-Path -LiteralPath $envFile) {
    $uvicornArgs += @("--env-file", $envFile)
}

if ($Port -lt 1 -or $Port -gt 65535) {
    throw "Port $Port is out of valid range (1-65535)."
}

# Use dev TLS 1.3 certs when -EnableTls is passed OR when binding non-loopback for Android pairing;
# keep local 127.0.0.1 loopback seamless over HTTP so browser UI has zero self-signed CA friction.
$isLoopbackHost = ($BindHost -in @("127.0.0.1", "localhost", "::1"))
$certPath = Join-Path $RepoRoot "certs/server.crt"
$keyPath = Join-Path $RepoRoot "certs/server.key"
$caPath = Join-Path $RepoRoot "certs/ca.crt"
$requiresTls = ($EnableTls -or -not $isLoopbackHost)
if ($requiresTls) {
    $env:OMNI_TLS_ENABLED = "true"
    $tlsSync = Invoke-VenvPythonQuiet -ArgsList @("-c", "from pathlib import Path; from core_hub.pairing import ensure_pairing_tls_certs; ensure_pairing_tls_certs(Path('certs'))")
    if ($tlsSync.ExitCode -ne 0) {
        Write-Warning "Auto-sync of certs/ encountered an error; checking existing cert files..."
    }
}
$hasTlsCerts = (Test-Path -LiteralPath $certPath -PathType Leaf) -and (Test-Path -LiteralPath $keyPath -PathType Leaf)
if ($requiresTls -and -not $hasTlsCerts) {
    throw "TLS required (-EnableTls or non-loopback BindHost '$BindHost'), but certs/server.crt or certs/server.key is missing."
}
$useTls = $requiresTls -and $hasTlsCerts
if ($useTls -and (Test-Path -LiteralPath $caPath -PathType Leaf) -and -not $env:OMNI_CA_CERT_PATH) {
    $env:OMNI_CA_CERT_PATH = $caPath
}

$pairingTokenPath = Join-Path (Join-Path $RepoRoot "data") "pairing_token.bin"
if (-not $env:OMNI_MCP_BEARER_TOKEN -and -not $dotEnvKeys.ContainsKey("OMNI_MCP_BEARER_TOKEN")) {
    if (Test-Path -LiteralPath $pairingTokenPath -PathType Leaf) {
        $tokProbe = Invoke-VenvPythonQuiet -ArgsList @(
            "-c",
            "import sys; from pathlib import Path; from core_hub.secret_store import read_persistent_bearer_token; tok = read_persistent_bearer_token(Path(sys.argv[1])); print(tok or '')",
            $pairingTokenPath
        )
        if ($tokProbe.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($tokProbe.Output)) {
            $env:OMNI_MCP_BEARER_TOKEN = $tokProbe.Output
        } else {
            Write-Warning "Transient error reading existing pairing token at '$pairingTokenPath'; preserving file without minting an ephemeral token."
        }
    } else {
        $tokProbe = Invoke-VenvPythonQuiet -ArgsList @(
            "-c",
            "import sys; from pathlib import Path; from core_hub.secret_store import load_or_create_persistent_bearer_token; print(load_or_create_persistent_bearer_token(Path(sys.argv[1])))",
            $pairingTokenPath
        )
        if ($tokProbe.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($tokProbe.Output)) {
            $env:OMNI_MCP_BEARER_TOKEN = $tokProbe.Output
        } else {
            Write-Warning "Could not initialize persistent pairing token at '$pairingTokenPath'; skipping ephemeral token generation."
        }
    }
}

if (Test-TcpPortListening -TargetHost $BindHost -TargetPort $Port) {
    throw "Port $Port on $BindHost is already in use by another listener."
}

$probeHost = if ($BindHost -in @("0.0.0.0", "::", "*")) { "127.0.0.1" } else { $BindHost }
$consoleUrl = if ($useTls) {
    $uvicornArgs += @("--ssl-certfile", $certPath, "--ssl-keyfile", $keyPath)
    "https://${BindHost}:${Port}/"
} else {
    "http://${BindHost}:${Port}/"
}
$healthProbeBaseUrl = if ($useTls) { "https://${probeHost}:${Port}/" } else { "http://${probeHost}:${Port}/" }

function Wait-HubHealthReady {
    param(
        [Parameter(Mandatory = $true)][string]$TargetUrl,
        [Parameter(Mandatory = $false)]$ChildProcess = $null
    )
    $healthUri = $TargetUrl.TrimEnd("/") + "/health"
    for ($i = 0; $i -lt 30; $i++) {
        if ($null -ne $ChildProcess -and $ChildProcess.HasExited) {
            throw "OMNI-VOICE exited prematurely with code $($ChildProcess.ExitCode)."
        }
        Start-Sleep -Milliseconds 350
        try {
            if ($TargetUrl.StartsWith("https://")) {
                $probeRes = Invoke-VenvPythonQuiet -ArgsList @(
                    "-c",
                    "import os, ssl, sys, urllib.request; ca = os.environ.get('OMNI_CA_CERT_PATH'); ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context(); r = urllib.request.urlopen(sys.argv[1], context=ctx, timeout=1.5); raise SystemExit(0 if r.status == 200 else 1)",
                    $healthUri
                )
                if ($probeRes.ExitCode -eq 0) { return $true }
            } else {
                $resp = Invoke-WebRequest -Uri $healthUri -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
                if ($resp.StatusCode -eq 200) { return $true }
            }
        } catch {
            continue
        }
    }
    return $false
}

function Get-StartupErrorDetail {
    param([Parameter(Mandatory = $true)][string]$LogPath)
    if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
        $tailLines = @(Get-Content -LiteralPath $LogPath -Tail 20 -ErrorAction SilentlyContinue)
        $tailText = ($tailLines -join "`n").Trim()
        if ($tailText) {
            return " Log: $LogPath`n--- startup_error.log ---`n$tailText"
        }
    }
    return " Log: $LogPath"
}

if ($Tray) {
    $logsDir = Join-Path $RepoRoot "logs"
    if (-not (Test-Path -LiteralPath $logsDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $logsDir -Force -ErrorAction Stop
    }
    $startupErrorLog = Join-Path $logsDir "startup_error.log"
    if (Test-Path -LiteralPath $startupErrorLog -PathType Leaf) {
        Remove-Item -LiteralPath $startupErrorLog -Force -ErrorAction SilentlyContinue
    }
    $venvPythonw = Join-Path $RepoRoot ".venv\Scripts\pythonw.exe"
    $trayPy = if (Test-Path -LiteralPath $venvPythonw) { $venvPythonw } else { $venvPython }
    $trayArgs = @(
        (Join-Path $RepoRoot "scripts/tray_app.py"),
        "--launch-hub",
        "--bind-host", $BindHost,
        "--port", "$Port"
    )
    if ($NoAudio) { $trayArgs += "--no-audio" }
    if ($NoHud) { $trayArgs += "--no-hud" }
    if ($useTls) { $trayArgs += "--enable-tls" }
    if ($NoWatchdog) {
        $trayArgs += "--no-watchdog"
    } else {
        $trayArgs += "--watchdog"
    }
    Write-Host "Starting OMNI-VOICE in Windows System Tray mode ($consoleUrl)..."
    $quotedTrayArgs = Join-QuotedProcessArgs -Values $trayArgs
    $trayProc = Start-Process -FilePath $trayPy -ArgumentList $quotedTrayArgs -WorkingDirectory $RepoRoot -WindowStyle Hidden -RedirectStandardError $startupErrorLog -PassThru -ErrorAction Stop
    $trayReady = $false
    try {
        $trayReady = Wait-HubHealthReady -TargetUrl $healthProbeBaseUrl -ChildProcess $trayProc
    } catch {
        $logDetail = Get-StartupErrorDetail -LogPath $startupErrorLog
        throw "$($_.Exception.Message)$logDetail"
    }
    if (-not $trayReady) {
        $logDetail = Get-StartupErrorDetail -LogPath $startupErrorLog
        throw "OMNI-VOICE Tray/Hub failed to become healthy at ${healthProbeBaseUrl}health within timeout.$logDetail"
    }
    exit 0
}

if ($Background) {
    Write-Host "Starting OMNI-VOICE Core Hub cleanly in background at $consoleUrl..."
    $quotedUvicornArgs = Join-QuotedProcessArgs -Values $uvicornArgs
    $bgProc = Start-Process -FilePath $venvPython -ArgumentList $quotedUvicornArgs -WorkingDirectory $RepoRoot -WindowStyle Hidden -PassThru -ErrorAction Stop
    if (-not (Wait-HubHealthReady -TargetUrl $healthProbeBaseUrl -ChildProcess $bgProc)) {
        throw "OMNI-VOICE background Core Hub failed /health check at ${healthProbeBaseUrl}health."
    }
    exit 0
}

Write-Host "Starting OMNI-VOICE Core Hub at $consoleUrl"

$browserLauncherJob = $null
if (-not $NoBrowser -and $isLoopbackHost) {
    $browserLauncherJob = Start-Job -ScriptBlock {
        param($TargetUrl)
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 350
            try {
                $null = Invoke-WebRequest -Uri ($TargetUrl.TrimEnd('/') + "/health") -UseBasicParsing -TimeoutSec 1 -ErrorAction Stop
                Start-Process $TargetUrl
                break
            } catch {
                continue
            }
        }
    } -ArgumentList $consoleUrl
}

try {
    if ($Watchdog -and -not $NoWatchdog) {
        $backoffSchedule = @(2, 5, 10, 30)
        $backoffIdx = 0
        $recentCrashes = New-Object System.Collections.Generic.List[datetime]
        while ($true) {
            $launchAt = Get-Date
            & $venvPython @uvicornArgs
            $code = $LASTEXITCODE
            if ($code -eq 0) {
                exit 0
            }
            $now = Get-Date
            $uptime = ($now - $launchAt).TotalSeconds
            if ($uptime -ge 60.0) {
                $backoffIdx = 0
            }
            $cutoff = $now.AddSeconds(-120)
            $kept = New-Object System.Collections.Generic.List[datetime]
            foreach ($ts in $recentCrashes) {
                if ($ts -ge $cutoff) { $kept.Add($ts) }
            }
            $kept.Add($now)
            $recentCrashes = $kept
            if ($recentCrashes.Count -ge 5) {
                Write-Error "OMNI-VOICE watchdog halted after 5 rapid crashes within 120s (last exit code: $code)."
                exit $code
            }
            $delay = $backoffSchedule[[Math]::Min($backoffIdx, $backoffSchedule.Count - 1)]
            if ($backoffIdx -lt ($backoffSchedule.Count - 1)) {
                $backoffIdx++
            }
            Write-Warning "OMNI-VOICE exited unexpectedly with code $code after $([Math]::Round($uptime, 1))s; restarting in ${delay}s..."
            Start-Sleep -Seconds $delay
        }
    } else {
        & $venvPython @uvicornArgs
        exit $LASTEXITCODE
    }
} finally {
    if ($null -ne $browserLauncherJob) {
        Stop-Job -Job $browserLauncherJob -ErrorAction SilentlyContinue
        Remove-Job -Job $browserLauncherJob -Force -ErrorAction SilentlyContinue
    }
}
