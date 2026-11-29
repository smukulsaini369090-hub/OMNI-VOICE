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
    [switch]$Background
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

# Refresh PATH so winget tools (ollama, gitleaks, trivy) resolve cleanly
$env:PATH = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
    [System.Environment]::GetEnvironmentVariable("Path", "User")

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

# Enable full live interactive voice experience for desktop runs
$env:OMNI_AUTO_REGISTER_HOST_SPOKE = "true"
if (-not $NoAudio -and -not $SmokeOnly) {
    $env:OMNI_ENABLE_DESKTOP_AUDIO = "true"
    $env:OMNI_AUTO_CONNECT_LIVE = "true"
    $env:OMNI_ENABLE_BACKGROUND_TRIAGE = "true"
    $env:OMNI_ENABLE_HOTKEYS = "true"
    if (-not $env:OMNI_LISTENING_MODE) {
        $env:OMNI_LISTENING_MODE = "direct_talk"
    }
    if (-not $env:OMNI_AUDIO_PROFILE) {
        $env:OMNI_AUDIO_PROFILE = "laptop_echo_safe"
    }
}

# Start local Ollama daemon if installed and not already listening
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
if ($null -ne $ollamaCmd) {
    try {
        $null = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2 -ErrorAction Stop
    } catch {
        Write-Host "Starting local Ollama daemon..."
        Start-Process -FilePath $ollamaCmd.Source -ArgumentList "serve" -WindowStyle Hidden -ErrorAction Stop
        Start-Sleep -Seconds 2
    }
}

$venvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    throw "Virtual environment missing at $venvPython. Run 'uv sync --all-groups' first."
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

$uvicornArgs = @(
    "-m", "uvicorn",
    "core_hub.app:create_app",
    "--factory",
    "--host", $BindHost,
    "--port", "$Port"
)
$envFile = Join-Path $RepoRoot ".env"
if (Test-Path -LiteralPath $envFile) {
    $uvicornArgs += @("--env-file", $envFile)
}

# Use dev TLS 1.3 certs when -EnableTls is passed OR when binding non-loopback for Android pairing;
# keep local 127.0.0.1 loopback seamless over HTTP so browser UI has zero self-signed CA friction.
$isLoopbackHost = ($BindHost -in @("127.0.0.1", "localhost", "::1"))
$certPath = Join-Path $RepoRoot "certs/server.crt"
$keyPath = Join-Path $RepoRoot "certs/server.key"
$useTls = ($EnableTls -or -not $isLoopbackHost) -and (Test-Path -LiteralPath $certPath) -and (Test-Path -LiteralPath $keyPath)

$consoleUrl = if ($useTls) {
    $uvicornArgs += @("--ssl-certfile", $certPath, "--ssl-keyfile", $keyPath)
    "https://${BindHost}:${Port}/"
} else {
    "http://${BindHost}:${Port}/"
}

if ($Tray) {
    $venvPythonw = Join-Path $RepoRoot ".venv\Scripts\pythonw.exe"
    $trayPy = if (Test-Path -LiteralPath $venvPythonw) { $venvPythonw } else { $venvPython }
    $trayArgs = @(
        (Join-Path $RepoRoot "scripts/tray_app.py"),
        "--launch-hub",
        "--bind-host", $BindHost,
        "--port", "$Port"
    )
    if ($NoAudio) { $trayArgs += "--no-audio" }
    if ($useTls) { $trayArgs += "--enable-tls" }
    Write-Host "Starting OMNI-VOICE in Windows System Tray mode ($consoleUrl)..."
    Start-Process -FilePath $trayPy -ArgumentList $trayArgs -WorkingDirectory $RepoRoot -WindowStyle Hidden -ErrorAction Stop
    exit 0
}

if ($Background) {
    Write-Host "Starting OMNI-VOICE Core Hub cleanly in background at $consoleUrl..."
    Start-Process -FilePath $venvPython -ArgumentList $uvicornArgs -WorkingDirectory $RepoRoot -WindowStyle Hidden -ErrorAction Stop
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
    & $venvPython @uvicornArgs
    exit $LASTEXITCODE
} finally {
    if ($null -ne $browserLauncherJob) {
        Stop-Job -Job $browserLauncherJob -ErrorAction SilentlyContinue
        Remove-Job -Job $browserLauncherJob -Force -ErrorAction SilentlyContinue
    }
}
