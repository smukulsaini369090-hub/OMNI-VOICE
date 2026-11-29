[CmdletBinding()]
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8765,
    [switch]$SkipHealthCheck,
    [switch]$SmokeOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

# Refresh PATH so newly installed winget tools (ollama, gitleaks, trivy) resolve cleanly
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

$certPath = Join-Path $RepoRoot "certs/server.crt"
$keyPath = Join-Path $RepoRoot "certs/server.key"
if ((Test-Path -LiteralPath $certPath) -and (Test-Path -LiteralPath $keyPath)) {
    $uvicornArgs += @("--ssl-certfile", $certPath, "--ssl-keyfile", $keyPath)
    Write-Host "Starting OMNI-VOICE Core Hub (TLS 1.3 enabled) at https://${BindHost}:${Port}"
} else {
    Write-Host "Starting OMNI-VOICE Core Hub (local loopback HTTP) at http://${BindHost}:${Port}"
}

& $venvPython @uvicornArgs
exit $LASTEXITCODE
