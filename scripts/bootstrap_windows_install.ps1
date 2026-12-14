<#
.SYNOPSIS
Idempotent first-run & repair bootstrapper for the OMNI-VOICE Windows Setup installer.

.DESCRIPTION
Ensures uv, Python 3.12, locked .venv dependencies, ONNX voice models, and initial .env
configuration exist inside the OMNI-VOICE application directory, verifies OMNI-VOICE.exe,
and launches OMNI-VOICE without modifying existing user .env secrets or data.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$UvExecutable = "",
    [string]$UvZipUrl = "https://github.com/astral-sh/uv/releases/latest/download/uv-x86_64-pc-windows-msvc.zip",
    [switch]$SkipModels,
    [switch]$SkipCertTrust,
    [switch]$NoLaunch,
    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..") -ErrorAction Stop).Path
}
else {
    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot -ErrorAction Stop).Path
}

$logsDir = Join-Path $RepoRoot "logs"
if (-not (Test-Path -LiteralPath $logsDir -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $logsDir -Force -ErrorAction Stop
}
$bootstrapLog = Join-Path $logsDir "installer_bootstrap.log"

function Write-BootstrapLog {
    param([Parameter(Mandatory = $true)][string]$Message)
    $stamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$stamp] $Message"
    Write-Host $line
    Add-Content -LiteralPath $bootstrapLog -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
}

function Refresh-SessionPath {
    $segments = @(
        ($env:PATH -split ";"),
        ([System.Environment]::GetEnvironmentVariable("Path", "Machine") -split ";"),
        ([System.Environment]::GetEnvironmentVariable("Path", "User") -split ";"),
        @(
            (Join-Path $env:USERPROFILE ".local\bin"),
            (Join-Path $env:LOCALAPPDATA "Programs\uv"),
            (Join-Path $env:USERPROFILE ".cargo\bin")
        )
    ) | ForEach-Object { $_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $seen = New-Object "System.Collections.Generic.HashSet[string]" ([System.StringComparer]::OrdinalIgnoreCase)
    $merged = New-Object System.Collections.Generic.List[string]
    foreach ($seg in $segments) {
        $norm = $seg.Trim().TrimEnd('\')
        if ($seen.Add($norm)) { $merged.Add($seg.Trim()) }
    }
    $env:PATH = $merged -join ";"
}

function Test-AllowedUvDownloadUrl {
    param([Parameter(Mandatory = $true)][string]$Url)
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }
    if ($uri.Scheme -cne "https") { return $false }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { return $false }
    $hostLower = $uri.Host.ToLowerInvariant().TrimEnd('.')
    if ($hostLower -eq "github.com" -or $hostLower -eq "objects.githubusercontent.com" -or $hostLower -eq "release-assets.githubusercontent.com") {
        return $true
    }
    return $hostLower.EndsWith(".githubusercontent.com")
}

function Resolve-UvExecutable {
    param([string]$ExplicitPath = "")
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "Explicit -UvExecutable path not found: '$ExplicitPath'"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath -ErrorAction Stop).Path
    }
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        return $cmd.Source
    }
    $candidates = @(
        (Join-Path $env:USERPROFILE ".local\bin\uv.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\uv\uv.exe"),
        (Join-Path $env:USERPROFILE ".cargo\bin\uv.exe"),
        (Join-Path $RepoRoot "tools\uv\uv.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return ""
}

function Install-UvSafely {
    param([Parameter(Mandatory = $true)][string]$ZipUrl)
    if (-not (Test-AllowedUvDownloadUrl -Url $ZipUrl)) {
        throw "Blocked untrusted uv download URL '$ZipUrl'. Only official HTTPS GitHub release URLs are allowed."
    }

    $wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
    if ($null -ne $wingetCmd) {
        Write-BootstrapLog "[1/6] Installing uv package manager via winget (astral-sh.uv)..."
        $prevErrPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $wingetCmd.Source install --id astral-sh.uv -e --source winget --accept-package-agreements --accept-source-agreements --silent
        } catch {
            Write-BootstrapLog "winget install returned a non-fatal warning; checking PATH and official ZIP fallback..."
        } finally {
            $ErrorActionPreference = $prevErrPref
        }
        Refresh-SessionPath
        $found = Resolve-UvExecutable
        if (-not [string]::IsNullOrWhiteSpace($found)) {
            return $found
        }
    }

    Write-BootstrapLog "[1/6] Downloading official uv release archive over HTTPS..."
    $secProto = [Net.SecurityProtocolType]::Tls12
    if ([enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
        $secProto = $secProto -bor [Net.SecurityProtocolType]::Tls13
    }
    [Net.ServicePointManager]::SecurityProtocol = $secProto
    $installDir = Join-Path $env:USERPROFILE ".local\bin"
    if (-not (Test-Path -LiteralPath $installDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $installDir -Force -ErrorAction Stop
    }

    $shaUrl = "$ZipUrl.sha256"
    if (-not (Test-AllowedUvDownloadUrl -Url $shaUrl)) {
        throw "Blocked untrusted uv checksum URL '$shaUrl'."
    }
    $tmpTag = [Guid]::NewGuid().ToString("N")
    $tmpZip = Join-Path $env:TEMP ("omni-uv-" + $tmpTag + ".zip")
    $tmpSha = Join-Path $env:TEMP ("omni-uv-" + $tmpTag + ".sha256")
    $tmpDir = Join-Path $env:TEMP ("omni-uv-" + $tmpTag)
    try {
        Invoke-WebRequest -Uri $ZipUrl -OutFile $tmpZip -MaximumRedirection 5 -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        Invoke-WebRequest -Uri $shaUrl -OutFile $tmpSha -MaximumRedirection 5 -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        $shaContent = [System.IO.File]::ReadAllText($tmpSha).Trim()
        if ($shaContent -notmatch '^([a-fA-F0-9]{64})(?:\s|$)') {
            throw "Official uv SHA-256 manifest '$shaUrl' had unexpected format."
        }
        $expectedSha = $Matches[1].ToLowerInvariant()
        $actualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmpZip -ErrorAction Stop).Hash.ToLowerInvariant()
        if ($actualSha -cne $expectedSha) {
            throw "SHA-256 verification failed for downloaded uv archive (expected $expectedSha, got $actualSha)."
        }
        Write-BootstrapLog "[1/6] Verified uv archive SHA-256 ($expectedSha)."
        Expand-Archive -LiteralPath $tmpZip -DestinationPath $tmpDir -Force -ErrorAction Stop
        $uvBin = Get-ChildItem -Path $tmpDir -Filter "uv.exe" -Recurse -File -ErrorAction Stop | Select-Object -First 1
        if ($null -eq $uvBin) {
            throw "Downloaded archive did not contain uv.exe."
        }
        $targetUv = Join-Path $installDir "uv.exe"
        Copy-Item -LiteralPath $uvBin.FullName -Destination $targetUv -Force -ErrorAction Stop
        $uvxBin = Get-ChildItem -Path $tmpDir -Filter "uvx.exe" -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $uvxBin) {
            Copy-Item -LiteralPath $uvxBin.FullName -Destination (Join-Path $installDir "uvx.exe") -Force -ErrorAction SilentlyContinue
        }

        $userPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
        if ([string]::IsNullOrWhiteSpace($userPath)) {
            [System.Environment]::SetEnvironmentVariable("Path", $installDir, "User")
        } else {
            $parts = @($userPath -split ";" | ForEach-Object { $_.Trim().TrimEnd('\') })
            if ($parts -notcontains $installDir.TrimEnd('\')) {
                [System.Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(';') + ";" + $installDir), "User")
            }
        }
        Refresh-SessionPath
        return $targetUv
    } finally {
        if (Test-Path -LiteralPath $tmpZip) { Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $tmpSha) { Remove-Item -LiteralPath $tmpSha -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

try {
    Set-Location -LiteralPath $RepoRoot
    Write-BootstrapLog "Starting OMNI-VOICE Windows environment setup in '$RepoRoot'"

    if (-not (Test-AllowedUvDownloadUrl -Url $UvZipUrl)) {
        throw "Blocked untrusted uv download URL '$UvZipUrl'."
    }

    Refresh-SessionPath
    $uvExe = Resolve-UvExecutable -ExplicitPath $UvExecutable
    if ([string]::IsNullOrWhiteSpace($uvExe)) {
        $uvExe = Install-UvSafely -ZipUrl $UvZipUrl
    }
    Write-BootstrapLog "[1/6] Using uv at: $uvExe"

    Write-BootstrapLog "[2/6] Ensuring CPython 3.12 toolchain is installed..."
    & $uvExe python install 3.12
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install CPython 3.12 via uv (exit code $LASTEXITCODE)."
    }

    Write-BootstrapLog "[3/6] Installing locked OMNI-VOICE dependencies (.venv)..."
    & $uvExe sync --locked --no-dev --extra offline-voice --python 3.12
    if ($LASTEXITCODE -ne 0) {
        throw "'uv sync --locked --no-dev --extra offline-voice --python 3.12' failed with exit code $LASTEXITCODE."
    }

    $venvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
        throw "Expected virtual environment Python missing at '$venvPython'."
    }

    if (-not $SkipModels) {
        $setupModelsScript = Join-Path $RepoRoot "scripts\setup_models.py"
        Write-BootstrapLog "[4/6] Downloading Silero VAD, openWakeWord, and Piper TTS ONNX models..."
        & $venvPython $setupModelsScript
        if ($LASTEXITCODE -ne 0) {
            Write-BootstrapLog "Optional Piper TTS download returned non-zero; retrying required core ONNX models (--skip-piper)..."
            & $venvPython $setupModelsScript --skip-piper
            if ($LASTEXITCODE -ne 0) {
                throw "Core ONNX model bootstrap failed (exit code $LASTEXITCODE). Re-run '$venvPython scripts\setup_models.py' when online."
            }
        }
    } else {
        Write-BootstrapLog "[4/6] Skipped ONNX model downloads (-SkipModels)."
    }

    $envPath = Join-Path $RepoRoot ".env"
    $envExamplePath = Join-Path $RepoRoot ".env.example"
    if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
        if (Test-Path -LiteralPath $envExamplePath -PathType Leaf) {
            Copy-Item -LiteralPath $envExamplePath -Destination $envPath -Force -ErrorAction Stop
            Write-BootstrapLog "[5/6] Created default '.env' from '.env.example'."
        } else {
            Write-BootstrapLog "[5/6] '.env.example' not found; skipping '.env' creation."
        }
    } else {
        Write-BootstrapLog "[5/6] Preserving existing '.env' configuration."
    }

    $launchExtraArgs = @()
    $certsDir = Join-Path $RepoRoot "certs"
    $caCertPath = Join-Path $certsDir "ca.crt"
    $serverCertPath = Join-Path $certsDir "server.crt"
    $genCertsScript = Join-Path $RepoRoot "scripts\generate_dev_certs.py"
    if ((-not (Test-Path -LiteralPath $caCertPath -PathType Leaf) -or -not (Test-Path -LiteralPath $serverCertPath -PathType Leaf)) -and (Test-Path -LiteralPath $genCertsScript -PathType Leaf)) {
        Write-BootstrapLog "[5/6] Generating local TLS certificates for secure browser & Android access..."
        & $venvPython $genCertsScript --out-dir $certsDir | Out-Null
    }
    if (-not $SkipCertTrust -and -not $NonInteractive -and (Test-Path -LiteralPath $caCertPath -PathType Leaf)) {
        $certutilCmd = Get-Command certutil.exe -ErrorAction SilentlyContinue
        if ($null -ne $certutilCmd) {
            Write-BootstrapLog "Trusting OMNI-VOICE local CA certificate for browser padlock (click Yes if Windows prompts)..."
            $prevErrPrefCert = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & $certutilCmd.Source -user -addstore Root $caCertPath
                $certRc = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevErrPrefCert
            }
            if ($certRc -ne 0) {
                Write-BootstrapLog "Skipped local CA trust prompt; switching default launch to browser-friendly HTTP (--loopback-only --no-tls)."
                $launchExtraArgs = @("--loopback-only", "--no-tls")
            }
        }
    }

    $launcherExe = Join-Path $RepoRoot "OMNI-VOICE.exe"
    if (Test-Path -LiteralPath $launcherExe -PathType Leaf) {
        Write-BootstrapLog "[6/6] Verifying OMNI-VOICE.exe launcher..."
        & $launcherExe --check
        if ($LASTEXITCODE -ne 0) {
            throw "OMNI-VOICE.exe --check failed with exit code $LASTEXITCODE."
        }
        if (-not $NoLaunch) {
            Write-BootstrapLog "Launching OMNI-VOICE System Tray & Setup Wizard..."
            if ($launchExtraArgs.Count -gt 0) {
                Start-Process -FilePath $launcherExe -ArgumentList $launchExtraArgs -WorkingDirectory $RepoRoot -ErrorAction Stop
            } else {
                Start-Process -FilePath $launcherExe -WorkingDirectory $RepoRoot -ErrorAction Stop
            }
        }
    } elseif (-not $NoLaunch) {
        Write-BootstrapLog "[6/6] OMNI-VOICE.exe not present; starting Core Hub via start_omni_voice.ps1 -Tray..."
        Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoRoot "start_omni_voice.ps1"), "-Tray") -WorkingDirectory $RepoRoot -ErrorAction Stop
    }

    Write-BootstrapLog "OMNI-VOICE setup completed cleanly."
    exit 0
}
catch {
    $errMsg = $_.Exception.Message
    Write-BootstrapLog "ERROR: $errMsg"
    Write-Host ""
    Write-Host "Setup hit an error. Full log saved at: $bootstrapLog" -ForegroundColor Red
    if (-not $NonInteractive) {
        try {
            $null = Read-Host "Press Enter to close"
        } catch {
            # Non-interactive host without console input
        }
    }
    exit 1
}
