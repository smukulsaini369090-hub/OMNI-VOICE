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
    $RepoRoot = $RepoRoot.Trim().Trim('"')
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
    $fallbackDirs = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $fallbackDirs.Add((Join-Path $env:USERPROFILE ".local\bin"))
        $fallbackDirs.Add((Join-Path $env:USERPROFILE ".cargo\bin"))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $fallbackDirs.Add((Join-Path $env:LOCALAPPDATA "Programs\uv"))
        $fallbackDirs.Add((Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links"))
    }

    $segments = @(
        ($env:PATH -split ";"),
        ([System.Environment]::GetEnvironmentVariable("Path", "Machine") -split ";"),
        ([System.Environment]::GetEnvironmentVariable("Path", "User") -split ";"),
        $fallbackDirs.ToArray()
    ) | ForEach-Object { $_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $seen = New-Object "System.Collections.Generic.HashSet[string]" ([System.StringComparer]::OrdinalIgnoreCase)
    $merged = New-Object System.Collections.Generic.List[string]
    foreach ($seg in $segments) {
        $expanded = [System.Environment]::ExpandEnvironmentVariables($seg.Trim())
        $norm = $expanded.Trim().TrimEnd('\')
        if (-not [string]::IsNullOrWhiteSpace($norm) -and $seen.Add($norm)) {
            $merged.Add($expanded.Trim())
        }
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
        $cleanExplicit = $ExplicitPath.Trim().Trim('"')
        if (-not (Test-Path -LiteralPath $cleanExplicit -PathType Leaf)) {
            throw "Explicit -UvExecutable path not found: '$ExplicitPath'"
        }
        return [string](Resolve-Path -LiteralPath $cleanExplicit -ErrorAction Stop).Path
    }
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source) -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        return [string]$cmd.Source
    }
    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $candidates.Add((Join-Path $env:USERPROFILE ".local\bin\uv.exe"))
        $candidates.Add((Join-Path $env:USERPROFILE ".cargo\bin\uv.exe"))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\uv.exe"))
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\uv\uv.exe"))
        $wingetPackagesRoot = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"
        if (Test-Path -LiteralPath $wingetPackagesRoot -PathType Container) {
            $wingetPkgDirs = @(Get-ChildItem -LiteralPath $wingetPackagesRoot -Directory -Filter "astral-sh.uv*" -ErrorAction SilentlyContinue)
            foreach ($pkgDir in $wingetPkgDirs) {
                $directUv = Join-Path $pkgDir.FullName "uv.exe"
                if (Test-Path -LiteralPath $directUv -PathType Leaf) {
                    $candidates.Add($directUv)
                } else {
                    $nestedUv = Get-ChildItem -LiteralPath $pkgDir.FullName -Filter "uv.exe" -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($null -ne $nestedUv) {
                        $candidates.Add($nestedUv.FullName)
                    }
                }
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
        $candidates.Add((Join-Path $RepoRoot "tools\uv\uv.exe"))
    }
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return [string]$candidate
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
            # Capture native winget output completely so progress lines never leak into Install-UvSafely's return pipeline.
            $wingetOutput = @(& $wingetCmd.Source install --id astral-sh.uv -e --source winget --accept-package-agreements --accept-source-agreements --silent 2>&1)
            foreach ($entry in $wingetOutput) {
                $line = if ($entry -is [System.Management.Automation.ErrorRecord]) {
                    $entry.ToString()
                } else {
                    [string]$entry
                }
                if (-not [string]::IsNullOrWhiteSpace($line)) {
                    Write-BootstrapLog ("  winget: " + $line.Trim())
                }
            }
        } catch {
            Write-BootstrapLog "winget install returned a non-fatal warning; checking PATH and official ZIP fallback..."
        } finally {
            $ErrorActionPreference = $prevErrPref
        }
        Refresh-SessionPath
        $found = [string](Resolve-UvExecutable)
        if (-not [string]::IsNullOrWhiteSpace($found) -and (Test-Path -LiteralPath $found -PathType Leaf)) {
            return [string]$found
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
        $null = Invoke-WebRequest -Uri $ZipUrl -OutFile $tmpZip -MaximumRedirection 5 -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        $null = Invoke-WebRequest -Uri $shaUrl -OutFile $tmpSha -MaximumRedirection 5 -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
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
        $null = Expand-Archive -LiteralPath $tmpZip -DestinationPath $tmpDir -Force -ErrorAction Stop
        $uvBin = Get-ChildItem -Path $tmpDir -Filter "uv.exe" -Recurse -File -ErrorAction Stop | Select-Object -First 1
        if ($null -eq $uvBin) {
            throw "Downloaded archive did not contain uv.exe."
        }
        $targetUv = Join-Path $installDir "uv.exe"
        $null = Copy-Item -LiteralPath $uvBin.FullName -Destination $targetUv -Force -ErrorAction Stop
        $uvxBin = Get-ChildItem -Path $tmpDir -Filter "uvx.exe" -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $uvxBin) {
            $null = Copy-Item -LiteralPath $uvxBin.FullName -Destination (Join-Path $installDir "uvx.exe") -Force -ErrorAction SilentlyContinue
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
        return [string]$targetUv
    } finally {
        if (Test-Path -LiteralPath $tmpZip) { $null = Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $tmpSha) { $null = Remove-Item -LiteralPath $tmpSha -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $tmpDir) { $null = Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Get-DriveFormatSafe {
    param([Parameter(Mandatory = $true)][string]$PathToCheck)
    try {
        $root = [System.IO.Path]::GetPathRoot($PathToCheck)
        if ([string]::IsNullOrWhiteSpace($root)) { return "" }
        $drive = New-Object System.IO.DriveInfo($root)
        return [string]$drive.DriveFormat
    } catch {
        return ""
    }
}

function Test-VenvPythonHealthy {
    param([Parameter(Mandatory = $true)][string]$VenvPythonPath)
    if (-not (Test-Path -LiteralPath $VenvPythonPath -PathType Leaf)) {
        return $false
    }
    $venvRoot = Split-Path -Path (Split-Path -Path $VenvPythonPath -Parent) -Parent
    $pyvenvCfg = Join-Path $venvRoot "pyvenv.cfg"
    if (Test-Path -LiteralPath $pyvenvCfg -PathType Leaf) {
        $homeLine = Get-Content -LiteralPath $pyvenvCfg -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*home\s*=\s*(.+)$' } | Select-Object -First 1
        if ($homeLine -and $homeLine -match '^\s*home\s*=\s*(.+)$') {
            $homeDir = $Matches[1].Trim()
            if (-not [string]::IsNullOrWhiteSpace($homeDir) -and -not (Test-Path -LiteralPath $homeDir -PathType Container)) {
                return $false
            }
        }
    }
    $prevErrPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $global:LASTEXITCODE = 0
    try {
        $null = & $VenvPythonPath -c "import sys; assert sys.version_info >= (3, 11)" 2>&1
        return ($global:LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prevErrPref
    }
}

function Resolve-ExistingSystemPython {
    param([Parameter(Mandatory = $true)][string]$UvExePath)
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($spec in @("3.12", "3.13", "3.11")) {
        $prevErrPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $global:LASTEXITCODE = 0
        try {
            $foundLines = @(& $UvExePath python find $spec --no-managed-python 2>$null)
            if ($global:LASTEXITCODE -eq 0) {
                foreach ($fl in $foundLines) {
                    $clean = ([string]$fl).Trim()
                    if (-not [string]::IsNullOrWhiteSpace($clean) -and (Test-Path -LiteralPath $clean -PathType Leaf)) {
                        $candidates.Add($clean)
                    }
                }
            }
        } catch {
            # Continue checking other fallbacks
        } finally {
            $ErrorActionPreference = $prevErrPref
        }
    }
    $pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($null -ne $pyLauncher) {
        foreach ($verFlag in @("-3.12", "-3.13", "-3.11")) {
            $prevErrPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $global:LASTEXITCODE = 0
            try {
                $pyOut = @(& $pyLauncher.Source $verFlag -c "import sys; print(sys.executable)" 2>$null)
                if ($global:LASTEXITCODE -eq 0) {
                    $pyPath = ([string]($pyOut | Select-Object -Last 1)).Trim()
                    if (-not [string]::IsNullOrWhiteSpace($pyPath) -and (Test-Path -LiteralPath $pyPath -PathType Leaf)) {
                        $candidates.Add($pyPath)
                    }
                }
            } catch {
                # Continue checking other fallbacks
            } finally {
                $ErrorActionPreference = $prevErrPref
            }
        }
    }
    foreach ($candidate in $candidates) {
        $prevErrPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $global:LASTEXITCODE = 0
        try {
            $null = & $candidate -c "import sys; assert (3, 11) <= sys.version_info[:2] < (3, 14)" 2>$null
            if ($global:LASTEXITCODE -eq 0) {
                return [string]$candidate
            }
        } catch {
            # Try next candidate
        } finally {
            $ErrorActionPreference = $prevErrPref
        }
    }
    return ""
}

function Invoke-CheckedNative {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$FailureMessage,
        [switch]$Quiet,
        [switch]$NoCapture
    )
    $prevErrPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $global:LASTEXITCODE = 0
    $capturedLines = New-Object System.Collections.Generic.List[string]
    try {
        if ($NoCapture) {
            if ($Quiet) {
                & $FilePath @Arguments | Out-Null
            } else {
                & $FilePath @Arguments
            }
        } else {
            $rawOutput = @(& $FilePath @Arguments 2>&1)
            foreach ($entry in $rawOutput) {
                $line = if ($entry -is [System.Management.Automation.ErrorRecord]) {
                    $entry.ToString()
                } else {
                    [string]$entry
                }
                if (-not [string]::IsNullOrWhiteSpace($line)) {
                    $capturedLines.Add($line.TrimEnd())
                    if (-not $Quiet) {
                        Write-Host $line
                    }
                }
            }
        }
        $rc = $global:LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevErrPref
    }
    if ($rc -ne 0) {
        if ($capturedLines.Count -gt 0) {
            Write-BootstrapLog "Native output from '$FilePath' (exit code $rc):"
            foreach ($capLine in $capturedLines) {
                Write-BootstrapLog ("  " + $capLine)
            }
        }
        throw "$FailureMessage (exit code $rc)."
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
    if ($uvExe -is [System.Array]) {
        $uvExe = [string]($uvExe | Select-Object -Last 1)
    }
    $uvExe = ([string]$uvExe).Trim()
    if ([string]::IsNullOrWhiteSpace($uvExe) -or -not (Test-Path -LiteralPath $uvExe -PathType Leaf)) {
        throw "Unable to locate a valid 'uv.exe' executable (resolved: '$uvExe')."
    }
    Write-BootstrapLog "[1/6] Using uv at: $uvExe"

    $env:NO_COLOR = "1"
    $repoFormat = Get-DriveFormatSafe -PathToCheck $RepoRoot
    if ([string]::IsNullOrWhiteSpace($env:UV_LINK_MODE)) {
        if (-not [string]::IsNullOrWhiteSpace($repoFormat) -and -not [string]::Equals($repoFormat, "NTFS", [System.StringComparison]::OrdinalIgnoreCase)) {
            $env:UV_LINK_MODE = "copy"
            Write-BootstrapLog "[1/6] Non-NTFS drive detected ($repoFormat); using UV_LINK_MODE=copy."
        } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $repoDrive = [System.IO.Path]::GetPathRoot($RepoRoot)
            $cacheDrive = [System.IO.Path]::GetPathRoot($env:LOCALAPPDATA)
            if ($repoDrive -and $cacheDrive -and -not [string]::Equals($repoDrive, $cacheDrive, [System.StringComparison]::OrdinalIgnoreCase)) {
                $env:UV_LINK_MODE = "copy"
            }
        }
    }

    $targetPython = "3.12"
    Write-BootstrapLog "[2/6] Ensuring CPython 3.12 toolchain is installed..."
    try {
        Invoke-CheckedNative -FilePath $uvExe -Arguments @("python", "install", "3.12") -FailureMessage "Failed to install CPython 3.12 via uv"
    } catch {
        Write-BootstrapLog "Standard 'uv python install 3.12' failed ($($_.Exception.Message)). Retrying in an isolated local directory..."
        $fallbackPyDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            Join-Path $env:LOCALAPPDATA "OMNI-VOICE\uv-python"
        } else {
            Join-Path $RepoRoot "tools\uv-python"
        }
        $fallbackCacheDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            Join-Path $env:LOCALAPPDATA "OMNI-VOICE\uv-cache"
        } else {
            Join-Path $RepoRoot "tools\uv-cache"
        }
        if (-not (Test-Path -LiteralPath $fallbackPyDir -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $fallbackPyDir -Force -ErrorAction Stop
        }
        if (-not (Test-Path -LiteralPath $fallbackCacheDir -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $fallbackCacheDir -Force -ErrorAction Stop
        }
        $env:UV_PYTHON_INSTALL_DIR = $fallbackPyDir
        $env:UV_CACHE_DIR = $fallbackCacheDir
        $env:UV_SYSTEM_CERTS = "true"
        $env:UV_NATIVE_TLS = "true"
        $env:UV_LINK_MODE = "copy"
        try {
            Invoke-CheckedNative -FilePath $uvExe -Arguments @("python", "install", "3.12", "--install-dir", $fallbackPyDir, "--no-bin", "--no-registry", "--reinstall") -FailureMessage "Isolated uv CPython 3.12 install failed"
        } catch {
            Write-BootstrapLog "Isolated CPython 3.12 install also failed ($($_.Exception.Message)). Checking for an existing system Python 3.12/3.13/3.11..."
            $sysPy = Resolve-ExistingSystemPython -UvExePath $uvExe
            if ([string]::IsNullOrWhiteSpace($sysPy)) {
                throw "Failed to install CPython 3.12 via uv and no compatible system Python 3.11-3.13 was found. Inspect '$bootstrapLog' for native uv diagnostics."
            }
            $targetPython = $sysPy
            Write-BootstrapLog "[2/6] Using existing system Python 3.12+ fallback: $targetPython"
        }
    }

    $venvDir = Join-Path $RepoRoot ".venv"
    $venvPython = Join-Path $venvDir "Scripts\python.exe"
    if ((Test-Path -LiteralPath $venvDir -PathType Container) -and -not (Test-VenvPythonHealthy -VenvPythonPath $venvPython)) {
        Write-BootstrapLog "[3/6] Detected stale or cross-PC '.venv'; recreating cleanly (preserving .env, data, and models)..."
        Remove-Item -LiteralPath $venvDir -Recurse -Force -ErrorAction Stop
    }

    Write-BootstrapLog "[3/6] Installing locked OMNI-VOICE dependencies (.venv)..."
    try {
        Invoke-CheckedNative -FilePath $uvExe -Arguments @("sync", "--locked", "--no-dev", "--extra", "offline-voice", "--python", $targetPython) -FailureMessage "'uv sync --locked --no-dev --extra offline-voice --python $targetPython' failed"
    } catch {
        Write-BootstrapLog "Initial 'uv sync --extra offline-voice' failed ($($_.Exception.Message)). Retrying with system TLS certs and copy mode..."
        $env:UV_SYSTEM_CERTS = "true"
        $env:UV_NATIVE_TLS = "true"
        $env:UV_LINK_MODE = "copy"
        try {
            Invoke-CheckedNative -FilePath $uvExe -Arguments @("sync", "--locked", "--no-dev", "--extra", "offline-voice", "--python", $targetPython) -FailureMessage "'uv sync --extra offline-voice' retry failed"
        } catch {
            Write-BootstrapLog "WARNING: Optional offline-voice wheels could not be installed ($($_.Exception.Message)); falling back to core dependencies so OMNI-VOICE launches cleanly."
            Invoke-CheckedNative -FilePath $uvExe -Arguments @("sync", "--locked", "--no-dev", "--python", $targetPython) -FailureMessage "'uv sync --locked --no-dev --python $targetPython' failed"
        }
    }

    if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
        throw "Expected virtual environment Python missing at '$venvPython'."
    }

    if (-not $SkipModels) {
        $setupModelsScript = Join-Path $RepoRoot "scripts\setup_models.py"
        Write-BootstrapLog "[4/6] Downloading Silero VAD, openWakeWord, and Piper TTS ONNX models..."
        try {
            Invoke-CheckedNative -FilePath $venvPython -Arguments @($setupModelsScript) -FailureMessage "Optional Piper TTS download returned non-zero"
        } catch {
            Write-BootstrapLog "Optional Piper TTS download returned non-zero; retrying required core ONNX models (--skip-piper)..."
            Invoke-CheckedNative -FilePath $venvPython -Arguments @($setupModelsScript, "--skip-piper") -FailureMessage "Core ONNX model bootstrap failed. Re-run '$venvPython scripts\setup_models.py' when online"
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

    $dataDir = Join-Path $RepoRoot "data"
    if (-not (Test-Path -LiteralPath $dataDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $dataDir -Force -ErrorAction Stop
    }

    $launchExtraArgs = @()
    $certsDir = Join-Path $RepoRoot "certs"
    $caCertPath = Join-Path $certsDir "ca.crt"
    $serverCertPath = Join-Path $certsDir "server.crt"
    $genCertsScript = Join-Path $RepoRoot "scripts\generate_dev_certs.py"
    if ((-not (Test-Path -LiteralPath $caCertPath -PathType Leaf) -or -not (Test-Path -LiteralPath $serverCertPath -PathType Leaf)) -and (Test-Path -LiteralPath $genCertsScript -PathType Leaf)) {
        Write-BootstrapLog "[5/6] Generating local TLS certificates for secure browser & Android access..."
        try {
            Invoke-CheckedNative -FilePath $venvPython -Arguments @($genCertsScript, "--out-dir", $certsDir) -FailureMessage "Local TLS certificate generation failed" -Quiet
        } catch {
            Write-BootstrapLog "WARNING: $($_.Exception.Message); using loopback HTTP fallback."
            $launchExtraArgs = @("--loopback-only", "--no-tls")
        }
    }
    if (-not $SkipCertTrust -and -not $NonInteractive -and (Test-Path -LiteralPath $caCertPath -PathType Leaf)) {
        $certutilCmd = Get-Command certutil.exe -ErrorAction SilentlyContinue
        if ($null -ne $certutilCmd) {
            Write-BootstrapLog "Trusting OMNI-VOICE local CA certificate for browser padlock (click Yes if Windows prompts)..."
            try {
                Invoke-CheckedNative -FilePath $certutilCmd.Source -Arguments @("-user", "-addstore", "Root", $caCertPath) -FailureMessage "Local CA trust declined" -NoCapture
            } catch {
                Write-BootstrapLog "Skipped local CA trust prompt; switching default launch to browser-friendly HTTP (--loopback-only --no-tls)."
                $launchExtraArgs = @("--loopback-only", "--no-tls")
            }
        }
    }

    $launcherExe = Join-Path $RepoRoot "OMNI-VOICE.exe"
    if (Test-Path -LiteralPath $launcherExe -PathType Leaf) {
        Write-BootstrapLog "[6/6] Verifying OMNI-VOICE.exe launcher..."
        $checkProc = Start-Process -FilePath $launcherExe -ArgumentList "--check" -WorkingDirectory $RepoRoot -Wait -PassThru -ErrorAction Stop
        if ($checkProc.ExitCode -ne 0) {
            throw "OMNI-VOICE.exe --check failed (exit code $($checkProc.ExitCode))."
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
