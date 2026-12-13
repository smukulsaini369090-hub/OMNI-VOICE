---
name: win32-ps51-ship-gate
description: >-
  Windows PowerShell 5.1 execution safety, rtk token-lean verification, local AppSec scanning (semgrep, gitleaks, trivy, bandit), and optional adb Android smoke gates.
  Trigger when debugging build/CLI failures on Windows, preparing commits/releases, running security scans, or verifying Android APK/adb runs.
  Do NOT load for early UI brainstorming, shader math, or greenfield spec interviews.
---

# Windows PS 5.1, AppSec & Pre-Commit Ship Gate

## 1. Platform-Specific Engineering Rules
- **Portable Paths:** Use `pathlib.Path` (Python) and `path.join` (Node) — never hardcode `/` vs `\` concatenations or POSIX-only commands (`rm -rf`, `grep`, `head`, `tail`, `chmod`) in scripts meant for Windows.
- **PowerShell 5.1 Safe Chaining:** Use `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }` instead of `&&`. Quote paths with spaces cleanly and avoid UTF-8 BOM when generating JSON/config/code files.
- **Zero-Cost Local AppSec Stack:** Run local scanners (`gitleaks`, `semgrep`, `bandit`, `trivy`) before commit/release—never upload proprietary code to paid SaaS scanners.
- **Android (`adb`) Add-On Gate:** When working inside Android/Kotlin workspaces, verify single-device targeting (`adb -s <serial>`), check `logcat -d -s AndroidRuntime:E`, and enforce `16 KB` page alignment in NDK/CMake builds.

## 2. Anti-Pattern & Bug-Prevention Checklist
- [ ] **No Suppressed Checks:** Never insert `@ts-ignore`, `# noqa`, `# type: ignore`, or skipped/relaxed assertions just to pass CI.
- [ ] **No BOM Corruption:** Verify generated `.json` and `.ps1` files parse cleanly without `\xEF\xBB\xBF` UTF-8 BOM.
- [ ] **No Orphan Ports/Background Servers:** Terminate temporary `localhost:3000` / `8000` test processes after smoke checks.
- [ ] **Zero Staged Secrets:** Confirm `.env`, `*.key`, `*.pem`, `*.jks`, and `google-services.json` are ignored in `.gitignore` before any commit.

## 3. Domain Verification Commands (PowerShell 5.1)
```powershell
rtk git status
gitleaks detect --no-git -v
semgrep scan --config auto --quiet .
bandit -r . -ll -q
```
- For Node/TS projects add `rtk tsc --noEmit`; for Android add `.\gradlew.bat :app:compileDebugKotlin testDebugUnitTest --no-daemon; adb logcat -d -s AndroidRuntime:E`.
