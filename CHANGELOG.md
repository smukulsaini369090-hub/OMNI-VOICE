# Changelog

All notable changes to **OMNI-VOICE** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.12.0] - 2026-12-21

### Cross-Device Continuity, Direct Reply, Enriched Briefing & Hardened Redaction
- **Release & Android Updater Hardening:** Removed brittle Gradle wrapper caching from GitHub Release packaging, trimmed duplicate Android sources out of Windows portable bundles while keeping desktop adapters intact, added a 24-hour dismissal cooldown to automatic Android OTA modals (manual checks remain instant), and clarified signature-conflict uninstall guidance.
- **`PolicyEngine` Hub Routing & Compact Offline Context:** Preserved `SCHEMAS.json` at 21 universal OS tools while registering `device.handoff` and `notifications.reply` (`10` built-in Hub tools total), enforced `PolicyEngine` evaluation before every Hub tool execution across live and offline loops, and gated Handoff/Reply Ollama schemas behind narrow intent regexes inside `num_ctx: 4096`.
- **Cross-Device Telemetry, Instant Phone Ring & URL/Clipboard Handoff:** Added privacy-safe `device_telemetry` badges (battery %, charging state, Wi-Fi/cellular/offline only) on `/ws/audio` purged on disconnect, reliable `hubv1`-signed `hub_control` downlink frames with replay protection, 15s-cooldown `ring_phone` (`USAGE_ALARM` + `"Stop Ringing"` action), and SSRF-checked `send_url` / Tier-2 `send_clipboard` handoffs.
- **Tier-2 Direct Android Notification Reply (`notifications.reply`):** Added a bounded `NotificationReplyRegistry` (`<= 50` LRU, 30m TTL, 2FA/banking guard, `MessagingStyle` sender priority), NFKC + secret-redaction parity across Kotlin & `mcp_router.py`, opaque 1-turn sender disambiguation without `sbn.key` exposure, word-boundary Hinglish `"bhejo"` confirmation respecting negative phrases (`"bhejo mat"`), and friendly 2-line wrapped approval summaries across HUDs.
- **Enriched Morning Briefing, Luhn/PII Redaction & Friendly Copy:** Enriched `rtn_morning_briefing` in `< 5 ms` with due reminders (`<= 10`), cached RSS headlines/weather, and live Android telemetry; expanded `redact_secrets()` (Luhn-validated cards, labeled CVV/PAN/IFSC/SSN/Aadhaar, JWTs, DB URIs) without corrupting plain phone numbers, dates, budgets, or order IDs; enforced `redact_secrets()` in `memory_store.upsert_memory()` and capped screen OCR/translation at `<= 1,500` chars under `PrivacyFilter`; and aligned friendly Tier-2 titles, spoken `"Say Yes/Haan or No/Nahi"` hints, and plain Android readiness chips.

## [2.11.0] - 2026-12-20

### Reliability, Offline Fast-Path & Cross-Device Continuity
- Fixed MCP envelope precedence so spoke JSON payloads inside `TextContent` are validated strictly before `structuredContent` and invalid/malformed responses fail closed instead of fabricating success
- Added `< 5 ms` offline fast-path routing (`OfflineCircuitBreaker`) for clear single-intent volume, brightness, media playback, Do Not Disturb, night light, and timer commands in English and Hinglish, plus clean Ollama unreachable/timeout handling without CLI syntax in speech or console setup hints
- Hardened `NewsBriefingWorker` with 2 MB streamed RSS feed limits, up to 3 SSRF-revalidated HTTPS redirects sharing one 2s budget, non-empty cache preservation when feeds fail, and honest spoken failure messages
- Unified cross-device PC ↔ Android clipboard continuity and privacy: automatic outer quarantine tag unwrapping across all desktop/Android spokes, foreground privacy protection when reading desktop/Android clipboards, clear Android background-focus remediation, single-use `<= 15s` HMAC-SHA256 `hubv1` cross-device confirmation grants, and plain everyday action labels in Operator Console

## [2.10.2] - 2026-12-20

### Added & Improved
- Update right inside OMNI-VOICE in one click — no need to visit GitHub or download new installers manually anymore
- Friendly popup automatically lets you know when a new stable version is out with clear bullet points of what is better
- Automatic relaunch after updating so OMNI-VOICE opens right back up while keeping your API keys, saved notes, reminders, and settings safe
- System Tray alert and status sync so Windows Tray never fights background updates and installs updates cleanly

## [2.10.1] - 2026-12-20

### Fixed
- **Clean Single-Folder Windows Installer & Portable ZIP (`installer/omni-voice-setup.iss`, `.github/workflows/release.yml`):**
  - Added `AppendDefaultDirName=yes`, explicit `UsePreviousAppDir=yes`, plain-English `[Messages]`, and Pascal `[Code]` guards (`EndsWithOmniFolder`, `EnsureOmniFolder`, `InitializeWizard`, `NextButtonClick`) so setup never dumps files loose into `Downloads\`, `Desktop\`, `Documents\`, or drive roots — everything always stays inside one `OMNI-VOICE\` folder (and resets previously polluted install paths back to `%LOCALAPPDATA%\OMNI-VOICE` interactively).
  - Organized release markdown/text docs (`README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `LICENSE`, `SECURITY.md`, `SECURITY_MATRIX.md`, and plain `How to Start.txt`) inside `Docs\` with a simple root `Start Here.txt` folder guide.
  - Wrapped `omni-voice-windows-portable-2.10.1.zip` in a single top-level `OMNI-VOICE\` directory so "Extract Here" never scatters loose files.
- **Portable Auto-Updater Wrapper Unwrap (`core-hub/core_hub/updater.py`):**
  - Added `_resolve_extracted_staging_root()` so portable ZIP self-updates cleanly unwrap a single top-level `OMNI-VOICE\` wrapper folder before invoking `scripts/apply_portable_update.ps1`.
- **Android Release Build Reliability (`.github/workflows/release.yml`):**
  - Enabled `cache: gradle` on `actions/setup-java` to avoid transient cold Maven Central fetch failures during release packaging.

## [2.10.0] - 2026-12-19

### Added
- **Plug-and-Play Auto Audio Hot-Plug Switching (`audio_pipeline/device_topology.py`, `desktop_audio.py`, `core_hub/orchestrator.py`):**
  - Added `PeripheralClass` classification for USB headsets (including 2.4GHz USB wireless headsets), standalone USB mics, USB speakers/DACs, wired headsets, Bluetooth headsets, internal built-ins, and virtual/HDMI monitors.
  - Coalesces multi-endpoint arrival storms into one atomic switch, defaults to `OMNI_AUDIO_AUTO_SWITCH=auto` (persisted in SQLite with `Ask First` toggle), protects Bluetooth A2DP stereo quality by keeping a non-BT mic active, pre-probes streams before closing active audio, engages a `0.45s` mic settling gate, recovers input/output on unplug, and provides 1-click **Revert**.
- **Zero-Trust 1-Click In-App Auto-Updater (`core_hub/updater.py`, `scripts/apply_portable_update.ps1`, `core_hub/console.py`, `scripts/tray_app.py`, `mcp-adapters/android/`):**
  - Enforces exact GitHub HTTPS host allowlist, manual hop-by-hop redirect validation, SemVer downgrade blocking, required `SHA256SUMS.txt` constant-time verification (`hmac.compare_digest`), Zip-Slip/symlink rejection, and read-only protection for git dev checkouts while preserving `.env`, `data/`, `certs/`, `models/`, `logs/`, and `.venv`.
  - Surfaces live update banner, progress bar, release notes, and **Update & Restart** across Operator Console, System Tray, and Android Companion (`UpdateBannerPolicy.kt`).
- **Dynamic Honest Wake Standby Hint:** Live model-derived `"Say 'Hey Jarvis'"` (energy fallback `"Hey OMNI"`) across Console (`/`), Web HUD (`/hud`), and Native Windows HUD.

### Fixed
- **Native Windows Floating HUD (`scripts/floating_hud.py`):**
  - Added automatic Devanagari/Indic script font selection (`C:\Windows\Fonts\Nirmala.ttc`) eliminating tofu boxes (`□□□`) in Hindi captions.
  - Cached pre-blurred 3-layer Obsidian glass/aurora backdrops (`_BACKDROP_CACHE`), removed double-resampling during morph, included morph dimensions in dirty checks, and tightened timer interval to `24ms` for smooth expand/shrink transitions.
  - Increased expanded subtitle capsule height from `116px` to `132px` with Indic-aware line pitch so 2-line captions never clip outside the border.
- **Native Windows Launcher (`scripts/OmniVoiceLauncher.cs`):**
  - Removed `DWMWA_SYSTEMBACKDROP_TYPE = DWMSBT_TRANSIENTWINDOW` Acrylic band artifact on borderless splash window, stopped applying conflicting Win10 `Region` clipping when Win11 DWM rounded corners succeed, expanded splash size to `484×244`, and repositioned `"Hide to Tray"` cleanly with zero clipping.
- **Resilient Windows Bootstrap (`scripts/bootstrap_windows_install.ps1`):**
  - Added 3-tier CPython fallback (standard -> isolated local NTFS dir with `--no-bin --no-registry --reinstall` & TLS env vars -> system Python `3.11–3.13`), cross-PC stale `.venv` auto-recreation, exFAT/non-NTFS `UV_LINK_MODE=copy`, and core `uv sync` fallback.

## [2.9.1] - 2026-12-19

### Added
- **Live 10-Step Interactive Guided Tour & Android Setup Checklist (`core_hub/onboarding_tour.py`, `core_hub/console.py`, `core_hub/app.py`, `scripts/tray_app.py`, `mcp-adapters/android/`):**
  - Added bilingual EN / Hinglish spotlight tour (`GET/PUT /api/onboarding/tour`) with 4-quadrant dimmed scrim, viewport-clamped desktop popover & mobile bottom sheet, keyboard navigation (`ArrowLeft`/`ArrowRight`/`Escape`/`Shift+?`), and SQLite persistence in `operator_settings` (`SCHEMA_VERSION = 2` unchanged).
  - Added `? Guide` top-bar launch button, `/?tour=1` deep-link support (stripped via `history.replaceState`), System Tray **Open Setup Guide** menu item, and wizard-collision suppression so Setup & Diagnostics never stacks over the Guided Tour.
  - Added collapsible Material 3 **Quick Setup Guide (4 Steps)** card in Android Companion (`SetupGuideEvaluator.kt`, `MainActivity.kt`) tracking Mic & Notifications, Accessibility, Notification Listener, and Hub QR Pairing with auto-collapse to `"Setup Complete ✓ — Reopen Guide"`.
  - Added Playwright Guided Tour E2E suite (`web/e2e/omni_guided_tour.spec.ts`) on isolated port `18766` and `scripts/restore_classic_ui.ps1` anchored to `ui-classic-baseline`.
- **Obsidian Spatial Glass UI Overhaul:**
  - Upgraded `OmniVoiceLauncher.cs`, `scripts/floating_hud.py`, `core_hub/console.py`, and `core_hub/hud.py` with macOS Sequoia × HarmonyOS NEXT 3-layer optical glass, specular rims, breathing Aurora orbs, smoothed equalizer bars, DWM rounded/dark/Acrylic chrome, and `prefers-reduced-motion` support.

### Fixed
- **Installer & Windows Runtime Reliability:**
  - Set `RedirectionGuard=no` in `installer/omni-voice-setup.iss` (with `PrivilegesRequired=lowest`) to eliminate Windows 11 `os error 448` inside `uv` minor-version junctions.
  - Inserted all 8 workspace source directories into `sys.path` inside `scripts/generate_dev_certs.py` so clean subprocess invocations without `PYTHONPATH` never raise `ModuleNotFoundError: audio_pipeline`.
  - Switched `/target:winexe` `OMNI-VOICE.exe --check` checks in `bootstrap_windows_install.ps1` and `build_windows_launcher.ps1` to `Start-Process -Wait -PassThru` (inspecting `$proc.ExitCode`), reset `$global:LASTEXITCODE = 0`, and logged failing native stdout/stderr into `installer_bootstrap.log`.
  - Added loopback-only Ollama HTTP `404` auto-detection against `GET /api/tags` in `core_hub/offline_fallback.py` (skipping embedding models and returning an actionable `ollama pull <model>` hint when none exists).
  - Raised `ensure_omni_win_ocr_exe()` compile timeout from `15.0s` to `45.0s` with `proc.kill()`, `await proc.wait()`, and retryable `ToolErrorCode.TIMEOUT`.
  - Synchronized version `2.9.1` across Python, Android, Web, Windows Installer/Tray/Launcher, and docs.

## [2.9.0] - 2026-12-18

### Added
- **Wave 1 — Persistent Reminders Scheduler, Hybrid FTS5 + MiniLM Knowledge Index & 3 New Hub Tools (`core_hub/time_parser.py`, `core_hub/vector_index.py`, `workers/scheduler.py`, `core_hub/hub_tools.py`, `web/e2e/`):**
  - Expanded Core Hub built-in tools from 5 to **8** (`reminder.manage`, `knowledge.query`, `knowledge.manage`) alongside the canonical 21 universal OS MCP tools (`SCHEMAS.json`).
  - Added bilingual English/Hinglish time/RRULE parsing (`time_parser.py`), async wall-clock `ReminderSchedulerWorker` with Focus Guard deferral, startup overdue digest recovery, and Tier-1-only routine re-validation before firing.
  - Added local-first `HybridKnowledgeStore` combining SQLite FTS5 + local ONNX `all-MiniLM-L6-v2` INT8 embeddings (`RRF` fusion), `defusedxml` DOCX + `pypdf` PDF extraction, `PathGuard` containment, and `<untrusted_os_data>` prompt-injection quarantine, plus optional bilingual Hindi Piper TTS (`hi_IN-rohan-medium.onnx`) download support (`setup_models.py --include-optional`).
  - Added Operator Console & Floating HUD (`/hud`) live panels and Playwright E2E coverage (`web/e2e/omni_console_and_hud.spec.ts`).
- **Wave 2 — Versioned SQLite Migrations, Redacted Diagnostics Export & Soak/Chaos Tests (`core_hub/memory_store.py`, `core_hub/app.py`, `core_hub/console.py`, `tests/unit/test_wave2_*.py`):**
  - Added forward-only `PRAGMA user_version` migrations (`SCHEMA_VERSION = 2`) with lossless `user_version=0` upgrades, retention pruning (`prune_stale_records()`), and WAL checkpointing.
  - Added auth-gated (`X-Omni-UI-Token` or Bearer token) `GET /admin/diagnostics/export` returning redacted runtime/SQLite/spoke/audit-chain diagnostics with a zero-`innerHTML` **Export Diagnostics** button in Console Setup & Diagnostics.
  - Added soak/chaos regression tests covering Reverse MCP SSE disconnect cycles, concurrent SQLite WAL writes/pruning, malformed PDF/DOCX/JPEG/vector-blob inputs, and reminder/FocusGuard races.

### Security & Fixed
- **Wave 1 Hardening & Drift Alignment (`path_guard.py`, `vector_index.py`, `app.py`, `orchestrator.py`, `.env.example`, docs):**
  - Rejected Windows ADS (`:`), UNC prefixes, and non-regular files (`stat.S_ISREG`) in `PathGuard.is_safe_index_dir` / `is_safe_index_candidate`.
  - Validated `decode_vector_blob()` length multiples of 4, skipped corrupted vector rows cleanly during search, bounded indexer reads to `max_file_bytes + 1` (TOCTOU fix), wired ONNX embedder idle unload on shutdown, and sanitized echoed `query` in `POST /api/knowledge/query`.
  - Aligned canonical defaults across `.env.example` and `core_hub/config.py` (`OLLAMA_MODEL=llama3.2`, `OMNI_AUDIO_PROFILE=headphones_full_duplex`, `OMNI_LISTENING_MODE=wake_word`), updated `5 -> 8` Hub tools docs, and removed dead `GEMINI.md` doc references.
  - Synchronized version `2.9.0` across Python, Android, Web, Windows Installer/Tray/Launcher, and docs.

## [2.8.2] - 2026-12-15

### Fixed
- **Windows First-Run `winget` Stdout Leak & Non-`C:` Drive Setup Reliability (`scripts/bootstrap_windows_install.ps1`, `tests/unit/test_ops_scripts.py`):**
  - Isolated native `winget` stdout/stderr inside `Install-UvSafely` (`@(& $wingetCmd.Source ... 2>&1)` routed exclusively to `Write-BootstrapLog`), silenced ZIP fallback pipeline outputs, and enforced scalar `[string]` leaf-file validation on `$uvExe` so noisy `winget` progress text can never corrupt `& $uvExe python install 3.12`.
  - Updated `Refresh-SessionPath` and `Resolve-UvExecutable` to expand `%ENV%` PATH segments and locate `uv.exe` under `%LOCALAPPDATA%\Microsoft\WinGet\Links` and `%LOCALAPPDATA%\Microsoft\WinGet\Packages\astral-sh.uv*`.
  - Normalized stray trailing double-quotes on `-RepoRoot`, initialized `data/`, automatically set `$env:UV_LINK_MODE = "copy"` when installing on secondary volumes (e.g. `D:\OMNI-VOICE`), and centralized `uv` / `setup_models.py` / `generate_dev_certs.py` / `certutil.exe` / `OMNI-VOICE.exe --check` exit-code handling via `Invoke-CheckedNative`.
  - Added Red-Green PowerShell 5.1 AST sandbox regression tests (`tests/unit/test_ops_scripts.py`) and synchronized `v2.8.2` across Python, Android, Windows Installer/Tray/Launcher, documentation, and the Next.js Vercel download portal.

## [2.8.1] - 2026-12-14

### Added
- **Offline Kokoro / Sherpa-ONNX Voice Stack & Web Contract Parity (`core_hub/offline_fallback.py`, `web/src/lib/mcpContracts.ts`, `web/tests/contractParity.test.ts`):**
  - Integrated local Kokoro / Sherpa-ONNX offline speech paths alongside faster-whisper INT8, Ollama, and Piper/SAPI failover, plus strict Next.js Zod contract parity tests (`contractParity.test.ts`) and Biome formatting/linting gates.

### Security
- **7-Finding Red-Team Hardening Sweep (`VULN-01`–`VULN-07`) & Showcase CSP (`security_policy/`, `mcp-adapters/`, `core_hub/`, `scripts/`, `web/next.config.ts`, `.github/workflows/`):**
  - Hardened WinRT OCR cache with user-local paths, symlink validation, randomized `mkstemp` staging, and HMAC-verified SHA-256 manifests (`win_ocr.py`); unified `validate_launch_arg_safety()` across `PolicyEngine` and all OS adapters; enforced leaf SHA-256 + `X509Chain` CA pinning in `OmniVoiceLauncher.cs`; bounded `_McpSessionStore` capacity (`max_sessions=64`); enforced SHA-256 digests on model downloads, Windows bootstrap zips, and Android APK `SHA256SUMS`; scoped macOS/Linux capture temp dirs (`omni_cap_`); added `Content-Security-Policy` and `Strict-Transport-Security` to `web/next.config.ts`; and locked down GitHub Actions workflow permissions (`persist-credentials: false`).

### Fixed
- **CI Pytest Timeout, Tagged Android SemVer Assertion & `2.8.1` Sync (`.github/workflows/ci.yml`, `Pass1ConcurrencyAndTransportTest.kt`, `pyproject.toml`, `web/`, `installer/`, `scripts/`):**
  - Raised the CI pytest timeout from `180s` (`exit code 124`) to `660s` (`timeout-minutes: 15`) and wired `npm run lint` + `npm run test` into Web Showcase CI.
  - Updated `Pass1ConcurrencyAndTransportTest` to validate `BuildConfig.VERSION_NAME` dynamically via SemVer `>= 2.7.1` so tagged release builds (`v2.8.1+`) pass `:app:testDebugUnitTest`, and synchronized Python, Android, Windows Installer/Tray/Launcher, docs, and Next.js portal metadata to `2.8.1`.

## [2.7.1] - 2026-12-09

### Added
- **One-Click Windows Setup Installer & Bootstrapper (`installer/omni-voice-setup.iss`, `scripts/bootstrap_windows_install.ps1`, `.github/workflows/release.yml`):**
  - Added a per-user (`PrivilegesRequired=lowest`, `x64compatible`) Inno Setup installer (`omni-voice-windows-setup-<version>.exe`) published alongside the portable ZIP, Android APK, and `SHA256SUMS.txt` on tagged GitHub Releases.
  - Added an idempotent PowerShell 5.1 bootstrapper (`scripts/bootstrap_windows_install.ps1`) that safely installs `uv` (via `winget` or HTTPS-verified official Astral GitHub ZIP), provisions Python 3.12, runs `uv sync --locked --no-dev`, downloads ONNX voice models (`setup_models.py` with graceful `--skip-piper` fallback), preserves existing `.env` secrets, verifies `OMNI-VOICE.exe --check`, and launches the Operator Console Setup Wizard automatically.
- **Direct Installer Download Cards & Links (`web/`, `README.md`):**
  - Added 1-click `.exe`, `.zip`, `.apk`, and `SHA256SUMS.txt` download links across the Next.js showcase (`https://omni-voice-seven.vercel.app`) and `README.md`, with transparent unsigned SmartScreen verification guidance.

### Fixed
- **Self-Healing Launcher, Zero-Warning Browser Cert Flow & Guided Setup Wizard (`scripts/OmniVoiceLauncher.cs`, `scripts/bootstrap_windows_install.ps1`, `installer/omni-voice-setup.iss`, `core-hub/core_hub/console.py`, `scripts/tray_app.py`):**
  - Updated `OMNI-VOICE.exe` to offer 1-click automatic environment bootstrap when `.venv` is missing, added CurrentUser CA trust with seamless `--loopback-only --no-tls` HTTP fallback in `bootstrap_windows_install.ps1` plus an optional Windows autostart task and Local HTTP shortcut in `omni-voice-setup.iss`, and added direct Google AI Studio key creation links + 1-click Offline Ollama mode switching inside the Operator Console Setup Wizard.
  - Updated `parse_github_release_update()` to prefer `omni-voice-windows-setup-*.exe` installers over `.zip` bundles when both are present, and replaced the static launcher splash version label with dynamic `pyproject.toml` resolution (`ResolveLauncherVersionBadge`).

## [2.7.0] - 2026-12-08

### Added
- **Cross-Device Reverse MCP Mesh & Target Routing (`core_hub/mcp_router.py`, `app.py`, `orchestrator.py`, `hub_tools.py`, `offline_fallback.py`, `shared_contracts/parity.py`, `security_policy/nonce_manager.py`, `routines.py`, `console.py`):**
  - Added `ReverseMcpSessionTransport` and `POST /mcp` JSON-RPC response correlation (`HTTP 202 Accepted` on active `pending_outbound` futures) paired with `GET /mcp` SSE disconnect detection (`http.disconnect`) and stale-spoke eviction so paired Android companions register cleanly on `McpRouter` and execute all 21 universal tools over TLS 1.3 Streamable HTTP without modifying `SCHEMAS.json`.
  - Added `resolve_target_platform_and_clean_args()`, optional `include_target_platform` support in `compile_live_function_declarations()` and Ollama tool schemas, and the Tier-1 `device.list_spokes` Hub tool with sanitized spoke metadata and automatic `BidiGenerateContentContextUpdate` spoke refreshes.
  - Bound `canonical_action_digest`, `NonceManager`, and `PolicyEngine` Tier-2 nonces cryptographically to resolved `OsPlatform` (with `[Target: android]` prompt tagging) and quarantined remote Android payloads (`<untrusted_os_data source="tool@android">`).
  - Added per-step `targetPlatform` (`host`, `windows`, `android`, `macos`, `linux`) support across `RoutineStepInput`, `RoutineManageStepInput`, SQLite routine persistence, cross-device `routine.run` pause/resume, and Operator Console Visual Routine Builder (`Target device` selector).
- **CI Expansion & Single-Source `2.7.0` Version Sync (`.github/workflows/ci.yml`, `pyproject.toml`, `scripts/tray_app.py`, `mcp-adapters/android/app/build.gradle.kts`, `README.md`, `ARCHITECTURE.md`, `web/`):**
  - Added `android-unit-tests` (Temurin JDK 17 + `./gradlew --no-daemon testDebugUnitTest`) and `web-showcase-build` (`npm ci && npx tsc --noEmit && npm run build`) GitHub Actions CI jobs, removed 4 unused `pyproject.toml` mypy overrides, and synchronized Python, Android, docs, and Next.js showcase metadata to `2.7.0`.

### Security
- **Loopback UI Capability Token & Session Hardening (`core_hub/app.py`, `console.py`, `hud.py`, `secret_store.py`):**
  - Minted per-boot CSPRNG `X-Omni-UI-Token` / `ui_token` capability tokens injected via `<meta name="omni-ui-token">` (preserving strict SHA-256 CSP hashes), gated unauthenticated loopback `/ws/ui` and mutating `/api/*` requests, locked `get_pairing_payload` behind active pairing window or Bearer auth, tracked `ws_ui` `routine.run` tasks in `bg_tasks`, and added cross-process advisory file locking (`msvcrt` / `fcntl`) on `data/vault.bin`.
- **Fail-Closed Vision & TOCTOU Re-Verification (`core_hub/vision_stream.py`, `omni_mcp_windows/screen_capture.py`):**
  - Propagated explicit fail-closed redaction reasons when window overlap enumeration raises or hits the 64-window enumeration cap, and re-verified foreground window handle/bounds + overlap checks post-capture before JPEG encoding.

### Fixed
- **Reverse MCP SSE Liveness, FIFO Tier-2 Queue & Offline Routine Pause (`core_hub/app.py`, `mcp_router.py`, `orchestrator.py`, `offline_fallback.py`):**
  - Bounded `_McpSessionState.outbound_queue` (`maxsize=64`), refreshed `last_seen` on SSE keepalives/outbound payloads, protected active SSE sessions from expiry pruning, superseded stale concurrent `GET /mcp` streams cleanly, dropped cancelled outbound RPC IDs before SSE wire write, switched `OmniOrchestrator` Tier-2 challenges to a bounded FIFO deque (`maxlen=8`), and propagated paused routine states in `offline_fallback.py`.
- **Android Spoke Concurrency & Lifecycle (`McpStreamableHttpClient.kt`, `VoiceForegroundService.kt`, `LiveVisionCameraStreamer.kt`, `build.gradle.kts`):**
  - Dispatched incoming SSE JSON-RPC calls off the `readLine()` loop with bounded concurrency (`Semaphore(4)`), serialized `configureHubConnection()`, switched `VisionFrameGate` to `SystemClock.elapsedRealtime()`, fixed `LiveVisionCameraStreamer` bind-generation teardown races, and resolved Shizuku runtime gating.
- **Win32 Floating HUD High-DPI Scaling & Launcher Startup Safety (`scripts/floating_hud.py`, `start_omni_voice.ps1`):**
  - Added Per-Monitor DPI querying (`GetDpiForWindow`) + `WM_DPICHANGED` (`0x02E0`) resize/reposition, physical-pixel layered DIB rendering, and physical-to-DIP pointer conversion in `scripts/floating_hud.py`; prevented `start_omni_voice.ps1` from overwriting `data/pairing_token.bin` or minting throwaway ephemeral tokens on transient read errors, and redirected `-Tray` stderr to `logs/startup_error.log`.

## [2.6.2] - 2026-12-07

### Added
- **On-Device Android LiteRT TFLite Neural Wake-Word (`TfliteOpenWakeWordBackend.kt`, `WakeWordBridge.kt`, `build.gradle.kts`):**
  - Replaced primary acoustic RMS onset waking on Android with the full 3-stage LiteRT (`com.google.ai.edge.litert:litert:1.4.1`) streaming pipeline (`melspectrogram.tflite` -> `embedding_model.tflite` -> keyword classifier `.tflite`), bundled uncompressed inside `assets/openwakeword/` (`hey_jarvis_v0.1.tflite` default with warm-up gating, speech-RMS floor, consecutive-hit patience, and active speech hold).
  - Added validated custom `.tflite` wake-word model import (`TFL3` header + `[1, frames, 96]` tensor shape check) and Direct-Talk toggle inside `MainActivity`, allowing custom `hey_omni.tflite` keyword models without recompiling the APK.
- **Notification Panel Quick Settings Tile & Home Screen Widget (`OmniQuickTileService.kt`, `OmniVoiceWidgetProvider.kt`, `VoiceForegroundService.kt`, `AndroidManifest.xml`):**
  - Added Android `TileService` (`OMNI Voice` Quick Settings tile with API 34+ `PendingIntent` collapse handling and `StatusBarManager.requestAddTileService` 1-tap pinning) and a Spatial Dark Glassmorphism `AppWidgetProvider` (`Start / Stop`, `Direct Talk / Mute / Unmute`, `Open` + `AppWidgetManager.requestPinAppWidget`).
  - Synced live service/mute/Direct-Talk/TFLite states across the foreground notification, Quick Tile, Home Widget, and app UI, backed by unit tests in `TfliteOpenWakeWordPipelineTest.kt`.

## [2.6.1] - 2026-12-06

### Added
- **Always-On-Top Floating Voice HUD & `/hud` Route (`core_hub/hud.py`, `scripts/floating_hud.py`, `scripts/tray_app.py`):**
  - Added native layered glassmorphic Dynamic Island overlay for Windows and responsive web `/hud` view displaying live audio reactivity, live captions, 1-click Mute / Vision Share / Pause / Stop, and inline Tier-2 / Headphone action approvals, wired into tray menu & `start_omni_voice.ps1` (`-NoHud`).
- **Continuous Live Screen & Phone Camera Vision Streaming (`core_hub/vision_stream.py`, `orchestrator.py`, `LiveVisionCameraStreamer.kt`):**
  - Added opt-in ~1 FPS JPEG streaming over `/ws/audio` & desktop capture while preserving fail-closed `PrivacyFilter` checks before pixels leave the device.
- **Operator Console UX, Hotkey Collision Diagnostics & Windows Tray Auto-Updater (`console.py`, `audio_pipeline/hotkeys.py`, `tray_app.py`):**
  - Clarified Operator Console copy and accessibility state labels, surfaced exact conflicting default hotkey diagnostics with 1-click fallback binding replacement, added `"Check for Hub Updates"` in the Windows tray using verified GitHub release metadata + `SHA256SUMS.txt`, and synced Python & Android defaults (`2.6.1`).

### Security
- **Strict SHA-256 CSP, HTTP Hardening Headers & Non-Loopback Lockdown (`core_hub/rate_limit.py`, `core_hub/app.py`, `core_hub/config.py`, `scripts/floating_hud.py`):**
  - Enforced strict SHA-256 `Content-Security-Policy` (`script-src 'self' 'sha256-...'`, zero `'unsafe-inline'` scripts, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store`.
  - Gated non-loopback `/`, `/hud`, `/docs`, and `/openapi.json` behind Bearer auth (`403` otherwise), minimized unauthenticated non-loopback `GET /health` responses, restricted `"testclient"`/`"testserver"` identities strictly to `PYTEST_CURRENT_TEST`, removed `?token=` query-parameter auth from `/ws/audio` and `/ws/ui`, added sliding-window rate limits + `429 Retry-After` auth brute-force lockout, passed Bearer auth on tray/HUD/Android `/health` checks, and refused unencrypted non-loopback Hub URLs in `HudHubBridge`.

### Fixed
- **Notification Fallback Log Spam (`mcp-adapters/windows/omni_mcp_windows/notifications.py`):**
  - Deduplicated repeated `winrt_notification_fallback_to_uia` info logs and `uia_notification_observer_degraded` warning logs so fallback status logs once per state/reason transition instead of every 3-second poll.

## [2.6.0] - 2026-12-04

### Added
- **Zero-CLI Android Discovery, Live TLS SAN Reload & Signed OTA Updates:**
  - Added offline CameraX QR pairing (`QrScannerActivity.kt`), `_omnivoice._tcp` mDNS LAN discovery (`LanHubDiscoveryManager.kt`, `mdns_advertiser.py`), automatic CA/SAN TLS cert renewal, SHA-256 & cert-pinned GitHub APK OTA updater (`AppUpdateManager.kt`), and R8 shrinking + release signing (`build.gradle.kts`).

## [2.5.0] - 2026-12-03

### Added
- **First-Run Setup & Diagnostics Wizard + Encrypted Local API Key Vault (`core_hub/secret_store.py`, `app.py`, `console.py`):**
  - Stores user-provided Gemini API keys encrypted at rest in `data/vault.bin` using native **Windows DPAPI** (`win32crypt.CryptProtectData`) on `win32` and strict `0600` AES-GCM on POSIX hosts—merging seamlessly with `.env` inside `ApiKeyManager` without ever returning plaintext keys to APIs, logs, or UI.
  - Added `/api/onboarding/*` endpoints (`status`, `keys/validate-and-save`, `keys/{key_id}`, `audio/probe`, `audio/defaults`) and the 4-step **Setup & Diagnostics Wizard** (`#onboarding-drawer`) covering live key probe/save, PortAudio microphone/speaker defaults, Ollama/ONNX diagnostics, and 21-tool Host Spoke status.
- **1-Click Android Pairing TLS Auto-Certs (`core_hub/tls_certs.py`, `core_hub/pairing.py`, `app.py`, `console.py`):**
  - Added `ensure_pairing_tls_certs()` + `POST /api/pairing/ensure-certs` to automatically inspect CA/server cert expiry (`<= 7d`) and LAN/Tailscale (`100.64.0.0/10`) SAN IP coverage when opening or enabling Android QR Pairing.
- **Bounded Tray Crash-Restart Watchdog & `.venv` Startup Hygiene (`scripts/tray_app.py`, `start_omni_voice.ps1`):**
  - Added `HubWatchdogPolicy` and PowerShell 5.1 `-Watchdog` / `-NoWatchdog` supervision with `2s -> 5s -> 10s -> 30s` bounded backoff, `60s` healthy-uptime reset, `5`-crash / `120s` safety halt (with tray `"Restart Core Hub"` recovery), clean exit-0 opt-out, and `uv run --no-sync` lock-safe startup hygiene.
- **Assistive Accessibility Mode & Customizable Hotkeys (`audio_pipeline/hotkeys.py`, `memory_store.py`, `orchestrator.py`, `console.py`):**
  - Added SQLite `operator_settings` persistence (`PUT /api/settings/accessibility`), **Accessibility & Hotkeys** tab (`#tab-accessibility`) with High Contrast Mode (`data-high-contrast="true"`), UI text scaling (`100%` / `115%` / `130%` via `--font-scale`), Verbose Audio Readback (`accessibility_readback` + `#a11y-announcer`), and live customizable global hotkey bindings rejecting unmodified and OS-reserved shortcuts.
- **Automated Zero-Cost GitHub Releases (`.github/workflows/release.yml`):**
  - Builds versioned Android Companion APK, Windows Portable Bundle (`OMNI-VOICE.exe` + scripts + `INSTALL_WINDOWS.txt` ZIP), and `SHA256SUMS.txt`, publishing releases via `softprops/action-gh-release@v3` on `v*` tags.

## [2.4.0] - 2026-12-01

### Added
- **Universal OS Control Panel & Quick Settings (`system.control_center`, 21 Universal MCP Tools):**
  - Strictly typed closed-enum contracts (`wifi`, `bluetooth`, `airplane_mode`, `hotspot`, `mobile_data`, `night_light`, `battery_saver`, `dnd`, `location`, `rotation_lock`, `cast`, `dark_theme`, `flashlight`, `all_status`) with actions (`status`, `on`, `off`, `toggle`, `open_settings`).
  - **Windows 11 (`mcp-adapters/windows/omni_mcp_windows/control_center.py`):** Native PyWinRT `Windows.Devices.Radios` & `NetworkOperatorTetheringManager`, `GetSystemPowerStatus` Energy Saver read, read-only Personalize/CloudStore inspection, automatic `Win+A` UIA Quick Settings fallback, allowlisted `ms-settings:` URIs, idempotent state checks, and explicit `HARDWARE_UNAVAILABLE` reporting when cellular/torch hardware is absent.
  - **Android (`ToolRegistry.kt`, `OmniAccessibilityService.kt`, `ShizukuControlAdapter.kt`, `MainActivity.kt`):** OEM-aware Quick Settings engine supporting Pixel/AOSP, Samsung One UI, and Oppo ColorOS tile labels, native `CameraManager` torch, `Settings.ACTION_*` launchers, plus an opt-in, disabled-by-default enum-only Shizuku privileged adapter.
  - **macOS & Linux Contract Parity:** Implemented `system_control_center` across `MacosSystemController` (`networksetup`, `blueutil`, `defaults`/`osascript`) and `LinuxSystemController` (`nmcli`, `bluetoothctl`, `gsettings`, `gnome-control-center`) with full 4-OS contract parity tests.
  - **Tier-2 Safety & Offline Recovery:** Connectivity/safety kill-switches (`airplane_mode`/`hotspot` on/toggle, disabling `wifi`/`bluetooth`/`mobile_data`/`location`) enforce 15s Tier-2 voice confirmation, while enabling Wi-Fi or turning off Airplane Mode remains Tier-1 and exposed to local Ollama during offline mode.

### Fixed
- **Cloud Recovery from Local Ollama Mode (`core-hub/core_hub/orchestrator.py`, `offline_fallback.py`):** `set_local_only(False)` no longer traps `OfflineCircuitBreaker` in `OPEN` state when paginated `discover_models(force=True)` takes `> 900 ms` on healthy connections (`force_recover=True`).
- **Operator Console Memory Delete Mid-Click Reset (`core-hub/core_hub/console.py`):** Memoized `renderMemories()` with serialized state signatures and preserved active `Confirm?` armed delete buttons across background `/ws/ui` snapshots.

## [2.3.0] - 2026-11-30

### Added
- **Screen Text OCR & Intelligent Search (20 Universal MCP Tools):**
  - `screen.find_text`: Deep accessibility tree + on-device built-in WinRT OCR (`win_ocr.py`, `OmniWinOcr.cs`) word/phrase locator with DPI alignment and optional guarded click (`screen_intelligence.py`).
  - `ui.search`: 4-stage intelligent in-app and webpage search (UIA in-content search input -> Search button -> OCR `"Search"` label -> `Ctrl+F`) with post-focus TOCTOU protection.
  - **Live Vision & Smart Enter/Send Execution:** Throttled active-window JPEG streaming via `screen.capture_safe` + `stream_vision_jpeg`, Hinglish/English `"Enter daba"` / `"Send kar"` routing, and `privacy_filter` fail-closed protection.
- **Native Windows GUI Launcher (`OMNI-VOICE.exe`):** Compiled zero-terminal C# Windows Forms launcher (`scripts/OmniVoiceLauncher.cs`, `scripts/build_windows_launcher.ps1`, `assets/omni_voice.ico`) that starts the System Tray + Operator Console without leaving a console window open.
- **Open-Source Infrastructure & Model Bootstrapper:**
  - `scripts/setup_models.py` with HTTPS host allowlist validation, `--check`, `--skip-piper`, `--models-dir`, and `--force` flags for fresh-clone ONNX bootstrapping (`silero_vad.onnx`, `openwakeword/`, optional Piper TTS).
  - Unit tests in `tests/unit/test_setup_models.py`.
  - GitHub Actions CI workflow (`.github/workflows/ci.yml`) covering `ruff`, `mypy --strict`, `check_zero_stubs.py --strict-dirs`, `pytest` on `windows-latest` and `ubuntu-latest`, plus `gitleaks` secret scanning.
  - OSS governance & community files: `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `.github/` issue/PR templates.
- **Cross-Platform Parity & Repo Hygiene:** Updated `SCHEMAS.json`, Windows, macOS, Linux, and Android spokes (`ToolRegistry.kt`, `OmniAccessibilityService.kt`, `ToolParityTest.kt`) to full 20-tool parity; ignored compiled `OMNI-VOICE.exe` in `.gitignore` while keeping launcher source and icon tracked; scrubbed personal user paths from unit test fixtures.

## [2.2.0] - 2026-11-30

### Added
- **Universal OS Navigation & Window Control (18 Universal MCP Tools):**
  - `input.shortcut`: OS window snapping, virtual desktops, tab/navigation, and safe editing shortcuts across all 4 OSes (`navigation.py`, `ax_bridge.py`, `input_control.py`, `ToolRegistry.kt`).
  - `input.scroll`: Smooth directional wheel/pointer scrolling (`up`, `down`, `left`, `right`) on the active window or pane.
  - Enhanced Focus Guard meeting/fullscreen protection and Operator Console quick actions.

## [2.1.0] - 2026-11-30

### Added
- **Hands-Free Browser & Unicode Dictation (16 Universal MCP Tools):**
  - `browser.control` (`omni_mcp_windows/browser_control.py`): Cross-browser (Brave, Chrome, Edge, Firefox) YouTube search & autoplay, playback controls, tab switching, closed-tab recovery, blank private windows, bookmarks, and history.
  - `input.dictate` (`omni_mcp_windows/dictation.py`): Direct Unicode keyboard typing without overwriting clipboard contents, guarded by Tier-2 confirmation on `pressEnter=true` and Tier-3 hard blocks on shells, terminals, password inputs, and sensitive windows.

## [2.0.0] - 2026-11-29

### Added
- **Hinglish & English Persona + SQLite Persistent Memory:** Built-in Tier-1 `memory.remember` and `memory.recall` tools (`core_hub/hub_tools.py`), SQLite WAL memory CRUD, and Operator Console memory management panel.
- **Windows System Tray Daemon (`scripts/tray_app.py`):** Background tray controller with live state icons (`IDLE`, `LISTENING`, `SPEAKING`, `MUTED`, `OFFLINE`), audio profile switching, cloud/offline toggle, and clean shutdown, integrated with `start_omni_voice.ps1 -Tray` and `scripts/install_windows_task.ps1`.
- **Android QR TLS Pairing (`core_hub/pairing.py`):** 5-minute TTL pairing window, LAN/Tailscale IPv4 discovery, SHA-256 CA fingerprint verification, SVG QR rendering, and `scripts/generate_dev_certs.py` ECDSA P-256 CA/server/mTLS generator.
- **Resilient Live Reconnection & Audio Recovery:** Automatic WebSocket session resumption handle recovery, ephemeral token rotation, and PortAudio/WASAPI device drop recovery with exponential backoff.

## [1.0.0] - 2026-11-29

### Added
- **Core Hub & Gemini Live Voice Loop:** FastAPI Core Hub (`core_hub/app.py`, `orchestrator.py`, `live_client.py`) with `gemini-3.8-live` and `gemini-3.8-live-extended-thinking` routing, multi-key pool failover (`key_manager.py`), and `AdaptiveModelRouter`.
- **Sub-100ms Barge-In Audio Pipeline (`audio-pipeline/`):** `16 kHz` / `20 ms` / `640 B` PCM capture, `24 kHz` lock-free SPSC `RingBufferPCM`, `SileroOnnxVadBackend`, `OpenWakeWordOnnxBackend`, and 7-state `BargeInFsm`.
- **Offline Fallback Circuit Breaker:** Automatic failover to local `faster-whisper` + `Ollama` + `piper-tts` / Windows SAPI when offline or RTT exceeds `1500 ms`.
- **3-Tier Security Sandbox (`security-policy/`):** Deterministic `PolicyEngine`, 15-second CSPRNG `NonceManager`, `<untrusted_os_data>` prompt-injection sanitizer, fail-closed `PrivacyFilter`, canonical `path_guard`, and SHA-256 hash-chained `logs/actions.jsonl`.
- **Universal 4-OS MCP Spokes:** Initial 14 universal MCP tools defined in `SCHEMAS.json` and `shared-contracts/` across Windows (`stdio`), macOS (`stdio`), Linux (`stdio`), and Android (Streamable HTTP `/mcp`).
- **Dark Operator Console & Verification Suite:** Live `/ws/ui` Operator Console, `scripts/check_zero_stubs.py`, `scripts/benchmark_latency.py`, `scripts/health_check.py`, and adversarial red-team test suite.
