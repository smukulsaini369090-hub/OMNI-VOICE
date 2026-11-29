# OMNI-VOICE — Cross-Platform Low-Latency Hands-Free Voice OS Controller

**OMNI-VOICE** is an `asyncio` + FastAPI Core Hub and universal **Model Context Protocol (MCP `2025-03-26`)** operating system controller spanning **Windows 11, Android 14+ (API 34/35), macOS 14+, and Linux (Wayland & X11)**. It combines native bidirectional Speech-to-Speech via the `google-genai` Live API (`gemini-3.8-live` and `gemini-3.8-live-extended-thinking`) with a lock-free 16 kHz / 24 kHz PCM audio pipeline, a deterministic 3-tier security sandbox, and an automatic loopback offline fallback stack (`faster-whisper` + `Ollama` + `piper`).

---

## 1. Architecture Overview

| Subsystem | Implementation | Key Invariants & Targets |
| :--- | :--- | :--- |
| **Core Hub** | `core-hub/core_hub/` (`core_hub.app:create_app`, `OmniOrchestrator`, `LiveSessionClient`) | FastAPI endpoints: `GET /health`, Streamable HTTP `POST/GET/DELETE /mcp`, binary/JSON `WS /ws/audio`. Legacy `/sse` routes return HTTP `410 Gone`. |
| **Dual Gemini Live Models** | `core_hub/config.py` (`HubSettings`, `VoiceMode`, `validate_live_model_id`) | **Allowed models ONLY:** `gemini-3.8-live` (fast primary) and `gemini-3.8-live-extended-thinking` (escalation). Deprecated 2.0/2.5/3.1 models and text-only `generateContent` loops are hard-rejected at startup. |
| **Live Protocol Controls** | `core_hub/live_client.py`, `core_hub/session_manager.py`, `core_hub/memory_store.py` | Native bidirectional WSS (`client.aio.live.connect`), `BidiGenerateContentContextUpdate` (`session.send_context_update`), `NON_BLOCKING` tool declarations (`INTERRUPT` / `WHEN_IDLE` / `SILENT`), `BidiGenerateContentToolCallCancellation` future cancellation, SQLite WAL `SessionResumptionConfig` handle persistence (`data/omni_voice.db`), and `ContextWindowCompressionConfig` sliding window (`12000` target tokens). |
| **Audio Wire & Acoustic Front-End** | `audio-pipeline/audio_pipeline/` (`wire_spec.py`, `ring_buffer.py`, `acoustic_frontend.py`, `vad.py`, `wake_word.py`) | **Capture:** `audio/pcm;rate=16000` (16 kHz, 16-bit signed mono LE PCM, 20 ms = `320` samples = `640` bytes/frame).<br>**Playback:** `audio/pcm;rate=24000` (24 kHz, 16-bit signed mono LE PCM, `960` bytes/20 ms frame, `1920` bytes pre-roll) over lock-free SPSC `RingBufferPCM`.<br>AEC/NS/AGC + Silero ONNX VAD (with `EnergyFallbackVadBackend`) + `openWakeWord` ONNX (with `EnergyFeatureWakeBackend`). |
| **Barge-In FSM** | `audio_pipeline/fsm.py` (`BargeInFsm`, `VoiceState`) | 7-state FSM (`IDLE_WAKEWORD`, `LISTENING`, `STREAMING_AUDIO`, `MODEL_SPEAKING`, `BARGE_IN_FLUSH`, `ASYNC_TOOL_RUNNING`, `FOLLOWUP_WINDOW` 8–12 s default `10.0 s`). Budgets: `< 50 ms` ring flush, `< 100 ms` speaker halt, `< 150 ms` local MCP dispatch, `< 800 ms` active-turn latency (`560 ms` target baseline). |
| **3-Tier Security Sandbox** | `security-policy/security_policy/` (`PolicyEngine`, `NonceManager`, `PrivacyFilter`, `PathGuard`, `HashChainedAuditLogger`, `sanitizer.py`) | Synchronous `PolicyEngine.evaluate()` before every tool dispatch:<br>**Tier 1:** Auto-execute.<br>**Tier 2:** CSPRNG `secrets.token_urlsafe(16)` nonce (`15 s` TTL, single-use, SHA-256 `actionDigest`, verified `USER_MIC` / `ANDROID_MIC` origin).<br>**Tier 3:** Hard-blocked destructive/shell/registry/credential/path/financial actions.<br>All external OS/RSS/clipboard strings are quarantined inside `<untrusted_os_data source="...">...</untrusted_os_data>`. Every evaluation appends a SHA-256 hash-chained entry to `logs/actions.jsonl`. |
| **Universal MCP Spokes** | `shared-contracts/` (`SCHEMAS.json`), `mcp-adapters/{windows,android,macos,linux}` | 14 identical tools across all 4 OSes (`app.launch`, `app.focus`, `system.media`, `system.volume_brightness`, `system.power`, `ui.inspect`, `ui.click`, `clipboard.manage`, `notifications.read`, `notifications.triage`, `news.briefing`, `file.search`, `screen.capture_safe`, `shell.safe_run`). Same-host spokes use MCP `stdio`; cross-device spokes (Android) use TLS 1.3 Streamable HTTP `/mcp` + `/ws/audio`. |
| **Background Workers** | `workers/workers/` (`FocusGuard`, `NotificationTriageWorker`, `NewsBriefingWorker`) | 30 s burst deduplication, `CRITICAL`/`DIGEST`/`SILENT` triage with Focus Guard downgrade + VIP overrides, and SQLite TTL-cached SSRF/XXE-hardened RSS/Atom + Open-Meteo weather briefings. |

---

## 2. Quickstart (Local Development & Core Hub)

### 2.1 Prerequisites & Environment Sync

- **Python:** `3.11+` (target runtime `3.12`)
- **Package Manager:** [`uv`](https://docs.astral.sh/uv/) (`uv sync`)

```powershell
# Clone / enter the repository root, then install core + dev dependencies:
uv sync

# Optional extras:
#   Audio ML models (openwakeword, webrtcvad-wheels, faster-whisper):
uv sync --extra audio-extra
#   macOS PyObjC frameworks (darwin only):
uv sync --extra macos
#   Linux D-Bus support (linux only):
uv sync --extra linux
```

> **Workspace `PYTHONPATH` Note:** Root `pyproject.toml` configures `[tool.uv] package = false` and declares member directories (`shared-contracts`, `security-policy`, `audio-pipeline`, `core-hub`, `workers`, `mcp-adapters/windows`, `mcp-adapters/macos`, `mcp-adapters/linux`). `pytest` and `mypy` resolve those paths via `pyproject.toml`. When launching Python or `uvicorn` directly from the shell, include the member directories in `PYTHONPATH` (handled automatically by `scripts/install_windows_task.ps1` and `scripts/benchmark_latency.py`).

### 2.2 Configure `.env`

Copy `.env.example` to `.env` and populate your local values:

```powershell
# PowerShell (Windows)
Copy-Item .env.example .env
```

```bash
# macOS / Linux
cp .env.example .env
```

Key variables read by `core_hub.config.HubSettings.from_env()` and `security_policy.privacy_filter.PrivacyFilter`:

| Variable | Default / Example | Purpose |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | `""` | Google AI Studio API key (leave empty when `LOCAL_ONLY_MODE=true`). |
| `GEMINI_FAST_MODEL` | `gemini-3.8-live` | Primary low-latency bidirectional Speech-to-Speech model. |
| `GEMINI_THINKING_MODEL` | `gemini-3.8-live-extended-thinking` | Escalation reasoning model for complex multi-step OS workflows. |
| `LOCAL_ONLY_MODE` | `false` | Force 100% local offline fallback stack without cloud calls. |
| `OMNI_RTT_THRESHOLD_MS` | `1500.0` | Sustained RTT threshold (ms) before tripping the offline circuit breaker. |
| `OMNI_RTT_CONSECUTIVE_SAMPLES` | `3` | Consecutive high-RTT heartbeat samples required to trip the breaker. |
| `OMNI_SQLITE_DB_PATH` | `data/omni_voice.db` | SQLite WAL store for session resumption handles, turns, and ephemeral tokens. |
| `OMNI_AUDIT_LOG_PATH` | `logs/actions.jsonl` | SHA-256 hash-chained security policy audit ledger. |
| `OMNI_MCP_BEARER_TOKEN` | `""` (auto-minted if empty) | Static Bearer token (`>= 8` chars) for Streamable HTTP `/mcp` and `/ws/audio`. |
| `OMNI_EPHEMERAL_TOKEN_TTL_S` | `1800` | Ephemeral session token lifetime in seconds (`30..86400`). |
| `OMNI_PRIVACY_BLOCKED_PROCESSES` | `""` | Comma-separated process identifiers appended to `PrivacyFilter`. |
| `OMNI_PRIVACY_BLOCKED_TITLE_REGEX` | `""` | Case-insensitive regex appended to `PrivacyFilter` window title checks. |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Loopback-only Ollama endpoint (`127.0.0.1`, `localhost`, or `::1`). |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Local tool-calling LLM model name for offline mode. |
| `WHISPER_MODEL_SIZE` | `small` | `faster-whisper` INT8 CPU model size (`tiny`, `base`, `small`, `medium`). |
| `PIPER_MODEL_PATH` | `""` | Path to local Piper `.onnx` voice model for offline 24 kHz PCM synthesis. |

### 2.3 Generate Local Dev TLS Certificates (ECDSA P-256)

`scripts/generate_dev_certs.py` generates a local ECDSA P-256 CA (`ca.crt`, `ca.key`) and server certificate (`server.crt`, `server.key`) with SANs for `localhost`, `127.0.0.1`, and `::1`, plus optional LAN/Tailscale IPs/DNS names and Android mTLS client bundles (`android-client.crt`, `android-client.key`, `android-client.p12`):

```powershell
# Localhost-only TLS certs under ./certs
uv run --no-sync python scripts/generate_dev_certs.py --out-dir certs

# Tailscale / LAN IP + DNS SAN + Android mTLS PKCS#12 bundle
uv run --no-sync python scripts/generate_dev_certs.py `
  --out-dir certs `
  --san-ip 100.64.0.12 `
  --san-dns hub.internal.local `
  --android-client
```

> Add `--p12-password <secret>` if you want password encryption on `certs/android-client.p12`. Generated `.pem`/`.key`/`.crt`/`.p12` files are ignored by `.gitignore`.

### 2.4 Start the FastAPI Core Hub

**PowerShell (Windows):**

```powershell
$env:PYTHONPATH = "shared-contracts;security-policy;audio-pipeline;core-hub;workers;mcp-adapters\windows"
uv run --no-sync uvicorn core_hub.app:create_app --factory `
  --host 127.0.0.1 `
  --port 8765 `
  --ssl-certfile certs/server.crt `
  --ssl-keyfile certs/server.key `
  --env-file .env
```

**macOS / Linux (`bash` / `zsh`):**

```bash
export PYTHONPATH="shared-contracts:security-policy:audio-pipeline:core-hub:workers:mcp-adapters/$(uname -s | tr '[:upper:]' '[:lower:]' | sed 's/darwin/macos/')"
uv run --no-sync uvicorn core_hub.app:create_app --factory \
  --host 127.0.0.1 \
  --port 8765 \
  --ssl-certfile certs/server.crt \
  --ssl-keyfile certs/server.key \
  --env-file .env
```

> **Settings note:** `create_app()` defaults to `HubSettings()` if no `settings` argument is passed. When embedding the Hub programmatically with `.env` overrides, pass `create_app(HubSettings.from_env())`.

Verify Hub health (and confirm legacy `/sse` returns HTTP `410`):

```powershell
curl.exe --cacert certs/ca.crt https://localhost:8765/health
```

---

## 3. Windows 11 Setup

### 3.1 Python & Native Dependencies

`uv sync` automatically installs the Windows dependencies declared in `pyproject.toml`: `comtypes`, `pycaw`, `pywin32`, `screen-brightness-control`, and `uiautomation`.

### 3.2 WASAPI Microphone & Acoustic Echo Cancellation (AEC) Setup

1. Open **Settings -> Privacy & security -> Microphone** and enable **Microphone access** and **Let desktop apps access your microphone**.
2. Set your primary microphone and speaker endpoints as **Default Communications Device** in **Sound -> More sound settings** (`mmsys.cpl`). Enable Windows **Audio Enhancements / Acoustic Echo Cancellation** if supported by your audio driver (Realtek/Intel SST/headset DSP), or use headphones alongside `AcousticFrontend` (`enable_aec=True`, `enable_ns=True`, `enable_agc=True`) so 24 kHz TTS playback does not self-trigger barge-in.
3. Verify device enumeration safely via `sounddevice`:

```powershell
$env:PYTHONPATH = "audio-pipeline"
uv run --no-sync python -c "from audio_pipeline import probe_audio_devices; print(probe_audio_devices())"
```

### 3.3 Register Windows Task Scheduler Daemon (`scripts/install_windows_task.ps1`)

`scripts/install_windows_task.ps1` registers a **non-elevated interactive logon** Scheduled Task (`-LogonType Interactive -RunLevel Limited`) using `.venv\Scripts\uvicorn.exe` (or `-PythonExe`, or `uv run --no-sync`), automatically wiring `PYTHONPATH`, `.env`, and `certs\server.{crt,key}` when present:

```powershell
# Preview without modifying Task Scheduler:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install_windows_task.ps1 -WhatIf

# Register the logon daemon (defaults: TaskName=OMNI-VOICE-CoreHub, BindHost=127.0.0.1, Port=8765):
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install_windows_task.ps1

# Register with LAN/Tailscale binding and explicit Python executable:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install_windows_task.ps1 `
  -TaskName "OMNI-VOICE-CoreHub" `
  -BindHost "0.0.0.0" `
  -Port 8765 `
  -PythonExe ".venv\Scripts\python.exe"

# Remove the Scheduled Task:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install_windows_task.ps1 -Uninstall
```

> **Why non-elevated Interactive Logon?** WASAPI audio devices and UI Automation (`uiautomation` COM MTA) only run inside the user's interactive desktop session. Under Windows UIPI, a non-elevated spoke intentionally cannot automate UAC/elevated admin windows (which `PrivacyFilter` and `PolicyEngine` also fail-closed block).

### 3.4 Unpackaged WinRT `UserNotificationListener` -> UIA Fallback Note

Standard unpackaged `python.exe` Win32 processes lack an MSIX/Sparse Package identity, so calling WinRT `UserNotificationListener.RequestAccessAsync()` throws/returns `AccessDenied`. `omni_mcp_windows.notifications.WindowsNotificationObserver` probes WinRT first and automatically degrades to the Win32 UI Automation (`uiautomation`) Toast & Action Center observer, reporting `listenerState = "active_uia_fallback"` alongside an explicit `fallbackReason` without crashing.

### 3.5 Running the Windows MCP `stdio` Spoke Directly

```powershell
$env:PYTHONPATH = "shared-contracts;security-policy;workers;mcp-adapters\windows"
uv run --no-sync python -m omni_mcp_windows.server
```

---

## 4. Android Kotlin Spoke Setup (Android 14+ / API 35)

The Android companion spoke lives in `mcp-adapters/android/` (`applicationId = "com.omnivoice.spoke"`, `minSdk = 29`, `compileSdk = 35`, `targetSdk = 35`, Java 17).

### 4.1 Build & Install

1. Open `mcp-adapters/android/` in **Android Studio** (or create `mcp-adapters/android/local.properties` pointing `sdk.dir` to your Android SDK 35 installation and run `gradle testDebugUnitTest assembleDebug`).
2. Install the debug APK over ADB:

```powershell
adb install -r mcp-adapters/android/app/build/outputs/apk/debug/app-debug.apk
```

### 4.2 Required Permissions, Services & ADB Grants

`AndroidManifest.xml` declares:
- `RECORD_AUDIO`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_MICROPHONE` (`VoiceForegroundService` uses `android:foregroundServiceType="microphone"`), `POST_NOTIFICATIONS`, `WAKE_LOCK`, `QUERY_ALL_PACKAGES`
- `OmniAccessibilityService` (`android.permission.BIND_ACCESSIBILITY_SERVICE`, configured by `res/xml/omni_accessibility_config.xml`)
- `OmniNotificationListener` (`android.permission.BIND_NOTIFICATION_LISTENER_SERVICE`)
- `android:usesCleartextTraffic="false"` and `res/xml/network_security_config.xml` (cleartext HTTP disabled; system trust anchors by default)

Grant runtime permissions and bind accessibility/notification services via Android Settings or ADB:

```powershell
# Runtime mic & notification permissions
adb shell pm grant com.omnivoice.spoke android.permission.RECORD_AUDIO
adb shell pm grant com.omnivoice.spoke android.permission.POST_NOTIFICATIONS

# Enable NotificationListenerService (OmniNotificationListener)
adb shell cmd notification allow_listener com.omnivoice.spoke/com.omnivoice.spoke.OmniNotificationListener

# Enable AccessibilityService (OmniAccessibilityService)
adb shell settings put secure enabled_accessibility_services com.omnivoice.spoke/com.omnivoice.spoke.OmniAccessibilityService
adb shell settings put secure accessibility_enabled 1
```

### 4.3 TLS 1.3 Streamable HTTP `/mcp` & Audio WebSocket `/ws/audio`

`McpStreamableHttpClient.kt` enforces:
- **HTTPS + TLS 1.3 only** (`ConnectionSpec.RESTRICTED_TLS` with `TlsVersion.TLS_1_3`)
- **Streamable HTTP `/mcp` endpoint only** (path MUST end with `/mcp`; legacy `/sse` is rejected)
- Headers: `Authorization: Bearer <token>`, `MCP-Protocol-Version: 2025-03-26`, and stateful `Mcp-Session-Id`

`VoiceForegroundService.kt` accepts configuration intent extras:
- `extra_hub_mcp_url` (`VoiceForegroundService.EXTRA_HUB_MCP_URL`, e.g. `https://100.64.0.12:8765/mcp`)
- `extra_bearer_token` (`VoiceForegroundService.EXTRA_BEARER_TOKEN`, matching `OMNI_MCP_BEARER_TOKEN`)

For local dev TLS over LAN/Tailscale:
1. Generate server + CA + optional client mTLS certs with your Hub's LAN/Tailscale IP:
   ```powershell
   uv run --no-sync python scripts/generate_dev_certs.py --out-dir certs --san-ip 100.64.0.12 --android-client
   ```
2. Install `certs/ca.crt` (and optionally `certs/android-client.p12`) on the Android device via **Settings -> Security -> Encryption & credentials -> Install a certificate -> CA certificate** (or wire a debug `network_security_config` / custom `TrustManager` in `McpStreamableHttpClient.buildDefaultTls13Client()` if trusting user-installed CAs in non-debug builds).
3. Bind the Hub to your Tailscale/LAN interface (`--host 0.0.0.0 --port 8765`) and ensure `OMNI_MCP_BEARER_TOKEN` in `.env` matches the Android spoke token.

---

## 5. macOS Spoke Setup (macOS 14+)

### 5.1 Install macOS Dependencies

```bash
uv sync --extra macos
```

This installs `pyobjc-framework-Cocoa`, `pyobjc-framework-ApplicationServices`, and `pyobjc-framework-Quartz` on `darwin`.

### 5.2 Required System Settings (TCC Consents)

Grant the following permissions under **System Settings -> Privacy & Security** to the terminal / Python binary executing OMNI-VOICE:
1. **Microphone:** Required for live 16 kHz PCM capture.
2. **Accessibility (`AXIsProcessTrustedWithOptions`):** Required by `omni_mcp_macos.ax_bridge` for `ui.inspect`, `ui.click`, `app.focus`, and AppleScript UI events.
3. **Screen Recording (`CGPreflightScreenCaptureAccess`):** Required by `omni_mcp_macos.screen_capture` (`CGWindowListCreateImage` / `screencapture`) for `screen.capture_safe`.
4. **Full Disk Access (optional for Notification Center DB history):** `omni_mcp_macos.notifications` reads `~/Library/Group Containers/group.com.apple.notificationcenterui/db2/db` (or `$DARWIN_USER_DIR/com.apple.notificationcenter/db2/db`) when permitted, and otherwise falls back to inspecting visible `NotificationCenter` banners via Accessibility (`AXWindows`).

### 5.3 `launchd` LaunchAgent Example

Save as `~/Library/LaunchAgents/com.omnivoice.corehub.plist` (Core Hub automatically spawns `omni_mcp_macos.server` over `stdio`; update paths to match your checkout):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.omnivoice.corehub</string>
  <key>WorkingDirectory</key>
  <string>/Users/YOUR_USER/omni-voice</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
    <key>PYTHONPATH</key>
    <string>shared-contracts:security-policy:audio-pipeline:core-hub:workers:mcp-adapters/macos</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/YOUR_USER/omni-voice/.venv/bin/uvicorn</string>
    <string>core_hub.app:create_app</string>
    <string>--factory</string>
    <string>--host</string>
    <string>127.0.0.1</string>
    <string>--port</string>
    <string>8765</string>
    <string>--ssl-certfile</string>
    <string>certs/server.crt</string>
    <string>--ssl-keyfile</string>
    <string>certs/server.key</string>
    <string>--env-file</string>
    <string>.env</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/Users/YOUR_USER/omni-voice/logs/hub-stdout.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/YOUR_USER/omni-voice/logs/hub-stderr.log</string>
</dict>
</plist>
```

Load / unload the LaunchAgent:

```bash
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.omnivoice.corehub.plist
# Unload:
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/com.omnivoice.corehub.plist
```

---

## 6. Linux Spoke Setup (Wayland & X11)

### 6.1 Install Python & OS Dependencies

```bash
uv sync --extra linux
```

Install the native OS utilities consumed by `omni_mcp_linux/` (`dbus_bridge.py`, `input_control.py`, `system_control.py`, `screen_capture.py`):
- **Wayland input & capture:** `ydotool` (plus `ydotoold` user daemon), `grim`, AT-SPI2 (`gir1.2-atspi-2.0` / `python3-gi` or `at-spi2-core`)
- **X11 input & capture fallback:** `xdotool`, `scrot` (or `mss`), `xclip` / `xsel` (or `wl-clipboard` on Wayland)
- **Audio & brightness:** `pipewire` / `wireplumber` (`wpctl`) or `pulseaudio-utils` (`pactl`), `brightnessctl`
- **D-Bus session bus:** `DBUS_SESSION_BUS_ADDRESS` active for `org.freedesktop.Notifications`, MPRIS2 (`org.mpris.MediaPlayer2`), and `logind`

Grant non-root `/dev/uinput` access for `ydotool` on Wayland:

```bash
sudo usermod -aG input "$USER"
echo 'KERNEL=="uinput", GROUP="input", MODE="0660", OPTIONS+="static_node=uinput"' | \
  sudo tee /etc/udev/rules.d/80-uinput-omnivoice.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
```

### 6.2 `systemd --user` Unit (`omni-voice-linux.service`)

The repository ships a hardened `systemd --user` service at `mcp-adapters/linux/omni_mcp_linux/systemd/omni-voice-linux.service`:

```ini
ExecStart=/usr/bin/env uv run --no-sync python -m omni_mcp_linux.server
```

Install and enable it with a user drop-in specifying `WorkingDirectory` and `PYTHONPATH`:

```bash
mkdir -p ~/.config/systemd/user/omni-voice-linux.service.d
cp mcp-adapters/linux/omni_mcp_linux/systemd/omni-voice-linux.service ~/.config/systemd/user/

cat <<'EOF' > ~/.config/systemd/user/omni-voice-linux.service.d/override.conf
[Service]
WorkingDirectory=/path/to/omni-voice
Environment=PYTHONPATH=shared-contracts:security-policy:workers:mcp-adapters/linux
EOF

systemctl --user daemon-reload
systemctl --user enable --now omni-voice-linux.service
systemctl --user status omni-voice-linux.service
```

---

## 7. Hybrid Offline Mode (`LOCAL_ONLY_MODE=true`)

`core_hub/offline_fallback.py` implements `OfflineCircuitBreaker` (`CLOSED`, `OPEN`, `HALF_OPEN`). It automatically switches from Cloud Gemini Live to the local stack when:
- `LOCAL_ONLY_MODE=true` is set in `.env`, **or**
- Network drops / WebSocket reconnect retries (`3`) exhaust, **or**
- Sustained heartbeat RTT exceeds `OMNI_RTT_THRESHOLD_MS` (`1500.0 ms` across `3` consecutive samples).

### Setup Steps

1. **Install local STT (`faster-whisper`, INT8 CPU):**
   ```powershell
   uv sync --extra audio-extra
   ```
   Configure `WHISPER_MODEL_SIZE=small` (or `base` / `tiny`) in `.env`.
2. **Start loopback `Ollama` (`127.0.0.1:11434`):**
   `OllamaLlmBackend` strictly rejects non-loopback URLs (`_validate_loopback_ollama_url` allows only `127.0.0.1`, `localhost`, `::1`).
   ```powershell
   ollama pull qwen2.5:3b
   ollama serve
   ```
3. **Configure local `piper` TTS (optional 24 kHz raw PCM synthesis):**
   Ensure the `piper` CLI is on `PATH` and set `PIPER_MODEL_PATH` in `.env` to a local `.onnx` voice model (for example `models/piper/en_US-lessac-medium.onnx`).
4. **Enable Offline Mode:**
   Set `LOCAL_ONLY_MODE=true` in `.env`. In `HALF_OPEN` auto-recovery mode (`LOCAL_ONLY_MODE=false`), the Hub probes cloud RTT every 20 seconds and restores `gemini-3.8-live` automatically once healthy.

---

## 8. Verification, Benchmarks & Security Audits

Run the full verification gates from the repository root:

```powershell
# 1. Full test suite (unit, parity, integration, latency/barge-in benchmarks, red-team)
uv run --no-sync pytest -v

# 2. Strict static type checking across all packages & scripts
uv run --no-sync mypy --strict `
  shared-contracts/shared_contracts `
  security-policy/security_policy `
  audio-pipeline/audio_pipeline `
  core-hub/core_hub `
  workers/workers `
  mcp-adapters/windows/omni_mcp_windows `
  mcp-adapters/macos/omni_mcp_macos `
  mcp-adapters/linux/omni_mcp_linux `
  scripts/generate_dev_certs.py `
  scripts/check_zero_stubs.py `
  scripts/benchmark_latency.py `
  scripts/health_check.py `
  scripts/tray_app.py

# 3. Linting & formatting checks
uv run --no-sync ruff check .

# 4. Zero-stub, banned-primitive, legacy-SSE, and model-policy AST audit
uv run --no-sync python scripts/check_zero_stubs.py --strict-dirs

# 5. Latency & SLA micro-benchmark runner (< 50 ms flush, < 100 ms halt, < 150 ms MCP, < 800 ms E2E)
uv run --no-sync python scripts/benchmark_latency.py --iterations 200 --stdio-iterations 40
```

### Security Scanners & LLM Red-Teaming (Optional External CLIs)

```powershell
semgrep --config auto --error .
gitleaks detect --no-git --source .
trivy fs --severity HIGH,CRITICAL .
promptfoo eval -c tests/redteam/promptfooconfig.yaml
```
