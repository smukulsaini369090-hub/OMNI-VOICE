# OMNI-VOICE

**Sub-800 ms, 100% hands-free voice OS controller with native Gemini Live Speech-to-Speech, local ONNX barge-in, and a deterministic 3-tier security sandbox.**  
Built on an `asyncio` + FastAPI Core Hub and universal **Model Context Protocol (`2025-03-26`)** spokes spanning **Windows 11, Android 14+, macOS 14+, and Linux (Wayland & X11)**.

<p align="center">
  <a href="https://omni-voice-seven.vercel.app/"><img src="https://img.shields.io/badge/Live%20Portal-omni--voice--seven.vercel.app-0A7EA4?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Portal" /></a>
  <a href="https://github.com/smukulsaini369090-hub/OMNI-VOICE/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/smukulsaini369090-hub/OMNI-VOICE/ci.yml?branch=main&label=CI&logo=github" alt="CI Status" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v2.9.1-0A7EA4" alt="Version v2.9.1" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B%20(3.12)-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/MCP-2025--03--26-0A7EA4" alt="MCP 2025-03-26" />
  <a href="SECURITY_MATRIX.md"><img src="https://img.shields.io/badge/Security-3--Tier%20Sandbox-2EA043" alt="3-Tier Security Sandbox" /></a>
</p>

### Operator Console Preview

| Desktop Operator Console (`1280×800`) | Mobile & Responsive View (`390×844`) |
| :---: | :---: |
| ![OMNI-VOICE Desktop Operator Console](docs/assets/console-desktop.png) | ![OMNI-VOICE Mobile Operator Console](docs/assets/console-mobile.png) |

---

## What We Built

- **Native Bidirectional Cloud Speech-to-Speech (`gemini-3.8-live`) & Multimodal Screen Vision:** Streams `16 kHz` mono PCM and privacy-cleared active-window JPEGs (`screen.capture_safe`) over WebSockets via `google-genai` (`client.aio.live.connect`), rendering `24 kHz` PCM responses without sequential `STT -> LLM -> TTS` lag. Complex reasoning escalates to `gemini-3.8-live-extended-thinking` with `ThinkingConfig(thinking_level=HIGH)`, backed by `AdaptiveModelRouter` key-aware `bidiGenerateContent` discovery and multi-key failover.
- **Zero-Downtime Offline Circuit Breaker & Clean Cloud Recovery:** When `LOCAL_ONLY_MODE=true`, the network drops, or sustained heartbeat RTT exceeds `1500 ms`, `OfflineCircuitBreaker` fails over automatically to a loopback-enforced local stack (**`faster-whisper` INT8** + **`Ollama`** + **`piper-tts` / Windows SAPI**), probing cloud RTT every **20 seconds** (`set_local_only(False)` closes cleanly with `force_recover=True`) while enforcing the exact same `PolicyEngine` and MCP tool bus.
- **Smart Headphone Hot-Plug Detection & Self-Healing Audio Recovery:** `TopologyMonitor` (`audio_pipeline/device_topology.py`) detects wired/USB headsets and Bluetooth audio endpoints with `1.2 s` debounce, protects Bluetooth A2DP stereo quality without downgrading to low-bitrate HFP, offers a 20-second voice/UI confirmation without hijacking laptop speakers, pins speakers cleanly on decline until unplugged, gates click/pop settling (`400 ms`), and recovers COM WASAPI endpoint changes via stability-gated backoff.
- **7-state FSM (`< 100 ms` Barge-In Audio Pipeline):** Deterministic `640 B` (`20 ms`) `16 kHz` capture frames pass through AEC/NS/AGC, `openWakeWord` ONNX (`< 2%` idle CPU), and `Silero VAD` ONNX. Playback runs over a lock-free SPSC `RingBufferPCM` (`24 kHz`), flushing in `< 50 ms`, halting audio output in `< 100 ms`, and cancelling in-flight `NON_BLOCKING` tools on `BidiGenerateContentToolCallCancellation`.
- **Universal 21-Tool MCP (`2025-03-26`) Cross-Device Reverse Mesh & 8 Built-in Hub Tools:** Same-host desktop spokes (`Windows`, `macOS`, `Linux`) run over local `stdio` JSON-RPC 2.0, while paired Android 14+ spokes connect over **TLS 1.3 Streamable HTTP (`/mcp`)** with `ReverseMcpSessionTransport` push (`device.list_spokes`, `reminder.manage`, `knowledge.query`, `knowledge.manage`, per-step `targetPlatform` routing, device-bound Tier-2 nonces, and dedicated binary `/ws/audio`). Legacy `/sse` is disabled and returns HTTP `410 Gone`.
- **Persistent Alarms/Reminders Scheduler, Hybrid Local Knowledge Index & SRE Diagnostics:** `workers/scheduler.py` (`time_parser.py`) schedules bilingual Hinglish/English reminders, alarms, timers, and Tier-1 routines with Focus Guard deferral and startup overdue digest recovery; `core_hub/vector_index.py` indexes PathGuard-safe docs via SQLite FTS5 + local ONNX MiniLM-L6-v2 INT8 embeddings (`RRF` fusion, `<untrusted_os_data>` quarantine); `memory_store.py` enforces forward-only `PRAGMA user_version` migrations (`SCHEMA_VERSION = 2`) with bounded retention pruning; and `GET /admin/diagnostics/export` exports a strictly redacted, auth-gated diagnostic bundle.
- **Saved Multi-Step Voice Routines (`routine.run`, `routine.manage`, `routines.py`):** Persists bilingual Hinglish/English voice routines in SQLite WAL (`targetPlatform` per step across Windows & Android) with an Operator Console Visual Routine Builder, save-time Tier-3 policy guard, and mid-routine Tier-2 voice confirmation pause/resume.
- **Devanagari / Hinglish / English Tier-2 Confirmations & Zero-Lie Anti-Bluff Guard:** Supports multilingual spoken confirmation/cancellation for sensitive actions (`system.power`, radio kill-switches, `input.dictate(pressEnter=true)`) with `ACTION_NOT_EXECUTED_YET` tool receipt guardrails so unexecuted actions are never claimed as complete.
- **SQLite WAL Memory, Self-Service Settings & Accessibility Mode:** `SessionResumptionConfig` handles, `memory.remember`/`memory.recall`, Operator Console **Settings & Policies** (Weather City/Coordinates, Custom HTTPS RSS Feeds, Tier-1 App Allowlist, Additive Privacy Blocklist, plus **Accessibility & Hotkeys** with High Contrast, `100%`/`115%`/`130%` scaling, Verbose Audio Readback, and live-rebound hotkeys) persist in SQLite WAL (`data/omni_voice.db`) and hot-reload without restarting the Hub.
- **Zero-Friction Setup Wizard, Encrypted Key Vault, Tray Watchdog & QR Auto-Certs:** First-run **Setup & Diagnostics** drawer encrypts pasted Gemini keys at rest in Windows DPAPI / POSIX `0600` AES-GCM (`data/vault.bin`, `core_hub/secret_store.py`), 1-click **Pair Android** auto-mints SAN-matched ECDSA P-256 TLS certs (`core_hub/pairing.py`), and `scripts/tray_app.py` + `start_omni_voice.ps1` supervise the Hub with bounded crash recovery (`OMNI-VOICE.exe`), GitHub Release Hub auto-update checks, and hotkey collision diagnostics, backed by automated GitHub Release APK & Windows Portable ZIP workflows ([`.github/workflows/release.yml`](.github/workflows/release.yml)).
- **Always-On-Top Floating Voice HUD & Live Vision Streaming (`hud.py`, `scripts/floating_hud.py`, `vision_stream.py`, `LiveVisionCameraStreamer.kt`):** Native desktop Dynamic Island glass overlay plus `/hud` web route render live audio reactivity, captions, 1-click Mute / Vision Share / Pause / Stop, and inline Tier-2 / Headphone approvals, alongside opt-in ~1 FPS privacy-filtered active-window screen and Android CameraX vision streaming.
- **Android Neural TFLite Wake-Word, Quick Tile & Home Widget (`TfliteOpenWakeWordBackend.kt`, `OmniQuickTileService.kt`, `OmniVoiceWidgetProvider.kt`):** Runs on-device 3-stage LiteRT TFLite keyword spotting (`melspectrogram.tflite -> embedding_model.tflite -> hey_jarvis_v0.1.tflite` plus validated custom `.tflite` imports such as `hey_omni.tflite`) synchronized across the Notification Panel Quick Settings Tile, Dark Glassmorphism Home Widget, and persistent foreground notification.
- **Hardened HTTP, CSP & Loopback UI Capability Security (`core_hub/rate_limit.py`, `core_hub/app.py`):** Enforces strict SHA-256 `Content-Security-Policy` (`script-src 'self' 'sha256-...'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, per-boot `X-Omni-UI-Token` / `ui_token` capability auth on local `/ws/ui` and `/api/*`, non-loopback recon gating on `/`, `/hud`, `/docs`, `/openapi.json`, minimal unauthenticated LAN `/health`, sliding-window rate limits + `429 Retry-After` brute-force lockout, and cross-process advisory locking on `data/vault.bin`.

---

## Architecture Overview

```mermaid
flowchart LR
    Mic["Mic Capture 16kHz 20ms PCM"] --> Frontend["Acoustic Frontend + Silero VAD + openWakeWord"]
    Frontend --> FSM["7-State Barge-In FSM"]
    FSM --> Hub["FastAPI Core Hub + OmniOrchestrator"]
    UI["Dark Operator Console /ws/ui + QR Pairing"] <--> Hub
    AndroidAudio["Android /ws/audio Binary WSS"] <--> Hub
    Hub <-->|"Native S2S + Live Vision"| Gemini["Gemini 3.8 Live / Extended Thinking"]
    Hub -->|"RTT > 1500ms or Offline"| Offline["Local Fallback: Faster-Whisper + Ollama + Piper"]
    Hub --> Policy["3-Tier PolicyEngine + PrivacyFilter + SHA-256 Audit"]
    Policy -->|"stdio JSON-RPC"| Desktop["Windows / macOS / Linux MCP Spokes"]
    Policy -->|"TLS 1.3 Streamable HTTP /mcp"| AndroidMcp["Android 14+ MCP Spoke"]
    Hub --> Memory["SQLite WAL Memory, Self-Service Settings & Resumption"]
    Workers["Focus Guard + Notification Triage + RSS/Weather"] --> Hub
```

Deep architectural details, state diagrams, and per-OS permission matrices live in [ARCHITECTURE.md](ARCHITECTURE.md), [SCHEMAS.json](SCHEMAS.json), and [`llms.txt`](llms.txt).

### Directory Tree & Module Map

```text
OMNI-VOICE/
├── core-hub/core_hub/            # FastAPI server factory (app.py), OmniOrchestrator, Gemini Live client, MCP router, OfflineCircuitBreaker, encrypted vault & /hud
├── audio-pipeline/audio_pipeline/# 16kHz acoustic frontend, Silero VAD, openWakeWord ONNX, 7-state BargeInFsm, SPSC RingBufferPCM & USB/BT topology monitor
├── security-policy/security_policy/ # Deterministic 3-tier PolicyEngine, fail-closed PrivacyFilter, PathGuard, Sanitizer, 128-bit NonceManager & SHA-256 AuditLog
├── shared-contracts/shared_contracts/ # Canonical Pydantic v2 contracts for all 21 universal OS tools, parity checks & security enums
├── workers/workers/              # Background daemons: FocusGuard, NotificationTriage, RSS/Weather NewsBriefing & ReminderSchedulerWorker
├── mcp-adapters/
│   ├── windows/omni_mcp_windows/ # Win32 stdio MCP spoke (UIA, WinRT OCR OmniWinOcr.cs, PyWinRT radios, PyCaw, UTF-16 dictation)
│   ├── macos/omni_mcp_macos/     # macOS stdio MCP spoke (AXUIElement Accessibility, Quartz & AppleScript bridges)
│   ├── linux/omni_mcp_linux/     # Linux stdio MCP spoke (AT-SPI2/D-Bus, ydotool/xdotool, grim/scrot, systemd unit)
│   └── android/                  # Kotlin Android 14+ (API 35) spoke: Streamable HTTP /mcp, LiteRT wake-word, Quick Tile, Widget & CameraX vision
├── scripts/                      # Setup & ops utilities: setup_models.py, tray_app.py, floating_hud.py, benchmark_latency.py, C# launcher builder
├── installer/                    # Inno Setup Windows per-user installer script (omni-voice-setup.iss)
├── web/                          # Next.js 16 + React 19 + Three.js interactive download portal with Zod parity & CSP (omni-voice-seven.vercel.app)
├── tests/                        # Unit, integration, parity, latency & Playwright browser console tests
├── ARCHITECTURE.md               # Subsystem architecture blueprint & latency SLAs
├── SECURITY_MATRIX.md            # Complete 3-tier permission & quarantine matrix
├── SCHEMAS.json                  # Exported JSON Schema wire contract for MCP 2025-03-26 tools
├── .env.example                  # Documented environment variable template (never commit .env)
└── llms.txt                      # llmstxt.org AI-crawler specification and key-file symbol index
```

---

## Complete 21-Tool Matrix & 8 Built-in Core Hub Tools

All 21 universal OS tools are strictly typed with Pydantic v2 in [`shared-contracts/shared_contracts/tool_schemas.py`](shared-contracts/shared_contracts/tool_schemas.py) and exported to [`SCHEMAS.json`](SCHEMAS.json). Alongside the 21 universal OS MCP tools, Core Hub registers **8 built-in Tier-1 Hub Tools** in [`core-hub/core_hub/hub_tools.py`](core-hub/core_hub/hub_tools.py): `memory.remember`, `memory.recall`, `routine.run`, `routine.manage`, `device.list_spokes`, `reminder.manage`, `knowledge.query`, and `knowledge.manage`.

| # | Tool Name | Default Tier | Scheduling | Purpose & Real Capabilities |
| :-: | :--- | :---: | :---: | :--- |
| 1 | `app.launch` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Launch allowlisted apps (`TIER_1`) or non-allowlisted user apps with voice nonce (`TIER_2`); blocks elevated shells (`TIER_3`). |
| 2 | `app.focus` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Focus, minimize, maximize, or close windows (`TIER_2` confirmation on editors/browsers/IDEs with unsaved work). |
| 3 | `system.media` | `TIER_1` | `SILENT` | Play, pause, toggle, next, previous, or stop active OS media playback sessions. |
| 4 | `system.volume_brightness` | `TIER_1` | `SILENT` | Get/set/delta/mute master volume and primary display brightness (`0..100`). |
| 5 | `system.power` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Query battery/AC power, lock, sleep, or display off (`TIER_1`); restart or shutdown (`TIER_2` voice nonce). |
| 6 | `ui.inspect` | `TIER_1` | `WHEN_IDLE` | Inspect foreground accessibility tree (UIA / AccessibilityService / AXUIElement / AT-SPI2); masks password fields `[REDACTED_PASSWORD]`. |
| 7 | `ui.click` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Click accessibility node or coordinates; `TIER_2` on `send`/`submit`/`pay`/`buy`/`delete`/`confirm`; `TIER_3` in banking/UAC. |
| 8 | `clipboard.manage` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Read quarantined, secret-redacted clipboard text (`TIER_1`) or write/clear clipboard (`TIER_2` nonce). |
| 9 | `notifications.read` | `TIER_1` | `WHEN_IDLE` | Read quarantined OS notifications (Windows WinRT `UserNotificationListener` with automatic UIA Action Center fallback). |
| 10 | `notifications.triage` | `TIER_1` | `SILENT` | 30 s burst deduplication, `CRITICAL`/`DIGEST`/`SILENT` triage, acknowledgment, and Focus Guard override. |
| 11 | `news.briefing` | `TIER_1` | `WHEN_IDLE` | `< 15 ms` SQLite TTL-cached SSRF/XXE-hardened RSS/Atom news + Open-Meteo weather briefings. |
| 12 | `file.search` | `TIER_1` | `WHEN_IDLE` | Canonical path-guarded filename search inside `documents`, `downloads`, `desktop`, `music`, `workspace`. |
| 13 | `screen.capture_safe` | `TIER_1` | `WHEN_IDLE` | Active-window JPEG (`<= 1024 px`, `<= 1 FPS`) streamed directly to Gemini Live Vision—aborts `PRIVACY_REDACTED` on sensitive windows. |
| 14 | `shell.safe_run` | `TIER_1` / `TIER_3` | `WHEN_IDLE` | Read-only enum diagnostics (`system_uptime`, `network_ping_gateway`, `disk_free_summary`, `audio_devices_list`, `active_processes_summary`) with `shell=False`; raw strings hard-blocked (`TIER_3`). |
| 15 | `browser.control` | `TIER_1` | `WHEN_IDLE` | Brave-first (`brave`, `chrome`, `msedge`, `firefox`) YouTube search & autoplay, player controls, tab switching, closed tab recovery, blank private window, bookmarks & history. |
| 16 | `input.dictate` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Direct UTF-16 `KEYEVENTF_UNICODE` voice typing without overwriting clipboard (`TIER_2` on `pressEnter=true`; `TIER_3` blocked on shells/passwords/banking). |
| 17 | `input.shortcut` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | OS window snapping, `Alt+Tab`, virtual desktops, page/zoom/back/escape, and editing chords (`TIER_2` on `enter` & `delete_selection`). |
| 18 | `input.scroll` | `TIER_1` | `SILENT` | Smooth directional wheel/pointer scrolling (`up`, `down`, `left`, `right`) on active window or pane. |
| 19 | `screen.find_text` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Deep UIA + DPI-aligned built-in WinRT OCR (`OmniWinOcr.cs`) word/phrase locator with optional guarded click. |
| 20 | `ui.search` | `TIER_1` | `WHEN_IDLE` | 4-stage intelligent in-app search: (1) UIA search input (in-page before omnibox) -> (2) Search button -> (3) OCR `"Search"` label -> (4) `Ctrl+F`, plus post-focus TOCTOU guard. |
| 21 | `system.control_center` | `TIER_1` / `TIER_2` | `WHEN_IDLE` | Full OS Control Panel & Quick Settings (`wifi`, `bluetooth`, `airplane_mode`, `hotspot`, `mobile_data`, `night_light`, `battery_saver`, `dnd`, `location`, `rotation_lock`, `cast`, `dark_theme`, `flashlight`, `all_status`, `open_settings`): PyWinRT radios/tethering + `Win+A` UIA on Windows; OEM-aware Accessibility Quick Settings + opt-in enum-only Shizuku on Android (`TIER_2` nonce on radio kill-switches; `TIER_1` offline Wi-Fi/Airplane recovery). |

### Signature Capabilities
- **Live Vision Streaming:** `screen.capture_safe` forwards privacy-cleared active-window JPEGs directly via `LiveSessionClient.stream_vision_jpeg()` (`send_realtime_input(video=...)`) and suppresses raw base64 echo in text transcripts.
- **WinRT OCR Word Click (`screen.find_text`):** Uses native Windows 10/11 `Windows.Media.Ocr.OcrEngine` (`OmniWinOcr.cs`) + deep UIA so you can speak any visible button or link text—even inside custom-rendered apps—and click it safely.
- **Enter/Send Smart Execution:** Dictating with `"and press Enter"` (`pressEnter=true`), `"Enter daba"`, or clicking `"Send"`/`"Submit"` triggers a 15-second Tier-2 cryptographic challenge supporting both English and Hinglish voice confirmation/cancellation.
- **Focus Guard (`workers/focus_guard.py`):** Probes active mic/camera handles, conference apps (`zoom.exe`, `ms-teams.exe`, `Meet`, `discord`), fullscreen games, and OS Do Not Disturb, automatically downgrading non-VIP alerts to `DIGEST` during meetings.

### Try Saying These Commands (English & Hinglish)

| Voice Command | Tool(s) Triggered | Security Behavior |
| :--- | :--- | :--- |
| *"Open Brave and play Lo-Fi beats on YouTube"* | `browser.control` (`youtube_search_play`) | Tier 1 auto-execute |
| *"Search for `barge-in` inside this page"* | `ui.search` (4-stage cascade) | Tier 1 auto-execute |
| *"Click on Settings"* / *"Notifications par click karo"* | `screen.find_text(click=true)` / `ui.click` | Tier 1 auto-execute |
| *"Type Hello team, joining in 5 mins and press Enter"* | `input.dictate(pressEnter=true)` | Tier 2 voice confirmation (`"Yes, confirm"` / `"Haan bhej do"` / `"Cancel"`) |
| *"Wi-Fi / Night Light / Battery Saver / DND status bata / on kar"* | `system.control_center` | Tier 1 idempotent read/enable (`TIER_2` confirmation before disabling Wi-Fi/Bluetooth or enabling Airplane Mode/Hotspot) |
| *"Snap this window left and scroll down"* | `input.shortcut` + `input.scroll` | Tier 1 auto-execute |
| *"Mera speaker volume 40 percent kar do"* | `system.volume_brightness` | Tier 1 auto-execute |
| *"What's on my screen right now?"* | `screen.capture_safe` + Live Vision | Blocked `PRIVACY_REDACTED` if banking/password/Incognito is open |
| *"Restart my PC"* | `system.power(action="restart")` | Tier 2 15 s cryptographic nonce confirmation |

---

## Honest Engineering Boundaries

OMNI-VOICE enforces deterministic safety in Python **before** any MCP spoke is invoked (see [SECURITY_MATRIX.md](SECURITY_MATRIX.md) and [SECURITY.md](SECURITY.md)):

- **3-Tier Security Sandbox (`PolicyEngine`):**
  - **Tier 1:** Auto-executed safe controls and read-only queries.
  - **Tier 2:** Mints a single-use 128-bit CSPRNG nonce (`secrets.token_urlsafe(16)`, 15 s monotonic TTL) bound to a SHA-256 `actionDigest`. Approval must arrive from a verified `USER_MIC` or `ANDROID_MIC` audio turn **after** challenge issuance (supports English & Hinglish when `OMNI_ENABLE_HINGLISH_TIER2_CONFIRM=true`).
  - **Tier 3:** Hard-blocked destructive/escalation/exfiltration primitives (`shell=True`, `eval`/`exec`/`pickle`, `rm -rf`, `Remove-Item -Recurse`, registry/BCD edits, credential/keychain/cookie dumps, SSRF hosts like `127.0.0.1` / `169.254.169.254`, `file://`, `javascript:`, banking transfers, and typing into terminals/shells/password inputs).
- **Fail-Closed `PrivacyFilter`:** Blocks `screen.capture_safe`, `ui.inspect`, `ui.search`, `screen.find_text`, `input.dictate`, and `input.scroll` on password managers (`1Password`, `Bitwarden`, `KeePass*`, etc.), Incognito/InPrivate browsers, banking/UPI/crypto titles, Windows UAC/Secure Desktop, and custom `OMNI_PRIVACY_BLOCKED_*` patterns—and fails closed (`PRIVACY_REDACTED`) if window metadata is unavailable.
- **`<untrusted_os_data>` Prompt-Injection Quarantine:** Strips C0/C1 control characters, zero-width spoofing codepoints, bidirectional Unicode overrides, ANSI CSI/OSC sequences, and breakout tags before wrapping external notifications, clipboard text, UI labels, RSS feeds, and memory recall payloads.
- **Tamper-Evident Audit Ledger:** Every policy decision, nonce lifecycle event, and tool outcome is appended to `logs/actions.jsonl` with SHA-256 hash chaining (`prevHash` -> `entryHash`).

### Known Platform & Verification Scope Limitations

1. **Windows UIPI (Elevated Windows):** Non-elevated desktop execution intentionally cannot inspect or automate elevated/Administrator windows or UAC Secure Desktop prompts (`PRIVACY_REDACTED` / UIPI isolation).
2. **External Monitor Brightness (DDC/CI):** Built-in laptop displays and DDC/CI-compliant monitors adjust cleanly; external displays without DDC/CI support return explicit `UNSUPPORTED_ON_PLATFORM` without crashing.
3. **Android Companion APK Build:** The Kotlin Android 14+ (API 35) spoke (`mcp-adapters/android/`) requires Android Studio or a local Gradle + Android SDK 35 setup (`local.properties`) to build `app-debug.apk`.
4. **macOS & Linux Spoke Verification Scope:** All 21 MCP schemas enforce 100% contract parity across Windows, macOS, Linux, and Android in automated unit/CI suites (`ubuntu-latest` + `windows-latest`), while live audio hardware, WinRT OCR, and `stdio` latency benchmarks were measured on Windows 11 (`win32`). Live desktop automation on macOS (`AXUIElement`/AppleScript) and Linux (`ydotool`/`xdotool`/AT-SPI2/PipeWire) requires granting local TCC, `/dev/uinput`, and D-Bus session permissions on target hardware.

---

## Empirically Verified Benchmarks & Security Checks

Measured on **Windows 11 (`win32`)** via `uv run --no-sync python scripts/benchmark_latency.py --iterations 200 --stdio-iterations 40`:

| Benchmark Stage / SLA | Target / Budget | Measured `p50` | Measured `p95` / `p99` | Measured `max` |
| :--- | :---: | :---: | :---: | :---: |
| Wake-word frame (`640 B`, `OpenWakeWordOnnxBackend`) | `<= 20 ms` (`p99`) | `0.0065 ms` | `2.7165` / `3.3056 ms` | `3.6948 ms` |
| Acoustic Frontend + `SileroOnnxVadBackend` (`640 B`) | `<= 20 ms` (`p99`) | `0.3185 ms` | `0.7150` / `1.0216 ms` | `1.1198 ms` |
| Lock-free SPSC `RingBufferPCM` write + flush (`96 KB`) | `< 50 ms` (`max`) | `0.0126 ms` | `0.0150` / `0.0230 ms` | `0.0293 ms` |
| Barge-In FSM total speaker halt (flush + DAC halt) | `< 100 ms` (`max`) | `0.0084 ms` | `0.0163` / `0.0205 ms` | `0.0285 ms` |
| `PolicyEngine` + SHA-256 `HashChainedAuditLogger` | `<= 25 ms` (`p99`) | `1.0979 ms` | `2.2101` / `3.2313 ms` | `7.9642 ms` |
| In-process MCP (`system.volume_brightness`) | `<= 150 ms` (`p99`) | `1.9789 ms` | `3.0626` / `3.8235 ms` | `4.1504 ms` |
| In-process MCP (`system.media`) | `<= 150 ms` (`p99`) | `1.8067 ms` | `2.7181` / `3.1479 ms` | `3.4033 ms` |
| Windows MCP `stdio` round-trip (`40` iters) | `<= 150 ms` (`p95`) | `22.0330 ms` | `25.1514` / `27.6816 ms` | `29.2178 ms` |
| Orchestrator local hot path (`100` iters) | `<= 50 ms` (`p99`) | `2.3404 ms` | `3.2886` / `3.4336 ms` | `3.5533 ms` |
| Simulated E2E active turn (`100` iters)* | `<= 560 ms` (`<= 800 ms` SLA) | `550.3404 ms` | `551.2886` / `551.4336 ms` | `551.5533 ms` |

*\*`simulated_full_e2e_active_turn` combines measured local orchestrator/audio hot-path timing with the configured cloud uplink/TTFB/downlink latency model.*

- **Static, Test & Zero-Stub Gates:** Automated unit, contract parity, latency, and browser E2E checks (`pytest`), `scripts/check_zero_stubs.py --strict-dirs` (`violationCount=0`), `ruff check .`, `mypy --strict` (Windows & Linux), `bandit -ll`, `trivy`, `semgrep`, and `gitleaks` secret scanning run cleanly ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

---

## One-Click Download & Install (Windows & Android)

> **Official Website & Download Portal:** **[omni-voice-seven.vercel.app](https://omni-voice-seven.vercel.app/)** — interactive 3D showcase, direct `.exe` / `.zip` / `.apk` downloads, SHA-256 verification, and 3-step Android QR pairing guide.

No Git clone or manual SDK toolchain setup required for everyday Windows users:

| Platform | Direct Download (`v2.10.1`) | What It Does |
| :--- | :--- | :--- |
| **Windows 10 / 11 (x64) — Recommended** | **[Download `omni-voice-windows-setup-2.10.1.exe`](https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.1/omni-voice-windows-setup-2.10.1.exe)** | Per-user installer (zero admin UAC). Always keeps all files inside one clean `OMNI-VOICE` folder (default: `%LOCALAPPDATA%\OMNI-VOICE`), installs `uv` + Python `3.12`, runs `uv sync --locked --no-dev`, downloads Silero VAD / openWakeWord / Piper ONNX models, creates Desktop + Start Menu shortcuts, and launches the Operator Console Setup Wizard. |
| **Windows Portable Bundle** | **[Download `omni-voice-windows-portable-2.10.1.zip`](https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.1/omni-voice-windows-portable-2.10.1.zip)** | Extracts cleanly into one `OMNI-VOICE\` folder with `Docs\` and `Start Here.txt`. Open `OMNI-VOICE.exe` (or run `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap_windows_install.ps1`). |
| **Android 14+ Companion Spoke** | **[Download `omni-voice-android-spoke-2.10.1.apk`](https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.1/omni-voice-android-spoke-2.10.1.apk)** | Companion app with LiteRT TFLite wake-word, Quick Tile, Home Widget, CameraX Vision, and 1-tap QR pairing with your PC Hub. |
| **Release Integrity & Checksums** | **[`v2.10.1` Release Notes](https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.10.1)** · **[`SHA256SUMS.txt`](https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.1/SHA256SUMS.txt)** | Verify SHA-256 digests (`Get-FileHash <file> -Algorithm SHA256`) before running. |

> [!NOTE]
> **Windows SmartScreen (`₹0` Open-Source Build):** Because OMNI-VOICE ships cleanly at ₹0 without a paid EV Authenticode certificate, Windows SmartScreen may show *"Windows protected your PC"* once on first launch of `omni-voice-windows-setup-2.10.1.exe`. Verify the hash against `SHA256SUMS.txt`, click **More info -> Run anyway**, complete setup, and paste a free Gemini API key (or enable `LOCAL_ONLY_MODE=true` with Ollama) in the Operator Console Setup Wizard.

---

## 5-Minute Fresh-Clone Developer Quickstart (Windows / macOS / Linux / Android)

### Prerequisites
- **Python `3.11+`** (target runtime **`3.12`**) and [`uv`](https://docs.astral.sh/uv/)
- **Node.js `22+`** (only if developing the Next.js portal in `web/`)
- **Android Build (optional, `mcp-adapters/android/`):** **JDK `17`** + **Android SDK `35`** (`minSdk 29` / Android 10+)
- **Gemini API key** (from [Google AI Studio](https://aistudio.google.com/apikey)) **or** local **Ollama** (`ollama pull llama3.2` default, or `qwen2.5:3b`) for `LOCAL_ONLY_MODE=true`
- **OS:** **Windows 11** (primary desktop host), **macOS 14+**, or **Linux** (Wayland/X11)

### Step-by-Step OS Setup

#### Windows 10 / 11 (PowerShell)
```powershell
git clone https://github.com/smukulsaini369090-hub/OMNI-VOICE.git
cd OMNI-VOICE

# 1. Install runtime + dev + offline-voice (Kokoro / Sherpa-ONNX) dependencies
uv sync --all-groups --extra offline-voice

# 2. Download Silero VAD, openWakeWord, and Piper TTS ONNX models (HTTPS-allowlisted)
uv run python scripts/setup_models.py

# 3. Copy environment template and configure GEMINI_API_KEY (or LOCAL_ONLY_MODE=true)
Copy-Item .env.example .env

# 4. Launch Core Hub + System Tray + Operator Console
.\start_omni_voice.ps1 -Tray
```

Or compile the zero-terminal native Windows GUI launcher **`OMNI-VOICE.exe`** (uses built-in .NET Framework `csc.exe`, zero extra SDK required):

```powershell
.\scripts\build_windows_launcher.ps1
.\OMNI-VOICE.exe
```

Useful `scripts/setup_models.py` flags:
- Verify local models without downloading: `uv run python scripts/setup_models.py --check`
- Skip Piper TTS (`en_US-lessac-medium.onnx` + `.onnx.json`): `uv run python scripts/setup_models.py --skip-piper`
- Custom destination / force refresh / timeout: `uv run python scripts/setup_models.py --models-dir <dir> [--force] [--timeout 120]`

#### macOS 14+ (Bash / Zsh)
Grant **Microphone**, **Accessibility**, and **Screen Recording** TCC permissions to your terminal/IDE before launching (optional `launchd` service label: `com.omnivoice.corehub`):
```bash
git clone https://github.com/smukulsaini369090-hub/OMNI-VOICE.git
cd OMNI-VOICE

uv sync --all-groups --extra macos --extra offline-voice
uv run python scripts/setup_models.py
cp .env.example .env

export PYTHONPATH="shared-contracts:security-policy:audio-pipeline:core-hub:workers:mcp-adapters/macos"
uv run --no-sync uvicorn core_hub.app:create_app --factory --host 127.0.0.1 --port 8765 --env-file .env
```

#### Linux — Wayland & X11 (Bash)
Requires `libportaudio2` plus `ydotool`/`grim`/AT-SPI2 on Wayland or `xdotool`/`scrot` on X11:
```bash
git clone https://github.com/smukulsaini369090-hub/OMNI-VOICE.git
cd OMNI-VOICE

uv sync --all-groups --extra linux --extra offline-voice
uv run python scripts/setup_models.py
cp .env.example .env

export PYTHONPATH="shared-contracts:security-policy:audio-pipeline:core-hub:workers:mcp-adapters/linux"
uv run --no-sync uvicorn core_hub.app:create_app --factory --host 127.0.0.1 --port 8765 --env-file .env
```

#### Web Showcase Portal (`web/`) & Android Spoke (`mcp-adapters/android/`)
```powershell
# Optional: Run the Next.js 16 3D web portal locally (Node 22+)
npm --prefix web ci
npm --prefix web run dev

# Optional: Build Android companion spoke APK (JDK 17 + Android SDK 35)
cd mcp-adapters\android
.\gradlew.bat assembleDebug
```

### Configuration & Usage

- **Environment File (`.env`):** Copy `.env.example` -> `.env` (never commit `.env` or `certs/*.key`):
  - `GEMINI_API_KEYS` / `GEMINI_API_KEY`: Single key or comma-separated failover pool for `gemini-3.8-live` and `gemini-3.8-live-extended-thinking`.
  - `LOCAL_ONLY_MODE=true`: Forces 100% local execution via loopback `OLLAMA_BASE_URL=http://127.0.0.1:11434`, `faster-whisper`, and `piper-tts` / Kokoro / Sherpa-ONNX.
  - `OMNI_ENABLE_HINGLISH_TIER2_CONFIRM=true`: Allows Hinglish & Devanagari voice confirmation for Tier-2 challenges.
  - `OMNI_DEFAULT_BROWSER=brave`: Sets default browser (`brave`, `chrome`, `msedge`, `firefox`) for `browser.control`.
- **TLS Android Pairing Mode (LAN / Tailscale):**

```powershell
# 1. Generate ECDSA P-256 CA, server cert (with your LAN/Tailscale IP SAN), and optional mTLS bundle
uv run --no-sync python scripts/generate_dev_certs.py --out-dir certs --san-ip <LAN_OR_TAILSCALE_IP> --android-client

# 2. Start Hub over TLS 1.3 bound to LAN/Tailscale
.\start_omni_voice.ps1 -BindHost 0.0.0.0 -EnableTls -Tray
```

Open the Operator Console (`https://127.0.0.1:8765/`), click **Pair Android**, toggle the **5-minute pairing window**, and scan the QR code (or download `certs/ca.crt` via `/pairing/ca.crt`) from the Android spoke app.

- **Optional Windows Task Scheduler Autostart:**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install_windows_task.ps1 -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install_windows_task.ps1 -Tray -InstallStartMenu
```

- **Verification Gates:**

```powershell
uv run ruff check .
uv run mypy --strict shared-contracts/shared_contracts security-policy/security_policy audio-pipeline/audio_pipeline core-hub/core_hub workers/workers mcp-adapters/windows/omni_mcp_windows mcp-adapters/macos/omni_mcp_macos mcp-adapters/linux/omni_mcp_linux scripts/tray_app.py scripts/floating_hud.py scripts/health_check.py scripts/benchmark_latency.py scripts/check_zero_stubs.py scripts/setup_models.py
uv run python scripts/check_zero_stubs.py --strict-dirs
uv run pytest -v
```

---

## Troubleshooting

- **PowerShell refuses to run `.ps1` scripts (`running scripts is disabled`):** Invoke with explicit bypass: `powershell -NoProfile -ExecutionPolicy Bypass -File .\start_omni_voice.ps1 -Tray`.
- **ONNX wake-word or VAD models missing at startup:** Run `uv run python scripts/setup_models.py --check` to inspect expected files under `models/`, or re-download cleanly with SHA-256 verification.
- **No audio capture or Bluetooth headset stuck in low-bitrate HFP:** Verify input/output devices in the Operator Console or `.env` (`OMNI_INPUT_DEVICE`, `OMNI_OUTPUT_DEVICE`); `TopologyMonitor` automatically protects A2DP stereo output and re-initializes on `1.2 s` USB/BT debounce.
- **Offline fallback fails (`connection refused`):** Ensure Ollama is running on loopback (`http://127.0.0.1:11434`) and `ollama pull llama3.2` (default, or `qwen2.5:3b` matching `OLLAMA_MODEL` in `.env`) has completed. Non-loopback Ollama hosts are blocked by security policy.
- **Elevated / UAC Windows (`PRIVACY_REDACTED` or clicks ignored):** By design (`UIPI` isolation + fail-closed `PrivacyFilter`), a non-elevated Hub cannot automate Administrator prompts, password managers, or banking windows.

---

## Future Roadmap (`v2.7 -> v3.0`)

*(Shipped in `v2.6.2–v2.7.0`: Multi-Step Voice Routines, Android LiteRT TFLite Neural Wake-Word, and Cross-Device Reverse MCP Mesh are live today.)*

- **`v2.8` — Persistent Alarms/Reminders, LiveKit WebRTC & Bilingual Offline Piper TTS:** Scheduled persistent alarms/timers/reminders, optional LiveKit WebRTC edge ingress (`< 600 ms` over 4G/5G), and bilingual Hindi/English offline Piper voice switching.
- **`v2.9` — Signed Windows MSIX Sparse Package, Neural AEC3 & Cross-OS Hardware CI:** Unlock native WinRT `UserNotificationListener` package identity, nonlinear speaker echo cancellation, and live macOS/Linux desktop automation runners.
- **`v3.0` — Vector Semantic Memory & Autonomous Multi-Step Macros:** `sqlite-vec` semantic memory recall and conditional/scheduled Tier-1 voice workflows.

---

## Project Documentation & Governance

- [Architecture Blueprint](ARCHITECTURE.md) — Subsystem breakdown, latency budget, FSM & cross-platform permission matrix
- [Design System & Spatial UI Spec](docs/DESIGN_SYSTEM.md) — Spatial Dark Glassmorphism tokens, WCAG contrast matrix, and Android Material 3 parity
- [Security Matrix](SECURITY_MATRIX.md) & [Security Policy](SECURITY.md) — 3-tier sandbox rules, privacy blocklist, and vulnerability disclosure
- [Canonical Tool Schemas](SCHEMAS.json) — JSON Schema & MCP `2025-03-26` wire contract
- [Contributing Guide](CONTRIBUTING.md) & [Code of Conduct](CODE_OF_CONDUCT.md) — Setup, TDD workflow, and PR checklist
- [Changelog](CHANGELOG.md) — Release notes from `v1.0.0` to `v2.9.1`
- [MIT License](LICENSE) — Copyright (c) 2026 Mukul Saini
