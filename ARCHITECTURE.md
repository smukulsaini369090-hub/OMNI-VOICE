# ARCHITECTURE.md — OMNI-VOICE System Blueprint

**Status:** Phase 1 Blueprint (Pending User Confirmation at Hard Pause Gate)  
**Target Latency:** `< 800 ms` End-to-End Voice Turn (`< 100 ms` Barge-In Halt, `< 150 ms` Local MCP Tool Dispatch)  
**Target Platforms:** Windows 11, Android 14+, macOS 14+, Linux (Wayland & X11)

---

## 1. Architectural Decisions & Tradeoff Analysis

Before locking the design, three key architectural choices were evaluated:

| Decision Area | Alternatives Evaluated | Selected Approach & Rationale |
| :--- | :--- | :--- |
| **Voice Transport** | (A) Direct `google-genai` WSS only<br>(B) LiveKit WebRTC edge + `google-genai` WSS Core Bridge | **Selected (Hybrid B + Direct A):** Same-host desktop audio runs directly through the Core Hub's `google-genai` WSS client (`client.aio.live.connect`) to eliminate an extra media-relay hop and hit `~560 ms` active-turn latency. Remote spokes (Android over Wi-Fi/5G/Tailscale) can connect via **LiveKit WebRTC** (native AEC/NS/AGC + UDP jitter resilience) or authenticated binary WSS PCM frames into the Core Hub. |
| **OS Control Bus** | (A) Custom per-OS REST/gRPC APIs<br>(B) Legacy MCP HTTP+SSE<br>(C) Universal MCP JSON-RPC 2.0 (`stdio` + `Streamable HTTP`) | **Selected (C):** Local same-host OS spokes run as child processes over MCP `stdio` (zero TCP/TLS overhead, `< 35 ms` dispatch). Cross-device spokes (Android <-> Windows Hub) run MCP `Streamable HTTP` (`/mcp`, TLS 1.3 + Bearer/mTLS + `Mcp-Session-Id`), rejecting deprecated HTTP+SSE. One canonical schema package (`/shared-contracts`) enforces 100% tool parity across all 4 OSes. |
| **Windows Notification Capture** | (A) Unpackaged WinRT `UserNotificationListener` only<br>(B) Dual-path WinRT + UI Automation Action Center Observer | **Selected (B):** Standard unpackaged `python.exe` Win32 processes receive `AccessDenied` from `UserNotificationListener.RequestAccessAsync()` unless packaged with an MSIX/Sparse Package identity. Windows Spoke probes WinRT `UserNotificationListener` first (used automatically when MSIX-packaged) and falls back cleanly to an unpackaged Win32 UI Automation (`uiautomation`) toast + Notification Center observer plus explicit permission telemetry—zero silent failures. |

---

## 2. Monorepo Directory Layout

Top-level directories match the OMNI-VOICE domain layout while exposing PEP 8 underscore Python packages inside each `uv` workspace member so `mypy --strict`, `ruff`, and `pytest` resolve cleanly without path hacks:

```text
VOICE CHAT BOT BY CLASS/
├── GEMINI.md                              # Phase 0 engineering & security constitution
├── ARCHITECTURE.md                        # Phase 1 system blueprint (this file)
├── SCHEMAS.json                           # Phase 1 canonical MCP JSON-RPC 2.0 contracts
├── SECURITY_MATRIX.md                     # Phase 1 3-tier sandbox & red-team threat matrix
├── pyproject.toml                         # Root uv workspace + mypy/ruff/pytest config
├── .env.example                           # Copy-paste runtime configuration template
├── README.md                              # Phase 4 setup, ADB/Windows/macOS/Linux runbook
├── docs/
│   └── superpowers/plans/
│       └── 2026-11-29-omni-voice-implementation-plan.md
├── shared-contracts/
│   ├── pyproject.toml
│   └── shared_contracts/
│       ├── __init__.py
│       ├── mcp_types.py                   # JsonRpcRequest/Response/Error, ToolResult[T], McpProtocol
│       ├── tool_schemas.py                # Strict Pydantic v2 input/output models for all 14 tools
│       ├── security_types.py              # SecurityTier, NonceChallenge, AuditRecord, RedactionRule
│       └── parity.py                      # Schema exporter & Live FunctionDeclaration compiler
├── security-policy/
│   ├── pyproject.toml
│   └── security_policy/
│       ├── __init__.py
│       ├── engine.py                      # Deterministic Tier 1/2/3 evaluator & execution bans
│       ├── sanitizer.py                   # <untrusted_os_data> quarantine & tag-breakout escape
│       ├── nonce_manager.py               # CSPRNG 15s-TTL single-use nonce & action digest binding
│       ├── privacy_filter.py              # Foreground window/process redaction filter (fail-closed)
│       ├── path_guard.py                  # Canonical path traversal & UNC/symlink guard
│       └── audit_log.py                   # SHA-256 hash-chained logs/actions.jsonl writer/verifier
├── audio-pipeline/
│   ├── pyproject.toml
│   └── audio_pipeline/
│       ├── __init__.py
│       ├── wire_spec.py                   # 16kHz/20ms/640B input & 24kHz output constants
│       ├── ring_buffer.py                 # Lock-free SPSC PCM ring/jitter buffer (<50ms flush)
│       ├── vad.py                         # Silero VAD ONNX + WebRTC VAD fallback (500-750ms EOS)
│       ├── wake_word.py                   # openWakeWord ONNX local idle detector (<2% CPU)
│       ├── acoustic_frontend.py           # WebRTC/Hardware AEC, NS, AGC wrapper + device router
│       ├── desktop_audio.py               # WASAPI / PortAudio full-duplex stream + resampling
│       ├── hotkeys.py                     # Windows global hotkeys (mute / barge-in toggle)
│       └── fsm.py                         # Deterministic Barge-In Finite State Machine
├── core-hub/
│   ├── pyproject.toml
│   └── core_hub/
│       ├── __init__.py
│       ├── config.py                      # Pydantic Settings + strict Live model ban validation
│       ├── app.py                         # FastAPI Hub + Streamable HTTP /mcp + /ws/ui & /ws/audio
│       ├── console.py                     # Dark Operator Console UI (HTML/CSS/JS)
│       ├── hub_tools.py                   # Built-in Tier-1 memory.remember / memory.recall tools
│       ├── key_manager.py                 # Multi-key Gemini pool + cooldown & OCR key repair
│       ├── model_router.py                # Dynamic bidiGenerateContent model discovery & ranker
│       ├── pairing.py                     # Android 5-minute QR pairing + TLS CA fingerprint check
│       ├── live_client.py                 # google-genai async Live API client (3.8-live / extended)
│       ├── session_manager.py             # Resumption handles, sliding window, ephemeral tokens
│       ├── mcp_router.py                  # stdio & Streamable HTTP MCP client pool + retry/timeout
│       ├── memory_store.py                # SQLite WAL session handles, memories, briefing cache
│       ├── offline_fallback.py            # Network/RTT circuit breaker + Whisper/Ollama/Piper
│       └── orchestrator.py                # Coordinates FSM, audio loop, non-blocking tools, triage
├── workers/
│   ├── pyproject.toml
│   └── workers/
│       ├── __init__.py
│       ├── notification_triage.py         # Burst dedup, quarantine, CRITICAL/DIGEST/SILENT, Focus Guard
│       ├── focus_guard.py                 # Mic/cam meeting, Zoom/Teams/Meet, fullscreen game, DND probe
│       └── news_briefing.py               # Async RSS/Atom + Open-Meteo weather TTL SQLite worker
├── mcp-adapters/
│   ├── windows/
│   │   ├── pyproject.toml
│   │   └── omni_mcp_windows/
│   │       ├── server.py                  # MCP stdio + optional Streamable HTTP adapter
│   │       ├── uia_control.py             # uiautomation tree inspect/click + app launch/focus
│   │       ├── system_control.py          # pycaw audio, brightness, media keys, safe power/shell
│   │       ├── notifications.py           # WinRT UserNotificationListener + UIA Action Center fallback
│   │       └── screen_capture.py          # mss/GDI active-window JPEG <=1024px + privacy guard
│   ├── android/
│   │   ├── settings.gradle.kts
│   │   ├── build.gradle.kts
│   │   ├── gradle.properties
│   │   └── app/
│   │       ├── build.gradle.kts
│   │       └── src/main/
│   │           ├── AndroidManifest.xml
│   │           └── kotlin/com/omnivoice/spoke/
│   │               ├── MainActivity.kt
│   │               ├── ToolRegistry.kt
│   │               ├── VoiceForegroundService.kt
│   │               ├── OmniAccessibilityService.kt
│   │               ├── OmniNotificationListener.kt
│   │               ├── AudioStreamEngine.kt
│   │               ├── WakeWordBridge.kt
│   │               ├── HubAudioWebSocketClient.kt
│   │               └── McpStreamableHttpClient.kt
│   ├── macos/
│   │   ├── pyproject.toml
│   │   └── omni_mcp_macos/
│   │       ├── server.py                  # Contract-parity MCP stdio/Streamable HTTP server
│   │       ├── ax_bridge.py               # AXUIElement (PyObjC/AppKit) + AppleScript/Shortcuts
│   │       ├── system_control.py          # CoreAudio/osascript volume, brightness, media, power
│   │       ├── notifications.py           # Notification Center DB/observer + DND/Focus probe
│   │       └── screen_capture.py          # CGWindowListCreateImage JPEG <=1024px + privacy guard
│   └── linux/
│       ├── pyproject.toml
│       └── omni_mcp_linux/
│           ├── server.py                  # Contract-parity MCP stdio/Streamable HTTP server
│           ├── dbus_bridge.py             # dbus-next org.freedesktop.Notifications, MPRIS, logind
│           ├── input_control.py           # Wayland (ydotool/AT-SPI) & X11 (xdotool) auto-detect
│           ├── system_control.py          # PipeWire/PulseAudio wpctl/pactl, brightnessctl
│           ├── screen_capture.py          # Portal/grim/scrot active-window JPEG + privacy guard
│           └── systemd/omni-voice-linux.service
├── scripts/
│   ├── check_zero_stubs.py                # Automated AST check for TODO/FIXME/NotImplementedError/stubs
│   ├── benchmark_latency.py               # Live/mock latency & barge-in benchmark runner
│   ├── generate_dev_certs.py              # Local mTLS / LAN self-signed cert generator
│   ├── health_check.py                    # Core Hub health & readiness verification CLI
│   ├── tray_app.py                        # Windows system tray daemon controller
│   └── install_windows_task.ps1           # Windows Task Scheduler daemon setup
└── tests/
    ├── unit/                              # Model ban, FSM, ring buffer, VAD, nonce, sanitizer, parity
    ├── integration/                       # MCP stdio & Streamable HTTP end-to-end tool dispatch
    ├── benchmarks/                        # Latency (<150ms dispatch, <100ms barge-in) assertions
    └── redteam/                           # 15+ adversarial prompt-injection & Tier-3 block tests + promptfoo
```

---

## 3. Native Bidirectional Speech-to-Speech Pipeline

### 3.1 Dual-Model Routing (`google-genai` SDK)
- **Primary Fast Model (`gemini-3.8-live`):** Default conversational endpoint for `< 800 ms` turns, real-time audio/vision frames, Google Search grounding, and concurrent `NON_BLOCKING` OS tool execution.
- **Escalation Reasoning Model (`gemini-3.8-live-extended-thinking`):** Activated dynamically via session config (`VoiceMode.EXTENDED_THINKING`) or escalated when multi-step OS workflows require cross-application planning. Streams natural conversational fillers while tracking `interaction_status` (`"IN_PROGRESS"` vs `"IDLE"`).
- **Strict Model Policy Guard:** `core_hub/config.py` validates `GEMINI_FAST_MODEL` and `GEMINI_THINKING_MODEL` at startup against an explicit allowlist and hard-fails if any deprecated identifier (`gemini-2.0-flash-live-001`, `gemini-2.5-flash-native-audio-preview`, `gemini-3.1-flash-live-preview`, etc.) appears.

### 3.2 Dynamic Live Protocol Controls
1. **`BidiGenerateContentContextUpdate` (`session.send_context_update`):** Pushes focus-mode transitions, foreground app/window summaries (sanitized inside `<untrusted_os_data>`), active OS spoke capabilities, and pending Tier-2 confirmation state mid-session **without** reconnecting the WebSocket.
2. **Non-Blocking Tool Dispatch & `BidiGenerateContentToolCallCancellation`:**
   - Every tool declared in `LiveConnectConfig.tools` carries `behavior="NON_BLOCKING"`.
   - When the server emits `tool_call`, `Orchestrator` spawns an `asyncio.Task` keyed by `call.id`, runs the Security Policy Engine, dispatches via MCP, and replies via `session.send_tool_response` with explicit `FunctionResponseScheduling`:
     - `INTERRUPT`: Urgent alerts or explicit user-awaited confirmation failure.
     - `WHEN_IDLE`: Standard tool outputs (app launched, briefing ready, file search results) delivered at the next natural conversational pause.
     - `SILENT`: Background state mutations (triage acks, quiet volume tweaks) where spoken narration is unnecessary unless asked.
   - If the user interrupts and the server emits `response.tool_call_cancellation.ids`, `Orchestrator` immediately cancels matching `asyncio.Task` entries (or marks non-cancellable idempotent tasks as detached) and suppresses orphaned `FunctionResponse` transmissions.
3. **8+ Hour Session Resilience:**
   - `SessionResumptionConfig(handle=last_handle)` persists every `SessionResumptionUpdate.new_handle` to SQLite WAL (`session_state` table).
   - `ContextWindowCompressionConfig(sliding_window=SlidingWindow(target_tokens=12000))` prevents session length exhaustion.
   - Ephemeral auth token refresh manager rotates client tokens at 75% of TTL and performs clean handle-preserving reconnects (`session_resumption`) during `IDLE_WAKEWORD` or `FOLLOWUP_WINDOW` boundaries.
   - Heartbeat watchdog checks ping/pong RTT every 5s and feeds the Offline Circuit Breaker.

---

## 4. Audio Pipeline, Wake Engine & Latency Budget

### 4.1 Exact PCM Wire & Acoustic Processing
- **Input Wire:** `audio/pcm;rate=16000` (16 kHz, 16-bit signed mono LE PCM, `20 ms` deterministic frames = `320` samples = `640` bytes/frame).
- **Output Wire:** `audio/pcm;rate=24000` (24 kHz, 16-bit signed mono LE PCM). Backed by `RingBufferPCM`, a lock-free SPSC byte ring buffer (`capacity = 48000 * 2` = 2s capacity, `pre_roll = 1920` bytes = 40ms).
- **Acoustic Front-End:** WebRTC APM / OS hardware AEC3 + Noise Suppression + AGC runs before VAD/wake inference so assistant playback from speakers never self-triggers barge-in or wake detection.
- **Wake Engine (`openWakeWord` ONNX):** Runs locally on 80ms sliding windows (four 20ms PCM frames) in `IDLE_WAKEWORD` at `< 2%` CPU on a single pinned thread; **0 bytes** leave the device until wake confidence crosses threshold (`>= 0.55`).
- **VAD Endpointing:** Silero VAD v5 ONNX (with WebRTC VAD fallback) runs per 20ms/32ms frame; configurable EOS silence threshold `500–750 ms` (default `500 ms` active, `750 ms` noisy environment).
- **Hands-Free Ergonomics:**
  - Configurable continuous follow-up window (`8–12 s`, default `10 s`) after `MODEL_SPEAKING` completes.
  - Instant voice sleep phrases (`"go to sleep"`, `"standby"`, `"stop listening"`) transition directly to `IDLE_WAKEWORD`.
  - Global hotkey mute toggle (`Ctrl+Shift+M` on desktop / notification tile on Android) hard-gates mic capture at driver buffer level.

### 4.2 End-to-End Latency Budget (< 800 ms Target)

> **Measurement Boundary:** Because user speech frames stream continuously over WSS while the user speaks, Gemini Live already receives audio context prior to end-of-speech (EOS). The budget below measures **Active Turn Response Latency** from local EOS commit to first audible DAC sample, plus steady-state barge-in and local MCP overheads:

| Pipeline Stage | Target (ms) | Max Budget (ms) | Notes |
| :--- | :---: | :---: | :--- |
| 1. Microphone HAL Capture + 20 ms Frame Assembly | `20` | `25` | 640-byte deterministic frame (`16 kHz`, `s16le`) |
| 2. Acoustic Front-End (AEC + NS + AGC) + Silero VAD | `12` | `20` | Local ONNX inference & ring handoff |
| 3. WSS / LiveKit Uplink Transit (Hub -> Gemini Edge) | `45` | `85` | Persistent TLS 1.3 socket; zero handshake tax |
| 4. `gemini-3.8-live` First Audio Chunk (TTFB) | `380` | `510` | Native S2S inference (no STT->LLM->TTS serialization) |
| 5. WSS / LiveKit Downlink Transit (Gemini -> Hub) | `45` | `85` | Streaming 24 kHz PCM response chunks |
| 6. 24 kHz SPSC Jitter/Ring Buffer Pre-Roll | `40` | `50` | 2 frames @ 20 ms smoothing buffer |
| 7. OS Audio Output HAL / DAC Render (WASAPI/CoreAudio/PipeWire) | `18` | `25` | Low-latency shared/exclusive stream callback |
| **TOTAL E2E ACTIVE VOICE RESPONSE LATENCY** | **`560 ms`** | **`800 ms`** | **`240 ms` headroom at typical broadband RTT** |

**Sub-Operation Real-Time SLAs:**
- **Barge-In Ring Buffer Flush:** `< 50 ms` (atomic read/write pointer reset + zero-fill).
- **Barge-In Total Speaker Halt:** `< 100 ms` (buffer flush + audio callback mute + Live API interrupt frame).
- **Local MCP Tool Dispatch Overhead (`stdio`):** `< 150 ms` target (`~25–45 ms` measured round-trip excluding OS app launch time).
- **Local MCP Tool Dispatch Overhead (`Streamable HTTP` LAN):** `< 150 ms` target (`~55–90 ms` over Wi-Fi/Tailscale).

---

## 5. Barge-In Finite State Machine & Reconnection Flow

### 5.1 Deterministic Barge-In FSM

```mermaid
stateDiagram-v2
    [*] --> IDLE_WAKEWORD

    IDLE_WAKEWORD --> LISTENING : openWakeWord Trigger / Hotkey Unmute
    LISTENING --> STREAMING_AUDIO : VAD Speech Onset (Confidence >= 0.55)
    LISTENING --> IDLE_WAKEWORD : Pre-Speech Timeout (5s) / Sleep Phrase

    STREAMING_AUDIO --> MODEL_SPEAKING : First Server Audio Frame Received
    STREAMING_AUDIO --> ASYNC_TOOL_RUNNING : Non-Blocking Tool Call Emitted
    STREAMING_AUDIO --> FOLLOWUP_WINDOW : Turn Complete (Text/Silent Tool Only)

    MODEL_SPEAKING --> BARGE_IN_FLUSH : Local VAD Speech Onset (Barge-In)
    MODEL_SPEAKING --> ASYNC_TOOL_RUNNING : Concurrent NON_BLOCKING Tool Call
    MODEL_SPEAKING --> FOLLOWUP_WINDOW : Playback Ring Drained & Turn Complete

    BARGE_IN_FLUSH --> STREAMING_AUDIO : Ring Flush <50ms + Playback Halt <100ms + Cancel Stale Tools

    ASYNC_TOOL_RUNNING --> MODEL_SPEAKING : Tool Response Scheduled (INTERRUPT / WHEN_IDLE)
    ASYNC_TOOL_RUNNING --> BARGE_IN_FLUSH : BidiGenerateContentToolCallCancellation / User Interrupt
    ASYNC_TOOL_RUNNING --> FOLLOWUP_WINDOW : SILENT Tool Completed & Idle

    FOLLOWUP_WINDOW --> STREAMING_AUDIO : VAD Speech Onset within 8-12s Window
    FOLLOWUP_WINDOW --> IDLE_WAKEWORD : 8-12s Timer Expired / Voice Sleep Phrase
```

### 5.2 Session Resilience & Offline Circuit Breaker Flow

```mermaid
flowchart TD
    A[Active Voice Turn] --> B{LOCAL_ONLY_MODE or<br/>Net Down or RTT > 1500ms?}
    B -- No --> C[Cloud Live Session<br/>gemini-3.8-live / extended-thinking]
    C --> D{WSS Error or<br/>Token > 75% TTL?}
    D -- Healthy --> E[Persist SessionResumptionUpdate Handle<br/>+ Compress Sliding Window]
    D -- Transient Drop --> F[Exponential Backoff Reconnect<br/>with Saved Session Handle]
    F --> G{Reconnected within<br/>3 Retries?}
    G -- Yes --> C
    G -- No (Trip Breaker: OPEN) --> H[Offline Local Fallback Stack<br/>faster-whisper INT8 -> Ollama -> piper-tts]
    B -- Yes --> H
    H --> I[Execute Tier-1 OS Controls Locally<br/>via Same Security Policy + MCP Router]
    I --> J[Half-Open Health Probe every 15s]
    J -- Cloud RTT < 900ms Healthy --> C
```

---

## 6. Cross-Platform Hub-and-Spoke & Universal MCP

### 6.1 MCP Transport Architecture
- **Local Spokes (Windows, macOS, Linux):** Spawned and supervised by `core-hub` over JSON-RPC 2.0 `stdio` (`stdin`/`stdout` newline-delimited JSON; logs isolated to `stderr`).
- **Remote Spokes (Android <-> Core Hub, or secondary LAN workstation):** MCP **Streamable HTTP** (`2025-03-26` spec) over TLS 1.3 (LAN/Tailscale) with mandatory `Authorization: Bearer <ephemeral-or-paired-token>` (plus optional client mTLS certificate) and stateful `Mcp-Session-Id` header on `/mcp`. Legacy HTTP+SSE (`/sse`) is explicitly unimplemented and banned.
- **Audio Ingress from Android:** Dedicated authenticated binary WebSocket (`/ws/audio`) streaming 16 kHz PCM frames uplink and 24 kHz PCM frames downlink, decoupled from the `/mcp` JSON-RPC control endpoint.

### 6.2 Privacy-Safe Visual GUI Fallback
1. **Trigger Condition:** Executed **only** when `ui.inspect` fails to locate a target element (e.g., canvas/Electron/game/custom-drawn widget) and the model explicitly calls `screen.capture_safe`.
2. **Fail-Closed Pre-Capture Privacy Filter:** Synchronously queries active window PID, process name, window title, and URL/private-browsing indicator against `security_policy.privacy_filter.PrivacyFilter`. If matched (e.g., `1Password`, `Bitwarden`, `KeePassXC`, `Incognito`, `InPrivate`, banking portals, Windows UAC/Secure Desktop), capture is **aborted before reading any frame buffer** and returns `ToolError(code="PRIVACY_REDACTED")`.
3. **Frame Constraints:** Captures active window bounds only (never multi-monitor desktop unless explicitly requested and non-sensitive), downscales longest edge to `<= 1024 px`, JPEG quality `75`, rate-limited to `<= 1 FPS`.

---

## 7. Real-Time Notification Triage, Focus Guard & Live News

### 7.1 Notification Triage Engine (`workers/notification_triage.py`)
1. **Ingestion:** Receives real-time notification events from Windows (`WinRT UserNotificationListener` or `UIA Action Center`), Android (`OmniNotificationListener`), macOS (Notification Center observer), or Linux (`org.freedesktop.Notifications` D-Bus monitor).
2. **Burst Deduplication:** Rolling 30-second per-`(source_app, sender, normalized_title)` cache collapses message floods (e.g., 15 rapid WhatsApp messages from one chat) into a single digest counter.
3. **Untrusted Input Quarantine:** Escapes and wraps `title`, `body`, and `sender` inside `<untrusted_os_data source="notification:<app>">...</untrusted_os_data>` before any LLM visibility.
4. **Urgency Classification & Focus Guard:**
   - `FocusGuard` checks active microphone/camera handles, running conference processes (`zoom.exe`, `ms-teams.exe`, `Meet`, `discord`), fullscreen DX/Vulkan/Metal apps, and OS Focus Assist / Do Not Disturb.
   - Deterministic rules + lightweight scoring assign `CRITICAL`, `DIGEST`, or `SILENT`.
   - When Focus Guard is active, non-VIP `CRITICAL` candidates automatically downgrade to `DIGEST` unless sender/keyword matches the user's `VIP_EMERGENCY_ALLOWLIST` (e.g., incoming phone call, family VIP contact, security OTP/2FA disabled from vocalization).
   - `CRITICAL` alerts inject via Proactive Audio using `WHEN_IDLE` (never cutting off user mid-sentence).

### 7.2 Live News, Weather & Instant Grounding (`workers/news_briefing.py`)
- **Live Grounded Search:** `types.Tool(google_search=types.GoogleSearch())` enabled in `LiveConnectConfig` for real-time sports scores, breaking news, and open web queries.
- **Zero-Lag Briefing Cache:** Background `asyncio` scheduler refreshes user-subscribed RSS/Atom feeds and Open-Meteo weather endpoints every 15 minutes into SQLite (`briefings_cache` with TTL), quarantining feed headlines/summaries inside `<untrusted_os_data source="rss:<feed>">...</untrusted_os_data>`. Calling `news.briefing` returns cached verified items in `< 15 ms`.

---

## 8. Cross-Platform OS Permission Matrix & Graceful Degradation

| Capability | Windows 11 | Android 14+ (API 34/35) | macOS 14+ (Sonoma/Sequoia) | Linux (Wayland & X11) | Graceful Degradation When Denied |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Microphone Capture** | Windows Privacy -> Microphone access for Desktop Apps | `RECORD_AUDIO` + `FOREGROUND_SERVICE_MICROPHONE` | TCC Microphone Permission | PipeWire / PulseAudio ALSA user group | Audio loop pauses cleanly; emits `PERMISSION_REQUIRED` status event & hotkey/UI prompt. |
| **UI Tree Inspect & Click** | UI Automation (`uiautomation` COM MTA, non-elevated; UIPI blocks elevated apps unless signed/UIACCESS) | `OmniAccessibilityService` (`BIND_ACCESSIBILITY_SERVICE`, user enabled in Settings) | Accessibility (`AXIsProcessTrustedWithOptions`) | AT-SPI2 D-Bus (`org.a11y.Bus`) + `ydotool` (`/dev/uinput` udev rule) or `xdotool` (X11) | Returns `PERMISSION_REQUIRED` with OS-specific Settings deep-link / onboarding hint; offers `screen.capture_safe` only if permitted & non-sensitive. |
| **Live Notifications** | **Primary:** WinRT `UserNotificationListener` (requires MSIX/Sparse Package identity)<br>**Fallback:** UIA Toast + Action Center Observer (unpackaged Python) | `OmniNotificationListener` (`BIND_NOTIFICATION_LISTENER_SERVICE`) | Notification Center SQLite / AX observer (requires Full Disk Access for historical DB; AX banner observer otherwise) | `dbus-next` / `dunstctl` `org.freedesktop.Notifications` monitor | Automatically falls back from WinRT -> UIA observer on unpackaged Windows; reports `"degraded"` health in `notifications.read` if OS listener disabled. |
| **Safe Screen Capture** | Win32 `mss` / DXGI Desktop Duplication (cannot capture UAC Secure Desktop) | `MediaProjection` consent token (requested strictly on-demand) | Screen Recording TCC (`CGPreflightScreenCaptureAccess`) | XDG Desktop Portal ScreenCast (Wayland) / `scrot`/`mss` (X11) | Never silently returns black frames; returns `PERMISSION_REQUIRED` or `PRIVACY_REDACTED` when privacy filter trips. |
| **Audio / Brightness / Media** | `pycaw` WASAPI, `screen_brightness_control` WMI/DDC-CI, Win32 media keys | `AudioManager`, `Settings.System.WRITE_SETTINGS`, `MediaSessionManager` | CoreAudio / `osascript`, IOKit / brightness CLI, MediaRemote | `wpctl`/`pactl`, `brightnessctl`/D-Bus, MPRIS2 (`org.mpris.MediaPlayer2`) | DDC-CI external monitors lacking brightness control return explicit `UNSUPPORTED_ON_PLATFORM` instead of crashing. |
| **Background Daemon** | Windows Task Scheduler / Startup service (`scripts/install_windows_task.ps1`) | Sticky `VoiceForegroundService` + `BOOT_COMPLETED` receiver (optional) | `launchd` LaunchAgent (`~/Library/LaunchAgents`) | `systemd --user` unit (`omni-voice-linux.service`) | CLI foreground mode (`uv run omni-voice`) remains fully functional without daemon registration. |
