# ARCHITECTURE.md — OMNI-VOICE System Blueprint

**Status:** Active Architecture (v2.12.0 — 21 Universal MCP Tools + 10 Built-in Core Hub Tools)  
**Target Latency:** `< 800 ms` End-to-End Voice Turn (`< 100 ms` Barge-In Halt, `< 150 ms` Local MCP Tool Dispatch)  
**Target Platforms:** Windows 11, Android 14+ (API 34/35), macOS 14+, Linux (Wayland & X11)

---

## 1. Architectural Decisions & Tradeoff Analysis

Before locking the design, three key architectural choices were evaluated:

| Decision Area | Alternatives Evaluated | Selected Approach & Rationale |
| :--- | :--- | :--- |
| **Voice Transport** | (A) Direct `google-genai` WSS only<br>(B) LiveKit WebRTC edge + `google-genai` WSS Core Bridge | **Selected (Hybrid B + Direct A):** Same-host desktop audio runs directly through the Core Hub's `google-genai` WSS client (`client.aio.live.connect`) to eliminate an extra media-relay hop and hit `~550 ms` active-turn latency (`<= 560 ms` target baseline). Remote spokes (Android over Wi-Fi/5G/Tailscale) connect via authenticated binary WSS PCM frames (`/ws/audio`) or optional LiveKit WebRTC into the Core Hub. |
| **OS Control Bus** | (A) Custom per-OS REST/gRPC APIs<br>(B) Legacy MCP HTTP+SSE<br>(C) Universal MCP JSON-RPC 2.0 (`stdio` + `Streamable HTTP`) | **Selected (C):** Local same-host OS spokes run as child processes over MCP `stdio` (zero TCP/TLS overhead, `~22–25 ms` measured p50/p95 round-trip). Cross-device spokes (Android <-> Core Hub) run MCP `Streamable HTTP` (`/mcp`, TLS 1.3 + Bearer/mTLS + `Mcp-Session-Id`), rejecting deprecated HTTP+SSE (`/sse` returns HTTP `410 Gone`). One canonical schema package (`shared-contracts/`) enforces 100% parity across all 21 universal tools and 4 OSes. |
| **Windows Notification & Screen Intelligence** | (A) Unpackaged WinRT `UserNotificationListener` only<br>(B) Dual-path WinRT + UIA Action Center & WinRT OCR + UIA Cascade | **Selected (B):** Standard unpackaged `python.exe` Win32 processes receive `AccessDenied` from `UserNotificationListener.RequestAccessAsync()` unless MSIX-packaged. The Windows spoke probes WinRT first and degrades cleanly to a Win32 UI Automation (`uiautomation`) toast + Action Center observer (`active_uia_fallback`). For screen grounding and search, `screen_intelligence.py` combines deep UIA inspection, built-in Windows 10/11 WinRT OCR (`OmniWinOcr.cs` + `win_ocr.py`), and a 4-stage `ui.search` cascade. |

---

## 2. Monorepo Directory Layout

Top-level directories match the OMNI-VOICE domain layout while exposing PEP 8 underscore Python packages inside each `uv` workspace member so `mypy --strict`, `ruff`, and `pytest` resolve cleanly without path hacks:

```text
OMNI-VOICE/
├── .agents/rules/omnivoice-context.md     # Engineering & security rules
├── ARCHITECTURE.md                        # System blueprint (this file)
├── SCHEMAS.json                           # Canonical MCP JSON-RPC 2.0 contracts (21 tools)
├── SECURITY_MATRIX.md                     # 3-tier sandbox & red-team threat matrix
├── SECURITY.md                            # Security disclosure policy & defense summary
├── CONTRIBUTING.md                        # Developer setup, TDD & PR checklist
├── CHANGELOG.md                           # Keep-a-Changelog release history (v1.0.0–v2.12.0)
├── CODE_OF_CONDUCT.md                     # Contributor Covenant v2.1
├── LICENSE                                # MIT License
├── pyproject.toml                         # Root uv workspace + mypy/ruff/pytest config
├── .env.example                           # Copy-paste runtime configuration template
├── start_omni_voice.ps1                   # One-command Windows launcher (-Tray, -EnableTls, -SmokeOnly)
├── OMNI-VOICE.exe                         # Compiled zero-terminal Windows GUI launcher (gitignored build)
├── README.md                              # Flagship showcase, tool matrix & 5-minute quickstart
├── .github/
│   ├── workflows/ci.yml                   # GitHub Actions (ubuntu, windows, android unit, web build, gitleaks)
│   ├── ISSUE_TEMPLATE/                    # Structured bug report & feature request forms
│   └── PULL_REQUEST_TEMPLATE.md           # PR verification checklist
├── assets/
│   └── omni_voice.ico                     # Canonical waveform tray/launcher icon
├── docs/
│   ├── assets/
│   │   ├── console-desktop.png            # Verified 1280x800 Operator Console screenshot
│   │   └── console-mobile.png             # Verified 390x844 mobile Operator Console screenshot
│   └── superpowers/plans/
│       └── 2026-11-29-omni-voice-implementation-plan.md
├── shared-contracts/
│   ├── pyproject.toml
│   └── shared_contracts/
│       ├── __init__.py
│       ├── mcp_types.py                   # JsonRpcRequest/Response/Error, ToolResultEnvelope, McpProtocol
│       ├── tool_schemas.py                # Strict Pydantic v2 input/output models for all 21 tools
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
│       ├── vad.py                         # Silero VAD ONNX + energy fallback (500-750ms EOS)
│       ├── wake_word.py                   # openWakeWord ONNX local idle detector (<2% CPU)
│       ├── acoustic_frontend.py           # AEC, NS, AGC wrapper + audio profile router
│       ├── desktop_audio.py               # WASAPI / PortAudio full-duplex stream + hot-swap recovery
│       ├── hotkeys.py                     # Windows global hotkeys (Ctrl+Shift+M mute / barge-in)
│       └── fsm.py                         # Deterministic 7-state Barge-In Finite State Machine
├── core-hub/
│   ├── pyproject.toml
│   └── core_hub/
│       ├── __init__.py
│       ├── config.py                      # Pydantic Settings + strict Live model ban validation
│       ├── app.py                         # FastAPI Hub + Streamable HTTP /mcp + /ws/ui & /ws/audio
│       ├── console.py                     # Dark Operator Console UI (CSP-safe DOM/SVG, zero innerHTML)
│       ├── hub_tools.py                   # Built-in Tier-1 memory.remember / memory.recall tools
│       ├── key_manager.py                 # Multi-key Gemini pool + cooldown & key health management
│       ├── model_router.py                # Dynamic bidiGenerateContent model discovery & ranker
│       ├── pairing.py                     # Android 5-minute QR pairing + TLS CA fingerprint check
│       ├── live_client.py                 # google-genai async Live API client + stream_vision_jpeg
│       ├── session_manager.py             # Resumption handles, sliding window, ephemeral tokens
│       ├── mcp_router.py                  # stdio & Streamable HTTP MCP client pool + retry/timeout
│       ├── memory_store.py                # SQLite WAL session handles, memories, briefing cache
│       ├── offline_fallback.py            # Network/RTT circuit breaker + Whisper/Ollama/Piper
│       └── orchestrator.py                # Coordinates FSM, audio loop, Live Vision, tools & triage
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
│   │       ├── __init__.py
│   │       ├── server.py                  # MCP stdio + Streamable HTTP adapter (all 21 tools)
│   │       ├── control_center.py          # PyWinRT Radios/Tethering + Win+A UIA Quick Settings
│   │       ├── uia_control.py             # Deep uiautomation inspect/click + app launch/focus
│   │       ├── system_control.py          # pycaw audio, brightness, media keys, safe power/shell
│   │       ├── notifications.py           # WinRT UserNotificationListener + UIA Action Center fallback
│   │       ├── screen_capture.py          # mss/GDI active-window JPEG <=1024px + privacy guard
│   │       ├── browser_control.py         # Brave-first YouTube search/autoplay, tabs & safe URLs
│   │       ├── dictation.py               # Win32 SendInput KEYEVENTF_UNICODE (zero clipboard clobber)
│   │       ├── navigation.py              # Universal OS chords (input.shortcut) & wheel (input.scroll)
│   │       ├── win_ocr.py                 # WinRT Windows.Media.Ocr runner & match ranker
│   │       ├── OmniWinOcr.cs              # Native Windows 10/11 C# WinRT OCR stdin-PNG helper
│   │       └── screen_intelligence.py     # screen.find_text word click & 4-stage ui.search cascade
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
│   │       ├── __init__.py
│   │       ├── server.py                  # Contract-parity MCP stdio/Streamable HTTP server
│   │       ├── ax_bridge.py               # AXUIElement (PyObjC/AppKit) + AppleScript/Shortcuts
│   │       ├── system_control.py          # CoreAudio/osascript volume, brightness, media, power
│   │       ├── notifications.py           # Notification Center DB/observer + DND/Focus probe
│   │       └── screen_capture.py          # CGWindowListCreateImage JPEG <=1024px + privacy guard
│   └── linux/
│       ├── pyproject.toml
│       └── omni_mcp_linux/
│           ├── __init__.py
│           ├── server.py                  # Contract-parity MCP stdio/Streamable HTTP server
│           ├── dbus_bridge.py             # dbus-next org.freedesktop.Notifications, MPRIS, logind
│           ├── input_control.py           # Wayland (ydotool/AT-SPI) & X11 (xdotool) auto-detect
│           ├── system_control.py          # PipeWire/PulseAudio wpctl/pactl, brightnessctl
│           ├── screen_capture.py          # Portal/grim/scrot active-window JPEG + privacy guard
│           └── systemd/omni-voice-linux.service
├── scripts/
│   ├── setup_models.py                    # HTTPS-allowlisted Silero VAD, openWakeWord & Piper fetcher
│   ├── check_zero_stubs.py                # Automated AST check for TODO/FIXME/NotImplementedError/stubs
│   ├── benchmark_latency.py               # Live/mock latency & barge-in benchmark runner
│   ├── generate_dev_certs.py              # Local ECDSA P-256 CA, server & Android mTLS cert generator
│   ├── health_check.py                    # Core Hub health & readiness verification CLI
│   ├── tray_app.py                        # Windows system tray daemon controller
│   ├── OmniVoiceLauncher.cs               # Zero-terminal .NET WinForms launcher source
│   ├── build_windows_launcher.ps1         # Compiles OMNI-VOICE.exe + assets/omni_voice.ico
│   └── install_windows_task.ps1           # Windows Task Scheduler & Start Menu/Desktop setup
└── tests/
    ├── unit/                              # Model ban, FSM, ring buffer, VAD, nonce, OCR, pairing, setup
    ├── integration/                       # MCP stdio & Streamable HTTP end-to-end tool dispatch
    ├── benchmarks/                        # Latency (<150ms dispatch, <100ms barge-in) assertions
    └── redteam/                           # Adversarial prompt-injection & Tier-3 block tests + promptfoo
```

---

## 3. Native Bidirectional Speech-to-Speech Pipeline

### 3.1 Dual-Model Routing (`google-genai` SDK)
- **Primary Fast Model (`gemini-3.8-live`):** Default conversational endpoint for `< 800 ms` turns, real-time audio and Live Vision JPEG frames, Google Search grounding, and concurrent `NON_BLOCKING` OS tool execution.
- **Escalation Reasoning Model (`gemini-3.8-live-extended-thinking`):** Activated dynamically via session config (`VoiceMode.EXTENDED_THINKING` with `types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH)`) or escalated when multi-step OS workflows require cross-application planning. Streams natural conversational fillers while tracking `interaction_status` (`"IN_PROGRESS"` vs `"IDLE"`).
- **Dynamic Verified Fallback (`AdaptiveModelRouter`):** When primary models return `404`/`403`/`429` on an API key, `model_router.py` selects the highest-ranked `bidiGenerateContent`-capable Gemini Live model enabled on that key, falling back to the local `Ollama` + `faster-whisper` + `piper-tts` stack when cloud connectivity is unavailable.
- **Strict Model Policy Guard:** `core_hub/config.py` validates `GEMINI_FAST_MODEL` and `GEMINI_THINKING_MODEL` at startup against `ALLOWED_LIVE_MODELS` and hard-fails if any deprecated identifier (`gemini-2.0-flash-live-001`, `gemini-2.0-flash-live-preview-04-09`, `gemini-2.5-flash-native-audio-preview`, `gemini-2.5-flash-native-audio-preview-09-2025`, `gemini-3.1-flash-live-preview`, or any non-Live `generateContent` model) appears.

### 3.2 Dynamic Live Protocol Controls
1. **`BidiGenerateContentContextUpdate` (`session.send_context_update`):** Pushes focus-mode transitions, remembered SQLite user preferences (`memory_store.py`), foreground app/window summaries (sanitized inside `<untrusted_os_data>`), active OS spoke capabilities, and pending Tier-2 confirmation state mid-session **without** reconnecting the WebSocket.
2. **Non-Blocking Tool Dispatch & `BidiGenerateContentToolCallCancellation`:**
   - Every tool declared in `LiveConnectConfig.tools` carries `behavior="NON_BLOCKING"`.
   - When the server emits `tool_call`, `OmniOrchestrator` spawns an `asyncio.Task` keyed by `call.id`, runs the Security Policy Engine, dispatches via MCP (or built-in `hub_tools.py` for `memory.remember` / `memory.recall`), and replies via `session.send_tool_response` with explicit `FunctionResponseScheduling`:
     - `INTERRUPT`: Urgent alerts or explicit user-awaited confirmation failure.
     - `WHEN_IDLE`: Standard tool outputs (app launched, briefing ready, file search results) delivered at the next natural conversational pause.
     - `SILENT`: Background state mutations (triage acks, quiet volume/scroll tweaks) where spoken narration is unnecessary unless asked.
   - For `screen.capture_safe`, `OmniOrchestrator` immediately forwards the privacy-cleared JPEG payload directly to Gemini Live via `stream_vision_jpeg()` (`send_realtime_input(video=types.Blob(..., mime_type="image/jpeg"))`) and replaces the echoed JSON `imageBase64` field with `"[IMAGE_STREAMED_TO_LIVE_VISION]"` so raw base64 never bloats text context.
   - If the user interrupts and the server emits `response.tool_call_cancellation.ids`, `OmniOrchestrator` immediately cancels matching `asyncio.Task` entries, notifies `mcp_router`, clears pending Tier-2 challenges for that `call_id`, and suppresses orphaned `FunctionResponse` transmissions.
3. **8+ Hour Session Resilience:**
   - `SessionResumptionConfig(handle=last_handle)` persists every `SessionResumptionUpdate.new_handle` to SQLite WAL (`session_state` table).
   - `ContextWindowCompressionConfig(sliding_window=SlidingWindow(target_tokens=12000))` prevents session length exhaustion.
   - Ephemeral auth token refresh manager rotates client tokens at 75% of TTL and performs clean handle-preserving reconnects (`session_resumption`) during `IDLE_WAKEWORD` or `FOLLOWUP_WINDOW` boundaries.
   - Heartbeat watchdog checks RTT periodically and feeds the Offline Circuit Breaker.

---

## 4. Audio Pipeline, Wake Engine & Latency Budget

### 4.1 Exact PCM Wire & Acoustic Processing
- **Input Wire:** `audio/pcm;rate=16000` (16 kHz, 16-bit signed mono LE PCM, `20 ms` deterministic frames = `320` samples = `640` bytes/frame).
- **Output Wire:** `audio/pcm;rate=24000` (24 kHz, 16-bit signed mono LE PCM). Backed by `RingBufferPCM`, a lock-free SPSC byte ring buffer (`capacity = 48000 * 2` = 2s capacity, `pre_roll = 1920` bytes = 40ms).
- **Acoustic Front-End:** AEC + Noise Suppression + AGC (`AcousticFrontend`) runs before VAD/wake inference, paired with selectable `OMNI_AUDIO_PROFILE` (`laptop_echo_safe` vs `headphones_full_duplex`) so speaker playback does not self-trigger barge-in.
- **Wake Engine (`openWakeWord` ONNX):** Runs locally on 80ms sliding windows (four 20ms PCM frames) in `IDLE_WAKEWORD` at `< 2%` CPU (`0.0065 ms` p50, `3.31 ms` p99 measured per 640 B frame); **0 bytes** leave the device until wake confidence crosses threshold (`>= 0.55`), or when `OMNI_LISTENING_MODE=direct_talk` is selected.
- **VAD Endpointing:** Silero VAD v5 ONNX (with `EnergyFallbackVadBackend` fallback) runs per frame; configurable EOS silence threshold `500–750 ms` (default `500 ms` active).
- **Hands-Free Ergonomics:**
  - Configurable continuous follow-up window (`8–12 s`, default `10 s`) after `MODEL_SPEAKING` completes.
  - Instant voice sleep phrases (`"go to sleep"`, `"standby"`, `"stop listening"`) transition directly to `IDLE_WAKEWORD`.
  - Global hotkey mute toggle (`Ctrl+Shift+M` on desktop / notification tile on Android) hard-gates mic capture at driver buffer level.
  - Automatic PortAudio/WASAPI device-drop recovery in `desktop_audio.py` with exponential backoff and live device re-enumeration.

### 4.2 End-to-End Latency Budget (< 800 ms Target)

> **Measurement Boundary:** Because user speech frames stream continuously over WSS while the user speaks, Gemini Live already receives audio context prior to end-of-speech (EOS). The budget below shows the design latency targets alongside empirically measured local component timings (`scripts/benchmark_latency.py` on Windows 11):

| Pipeline Stage | Target (ms) | Max Budget (ms) | Notes |
| :--- | :---: | :---: | :--- |
| 1. Microphone HAL Capture + 20 ms Frame Assembly | `20` | `25` | 640-byte deterministic frame (`16 kHz`, `s16le`) |
| 2. Acoustic Front-End (AEC + NS + AGC) + Silero VAD | `12` | `20` | Measured `1.02 ms` p99 (`0.32 ms` p50) on local ONNX |
| 3. WSS / LiveKit Uplink Transit (Hub -> Gemini Edge) | `45` | `85` | Persistent TLS 1.3 socket; zero handshake tax |
| 4. `gemini-3.8-live` First Audio Chunk (TTFB) | `380` | `510` | Native S2S inference (no STT->LLM->TTS serialization) |
| 5. WSS / LiveKit Downlink Transit (Gemini -> Hub) | `45` | `85` | Streaming 24 kHz PCM response chunks |
| 6. 24 kHz SPSC Jitter/Ring Buffer Pre-Roll | `40` | `50` | 2 frames @ 20 ms smoothing buffer (`0.029 ms` max flush) |
| 7. OS Audio Output HAL / DAC Render (WASAPI/CoreAudio/PipeWire) | `18` | `25` | Low-latency shared/exclusive stream callback |
| **TOTAL E2E ACTIVE VOICE RESPONSE LATENCY** | **`560 ms`** | **`800 ms`** | **Simulated E2E with measured local hot path: `551.43 ms` p99** |

**Measured Real-Time Sub-Operation SLAs (`benchmark_latency.py`, Windows 11):**
- **Barge-In Ring Buffer Flush (96 KB):** `0.0293 ms` max (`< 50 ms` budget).
- **Barge-In FSM Total Speaker Halt:** `0.0285 ms` max (`< 100 ms` budget).
- **Policy Engine + SHA-256 Audit Log:** `1.10 ms` p50 / `3.23 ms` p99 (`< 25 ms` budget).
- **Windows MCP `stdio` Tool Dispatch Round-Trip (40 iters):** `22.03 ms` p50 / `25.15 ms` p95 / `29.22 ms` max (`< 150 ms` budget).

---

## 5. Barge-In Finite State Machine & Reconnection Flow

### 5.1 Deterministic Barge-In FSM

```mermaid
stateDiagram-v2
    [*] --> IDLE_WAKEWORD

    IDLE_WAKEWORD --> LISTENING : "openWakeWord Trigger / Hotkey Unmute"
    LISTENING --> STREAMING_AUDIO : "VAD Speech Onset (Confidence >= 0.55)"
    LISTENING --> IDLE_WAKEWORD : "Pre-Speech Timeout (5s) / Sleep Phrase"

    STREAMING_AUDIO --> MODEL_SPEAKING : "First Server Audio Frame Received"
    STREAMING_AUDIO --> ASYNC_TOOL_RUNNING : "Non-Blocking Tool Call Emitted"
    STREAMING_AUDIO --> FOLLOWUP_WINDOW : "Turn Complete (Text/Silent Tool Only)"

    MODEL_SPEAKING --> BARGE_IN_FLUSH : "Local VAD Speech Onset (Barge-In)"
    MODEL_SPEAKING --> ASYNC_TOOL_RUNNING : "Concurrent NON_BLOCKING Tool Call"
    MODEL_SPEAKING --> FOLLOWUP_WINDOW : "Playback Ring Drained & Turn Complete"

    BARGE_IN_FLUSH --> STREAMING_AUDIO : "Ring Flush <50ms + Playback Halt <100ms + Cancel Stale Tools"

    ASYNC_TOOL_RUNNING --> MODEL_SPEAKING : "Tool Response Scheduled (INTERRUPT / WHEN_IDLE)"
    ASYNC_TOOL_RUNNING --> BARGE_IN_FLUSH : "BidiGenerateContentToolCallCancellation / User Interrupt"
    ASYNC_TOOL_RUNNING --> FOLLOWUP_WINDOW : "SILENT Tool Completed & Idle"

    FOLLOWUP_WINDOW --> STREAMING_AUDIO : "VAD Speech Onset within 8-12s Window"
    FOLLOWUP_WINDOW --> IDLE_WAKEWORD : "8-12s Timer Expired / Voice Sleep Phrase"
```

### 5.2 Session Resilience & Offline Circuit Breaker Flow

```mermaid
flowchart TD
    A["Active Voice Turn"] --> B{"LOCAL_ONLY_MODE or Net Down or RTT > 1500ms?"}
    B -- "No" --> C["Cloud Live Session: gemini-3.8-live / extended-thinking"]
    C --> D{"WSS Error or Token > 75% TTL?"}
    D -- "Healthy" --> E["Persist SessionResumptionUpdate Handle + Compress Sliding Window"]
    D -- "Transient Drop" --> F["Exponential Backoff Reconnect with Saved Session Handle"]
    F --> G{"Reconnected within 3 Retries?"}
    G -- "Yes" --> C
    G -- "No (Trip Breaker: OPEN)" --> H["Offline Local Fallback: faster-whisper -> Ollama -> piper-tts/SAPI"]
    B -- "Yes" --> H
    H --> I["Execute Tier-1/2/3 OS Controls via Same PolicyEngine + MCP Router"]
    I --> J["Half-Open Health Probe every 20s"]
    J -- "Cloud RTT Healthy" --> C
```

---

## 6. Cross-Platform Hub-and-Spoke & Universal MCP

### 6.1 MCP Transport Architecture
- **Local Spokes (Windows, macOS, Linux):** Spawned and supervised by `core-hub` over JSON-RPC 2.0 `stdio` (`stdin`/`stdout` newline-delimited JSON; logs isolated to `stderr`).
- **Remote Spokes (Android <-> Core Hub, or secondary LAN workstation):** Bidirectional MCP **Streamable HTTP** (`2025-03-26` spec) over TLS 1.3 (LAN/Tailscale) with mandatory `Authorization: Bearer <ephemeral-or-paired-token>` (plus optional client mTLS certificate) and stateful `Mcp-Session-Id` header on `/mcp`. Paired Android spokes initiate `POST /mcp` (`initialize` with `clientInfo.name="omni-voice-android-spoke"` or `X-Omni-Spoke-Platform`) + `GET /mcp` (`Accept: text/event-stream`), attaching `ReverseMcpSessionTransport` cleanly to `McpRouter` (`outbound_queue` push + `POST /mcp` HTTP `202` JSON-RPC response correlation), while voice/routine target routing strips optional `targetPlatform` before spoke dispatch to preserve 100% `SCHEMAS.json` parity (`extra="forbid"`) and binds Tier-2 nonces cryptographically to resolved `OsPlatform`. Legacy HTTP+SSE (`/sse`) is explicitly banned and returns HTTP `410 Gone`.
- **Android 5-Minute QR TLS Pairing (`core_hub/pairing.py`):** Off by default (`GET /pairing/ca.crt` returns `403 Forbidden`). When explicitly activated in the Operator Console (`POST /admin/pairing/enable`, 300s TTL), the Hub detects physical/Tailscale IPv4 candidates, computes the SHA-256 CA fingerprint, renders a CSP-safe SVG QR payload (`segno`), and allows Android to verify and pin the Hub CA.
- **Audio Ingress from Android:** Dedicated authenticated binary WebSocket (`/ws/audio`) streaming 16 kHz PCM frames uplink and 24 kHz PCM frames downlink, decoupled from the `/mcp` JSON-RPC control endpoint.

### 6.2 Privacy-Safe Visual GUI Fallback & Screen Intelligence
1. **Live Vision & `screen.capture_safe`:** Executed when UI inspection needs visual context and the model calls `screen.capture_safe`. Captures active window bounds only, downscales longest edge to `<= 1024 px` (JPEG quality `75`, `<= 1 FPS`), and streams directly to Gemini Live via `stream_vision_jpeg`.
2. **Fail-Closed Pre-Capture Privacy Filter:** Synchronously queries active window PID, process name, window title, and overlapping private windows against `security_policy.privacy_filter.PrivacyFilter`. If matched (e.g., `1Password`, `Bitwarden`, `KeePassXC`, `Incognito`, `InPrivate`, banking portals, Windows UAC/Secure Desktop) or if window metadata is unavailable, capture is **aborted before reading any frame buffer** and returns `ToolError(code="PRIVACY_REDACTED")`.
3. **WinRT OCR Word Grounding (`win_ocr.py`, `OmniWinOcr.cs`, `screen_intelligence.py`):** `screen.find_text` merges deep UIA elements with on-device Windows 10/11 WinRT `Windows.Media.Ocr.OcrEngine` bounding boxes (DPI-aligned desktop coordinates), optionally clicking matched words with full Tier-2 (`send`, `submit`, `pay`, `buy`, `delete`, etc.) and Tier-3 checks.
4. **4-Stage In-App Search (`ui.search`):** Searches inside the active window cleanly via a deterministic 4-stage cascade: (1) UIA search input box (prioritizing in-page search controls over the browser URL omnibox), (2) clickable Search icon/button revealing an input field, (3) OCR match on visible `"Search"`/`"Find"` labels, and (4) `Ctrl+F` find-in-page fallback — followed by a post-focus TOCTOU safety check before typing.

---

## 7. Real-Time Notification Triage, Focus Guard & Live News

### 7.1 Notification Triage Engine (`workers/notification_triage.py`)
1. **Ingestion:** Receives real-time notification events from Windows (`WinRT UserNotificationListener` or `UIA Action Center`), Android (`OmniNotificationListener`), macOS (Notification Center observer), or Linux (`org.freedesktop.Notifications` D-Bus monitor).
2. **Burst Deduplication:** Rolling 30-second per-`(source_app, sender, normalized_title)` cache collapses message floods into a single digest counter.
3. **Untrusted Input Quarantine:** Escapes and wraps `title`, `body`, and `sender` inside `<untrusted_os_data source="notification:<app>">...</untrusted_os_data>` before any LLM visibility.
4. **Urgency Classification & Focus Guard (`workers/focus_guard.py`):**
   - `FocusGuard` checks active microphone/camera handles, running conference processes (`zoom.exe`, `ms-teams.exe`, `Meet`, `discord`), fullscreen DX/Vulkan/Metal apps, and OS Focus Assist / Do Not Disturb.
   - Deterministic rules assign `CRITICAL`, `DIGEST`, or `SILENT`.
   - When Focus Guard is active, non-VIP `CRITICAL` candidates automatically downgrade to `DIGEST` unless sender/keyword matches the user's `VIP_EMERGENCY_ALLOWLIST` (security OTP/2FA codes are never vocalized).
   - `CRITICAL` alerts inject via Proactive Audio using `WHEN_IDLE` (never cutting off user mid-sentence).

### 7.2 Live News, Weather & Instant Grounding (`workers/news_briefing.py`)
- **Live Grounded Search:** `types.Tool(google_search=types.GoogleSearch())` enabled in `LiveConnectConfig` for real-time sports scores, breaking news, and open web queries.
- **Zero-Lag Briefing Cache:** Background `asyncio` scheduler refreshes user-subscribed RSS/Atom feeds (SSRF- and XXE-hardened via `defusedxml`) and Open-Meteo weather endpoints every 15 minutes into SQLite (`briefings_cache` with TTL), quarantining feed headlines/summaries inside `<untrusted_os_data source="rss:<feed>">...</untrusted_os_data>`. Calling `news.briefing` returns cached verified items in `< 15 ms`.

---

## 8. Cross-Platform OS Permission Matrix & Graceful Degradation

| Capability | Windows 11 | Android 14+ (API 34/35) | macOS 14+ (Sonoma/Sequoia) | Linux (Wayland & X11) | Graceful Degradation When Denied |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Microphone Capture** | Windows Privacy -> Microphone access for Desktop Apps | `RECORD_AUDIO` + `FOREGROUND_SERVICE_MICROPHONE` | TCC Microphone Permission | PipeWire / PulseAudio ALSA user group | Audio loop pauses cleanly; emits `PERMISSION_REQUIRED` status event & hotkey/UI prompt. |
| **UI Tree Inspect & Click** | UI Automation (`uiautomation` COM MTA, non-elevated; UIPI blocks elevated apps unless signed/UIACCESS) | `OmniAccessibilityService` (`BIND_ACCESSIBILITY_SERVICE`, user enabled in Settings) | Accessibility (`AXIsProcessTrustedWithOptions`) | AT-SPI2 D-Bus (`org.a11y.Bus`) + `ydotool` (`/dev/uinput` udev rule) or `xdotool` (X11) | Returns `PERMISSION_REQUIRED` with OS-specific Settings deep-link / onboarding hint; offers `screen.capture_safe` only if permitted & non-sensitive. |
| **Live Notifications** | **Primary:** WinRT `UserNotificationListener` (requires MSIX/Sparse Package identity)<br>**Fallback:** UIA Toast + Action Center Observer (unpackaged Python) | `OmniNotificationListener` (`BIND_NOTIFICATION_LISTENER_SERVICE`) | Notification Center SQLite / AX observer (Full Disk Access for DB; AX banner observer otherwise) | `dbus-next` / `dunstctl` `org.freedesktop.Notifications` monitor | Automatically falls back from WinRT -> UIA observer on unpackaged Windows; reports `"degraded"` health in `notifications.read` if OS listener disabled. |
| **Safe Screen Capture** | Win32 `mss` / DXGI Desktop Duplication (cannot capture UAC Secure Desktop) | `MediaProjection` consent token (requested strictly on-demand) | Screen Recording TCC (`CGPreflightScreenCaptureAccess`) | XDG Desktop Portal ScreenCast (Wayland) / `scrot`/`mss` (X11) | Never silently returns black frames; returns `PERMISSION_REQUIRED` or `PRIVACY_REDACTED` when privacy filter trips. |
| **Audio / Brightness / Media** | `pycaw` WASAPI, `screen_brightness_control` WMI/DDC-CI, Win32 media keys | `AudioManager`, `Settings.System.WRITE_SETTINGS`, `MediaSessionManager` | CoreAudio / `osascript`, IOKit / brightness CLI, MediaRemote | `wpctl`/`pactl`, `brightnessctl`/D-Bus, MPRIS2 (`org.mpris.MediaPlayer2`) | DDC-CI external monitors lacking brightness control return explicit `UNSUPPORTED_ON_PLATFORM` instead of crashing. |
| **Browser & YouTube Control (`browser.control`)** | Native Brave-first (`brave`, `chrome`, `msedge`, `firefox`), strict HTTPS YouTube autoplay/search, Win32 `SendInput` player keys, UIA `TabItemControl` switcher | Android `ACTION_VIEW` browser launch & YouTube media session transport controls | `open -a` + `Quartz` CGEvent hotkeys | Browser binary spawn + `xdotool` hotkeys | Rejects non-HTTPS/SSRF/credential URLs at Tier-3; Private windows open blank and remain privacy-redacted; returns `UNSUPPORTED_ON_PLATFORM` on desktop-only tab shortcuts on mobile. |
| **Secure Voice Dictation (`input.dictate`)** | Win32 `SendInput` `KEYEVENTF_UNICODE` (UTF-16 surrogate pairs, zero clipboard overwrite) | `OmniAccessibilityService` `ACTION_SET_TEXT` on focused editable field | `Quartz` `CGEventKeyboardSetUnicodeString` | `wtype` (Wayland) / `xdotool type` (X11) | Tier-3 hard-blocked BEFORE typing on terminals, shells, password fields, incognito, and banking windows; `pressEnter=true` enforces 15s Tier-2 voice nonce (with Hinglish & English confirm/cancel). |
| **Universal Navigation (`input.shortcut`, `input.scroll`)** | Win32 `SendInput` (`KEYEVENTF_EXTENDEDKEY` chords: `Alt+Tab`, `Win+Left/Right/Up/Down`, `Win+Ctrl+Left/Right/D`, edit chords + `MOUSEEVENTF_WHEEL`/`HWHEEL`) | `OmniAccessibilityService` global actions (`Recents`, `Home`, `Back`, `Split Screen`), `ACTION_COPY`/`PASTE`/`SCROLL_FORWARD`/`BACKWARD`, `GestureDescription` directional swipe | `Quartz` `CGEventCreateKeyboardEvent` + `CGEventCreateScrollWheelEvent` | `wtype` (Wayland) / `xdotool` (X11) chords & pointer wheel click `4`–`7` | PrivacyFilter fails closed on banking/password/incognito windows & scroll coordinates; edit shortcuts Tier-3 blocked in terminals; `enter`/`delete_selection` enforce 15s Tier-2 voice nonce. |
| **Screen Text OCR & Intelligent Search (`screen.find_text`, `ui.search`)** | Deep UIA tree + DPI-aligned built-in Windows 10/11 WinRT `Windows.Media.Ocr.OcrEngine` (`OmniWinOcr.cs`, stdin PNG); 4-stage UIA input / icon / OCR / `Ctrl+F` search cascade | `OmniAccessibilityService` text/contentDesc/hint bounds lookup + `ACTION_CLICK` / `ACTION_SET_TEXT` + `ACTION_IME_ENTER` | Deep `AXUIElement` text & `AXSearchField` lookup + `Cmd+F` fallback | AT-SPI2 node lookup + `Ctrl+F` / pointer click | `PrivacyFilter` fails closed; clicked words check Tier-2 (`send`, `submit`, `buy`, `delete`, etc.) and Tier-3 rules; `ui.search` blocks terminals and password inputs; `screen.capture_safe` JPEGs stream directly to Gemini Live vision. |
| **Background Daemon & Launcher** | `OMNI-VOICE.exe` zero-terminal GUI launcher (`OmniVoiceLauncher.cs`), System Tray (`tray_app.py`), Windows Task Scheduler (`install_windows_task.ps1`) | Sticky `VoiceForegroundService` + `BOOT_COMPLETED` receiver (optional) | `launchd` LaunchAgent (`~/Library/LaunchAgents`) | `systemd --user` unit (`omni-voice-linux.service`) | CLI foreground mode (`start_omni_voice.ps1` / `uvicorn`) remains fully functional without daemon registration. |

---

## 9. `v2.11.0` Reliability, Offline Fast-Path & Cross-Device Clipboard Continuity

### 9.1 Scope, Constraints & Approved Option B Tradeoffs
- **Goal:** Eliminate brittle MCP envelope parsing, offline cold-start / Ollama-down dead ends, clipped/stale RSS news briefings, and cross-device clipboard friction across Windows, macOS, Linux, and Android — strictly keeping `SCHEMAS.json` at **21 universal OS tools** and `hub_tools.py` at **8 built-in Hub tools** with ₹0 local/free-tier operation and zero external CDNs.
- **Tradeoff Locks:**
  1. **MCP Envelope Precedence:** Validate `TextContent` JSON via `ToolResultEnvelope.model_validate` *before* `structured_content`; scan all `TextContent` chunks; preserve `quarantined` flags; fail closed (`ok=False`) on unparseable payloads instead of synthesizing `ok=True`.
  2. **Deterministic Offline Fast-Path (`OfflineCircuitBreaker`):** Route unambiguous single-intent Tier-1 voice commands (`system.media`, `system.volume_brightness`, safe `dnd`/`night_light` in `system.control_center`, `reminder.manage`) in `< 5 ms` through `PolicyEngine` / `execute_hub_tool` without invoking Ollama first, supporting both English and Hinglish. Catch `httpx.ConnectError`/`TimeoutException` cleanly in `OllamaLlmBackend`, preserve `OllamaLlmBackend` model-pull hint string for unit contract parity while rewriting TTS output in `OfflineCircuitBreaker` into everyday spoken language, and cap fallback examples to 2–3 phrases.
  3. **RSS & Briefing Hardening (`workers/news_briefing.py`):** Stream up to **2 MB** (`2_097_152` bytes) per feed, follow at most **3 redirects** sharing a single `2.0 s` wall-clock budget, reject `https -> http` downgrades, re-run `validate_public_url` + DNS pinning per hop, skip `_save_cached` when `all_items` is empty and any feed errored, and speak an honest load-failure message instead of claiming readiness on empty items.
  4. **Cross-Device Clipboard Continuity & Shared-Secret HMAC Grant:**
     - Add `"clipboard.manage"` to `_FOREGROUND_SENSITIVE_TOOLS` in `orchestrator.py` when `target_platform != OsPlatform.ANDROID`, and enforce `PrivacyFilter.check_window` in `PolicyEngine` when `clipboard.manage(action="read")` runs on desktop hosts with explicit foreground metadata absent or blocked.
     - Unwrap outer `<untrusted_os_data ...>...</untrusted_os_data>` wrappers and strip unsafe control bytes (`<= 4096` chars) before Tier-2 digesting and desktop/Android clipboard writes so raw XML quarantine tags are never pasted.
     - On Android `ToolRegistry.clipboardManage("read")`, enforce `PrivacyGuard.checkForeground(...)` using `OmniAccessibilityService.currentForegroundMetadata()` and return `PERMISSION_REQUIRED` with explicit 1-step guidance when background clipboard access is blocked by Android 10+ focus restrictions.
     - Eliminate Hub vs. Android Tier-2 split-brain using a single-use HMAC-SHA256 `<= 15 s` paired grant (`hubv1.<exp_ms>.<nonce16>.<hmac_hex>`) over `bearerToken` bound to canonical JSON `{"args":<sorted>,"tool":<name>}`, keeping `SCHEMAS.json` unchanged and translating internal tool errors / Tier-2 prompts into plain, device-aware prose.

### 9.2 Verification Gate (`v2.11.0`)
- Red-Green-Refactor TDD across `tests/unit/test_v211_hardening_continuity.py` and `ToolRegistryTest.kt`.
- Full Python gate (`pytest`, `ruff check .`, `mypy --strict` Win + Linux, `check_zero_stubs.py --strict-dirs`, `bandit -ll`), Android (`./gradlew testDebugUnitTest`), Next.js (`lint`, `test`, `build`, `test:e2e`), `gitleaks`, and rebuilt `OMNI-VOICE.exe`.

---

## 10. `v2.12.0` Cross-Device Continuity, Direct Reply, Enriched Briefing & Hardened Redaction

### 10.1 Locked Multi-Agent Decision Summary (`D1–D5`)
1. **D1 — Green CI, Windows Packaging Trim & Android OTA Polish:**
   - Remove `cache: gradle` from `.github/workflows/release.yml` alongside updating `tests/unit/test_ops_scripts.py` atomically (`test_vuln04_github_workflows_harden_permissions_checkout_and_release_cache` green).
   - Exclude `mcp-adapters/android/` from Windows `portable-stage` while retaining `windows/`, `macos/`, and `linux/` adapters.
   - Add 24-hour auto-modal dismissal cooldown (`userTriggered == false`) in `MainActivity.kt` while keeping `UpdateBannerPolicy` (`"Update Available ($ver)"` + `"Update"`) and manual checks active; preserve fail-closed `SHA256SUMS.txt` & `SignatureConflict`, compare `versionCode` fallback when versions match, and warn clearly in `SignatureConflict` UI that uninstalling clears encrypted QR pairing data.
2. **D2 — 21-Tool `SCHEMAS.json` Parity + `PolicyEngine` Hub Routing (`10` Hub Tools):**
   - Preserve `SCHEMAS.json` at **21 universal OS tools** (`ToolParityTest` unchanged); add ONLY `device.handoff` and `notifications.reply` to `hub_tools.py` (`HUB_TOOL_SPECS`, 10 total).
   - Evaluate `PolicyEngine.evaluate()` before executing ANY Hub tool in both `OmniOrchestrator.evaluate_and_dispatch()` and `OfflineCircuitBreaker.execute_offline_turn()`, routing confirmed Tier-2 Hub calls back to `execute_hub_tool()` with real `SecurityTier` & `nonce_id` auditing.
   - Gate `device.handoff` and `notifications.reply` cleanly under narrow `_OLLAMA_*_INTENT_RE` triggers inside `OllamaLlmBackend._select_tools_for_utterance()` (`<= 2,200` tokens inside `num_ctx: 4096`).
3. **D3 — Cross-Device Telemetry, Instant Ring & Smart URL/Clipboard Handoff:**
   - Strict Pydantic `device_telemetry` (`batteryPercent` 0..100, `isCharging`, `networkType` `"wifi" | "cellular" | "none"` only — zero SSID/BSSID/location), sent on-change or `>= 60 s` by Android, rate-limited `>= 5 s` by Hub, purged immediately on disconnect, surfaced beside `#sb-spoke` (Console) and `.hud-meta-footer` (`/hud`).
   - Reliable `/ws/audio` control channel (separate from drop-oldest `vision_control_queue`) with short-TTL single-use `hubv1` signed frames + `requestId` + `<= 3 s` correlated `control_ack` + per-spoke/nonce replay protection.
   - **`device.handoff(action="ring_phone")`:** Tier-1 instant execution backed by `hubv1` downlink verification, `>= 15 s` cooldown (Hub & Android), `AtomicBoolean` single-ring lock, `<= 10 s` `AudioAttributes.USAGE_ALARM` chime (leaving `AudioStreamEngine.kt` on `USAGE_VOICE_COMMUNICATION`), `FLAG_IMMUTABLE` `"Stop Ringing"` action pre-mic, and clear copy noting OS DND/silent behavior when applicable.
   - **`device.handoff(action="send_url" | "send_clipboard")`:** Strict `https://` + `validate_public_url` SSRF check (Hub + off-main-thread Android), Tier-2 confirmation on remote clipboard mutation, zero brittle `Ctrl+L` scraping, Android 14/15 `FLAG_IMMUTABLE` `"Open Link"` notification (`POST_NOTIFICATIONS` verified; direct `ACTION_VIEW` only if `MainActivity` is foregrounded), and plain EN/Hinglish disconnect/cooldown translations.
4. **D4 — Tier-2 Direct Android Notification Reply (`notifications.reply`):**
   - Separate bounded `NotificationReplyRegistry` (`<= 50` LRU, `30 m` TTL, survives transient `onListenerDisconnected`, updated on latest burst, cleared on `onNotificationRemoved`, skips `FLAG_GROUP_SUMMARY` unless `RemoteInput` present, blocks 2FA/banking packages via `PrivacyGuard`).
   - Parity `TextQuarantineSanitizer` (Kotlin) + `redact_secrets()` inside `mcp_router.py:_quarantine_remote_envelope_if_needed`.
   - Sender/group attribution fix (`MessagingStyle` sender / `EXTRA_CONVERSATION_TITLE` / `EXTRA_TITLE` over `EXTRA_SUB_TEXT`), internal `app + sender` lookup with 1-turn disambiguation (zero `sbn.key` leakage), `replyText <= 320` (`appName <= 48`, `sender <= 64`) fitting `ConfirmationChallenge.summary <= 512`, multi-line approval card in `floating_hud.py`, `!pendingIntent.isImmutable` + blank `Intent()` + `CanceledException -> TARGET_NOT_FOUND` translation, and pending-challenge word-boundary Hinglish `"bhejo"` confirmation respecting negative-word precedence.
5. **D5 — Enriched Morning Briefing, Safe Screen Translation, Luhn/PII Redaction & Copy Polish:**
   - Dynamically enrich `rtn_morning_briefing` inside `RoutineExecutor` / `run_saved_routine` (`<= 5 ms`, cached RSS + `<= 10` due reminders + live Android telemetry, zero blocking RSS fetch or `.md` disk dumps).
   - Expand `security_policy/sanitizer.py:redact_secrets()` safely with Luhn-validated payment cards, labeled CVV/PAN/IFSC/SSN/Aadhaar/ID patterns, JWTs, and credentialed DB URIs without corrupting ordinary dates, phone numbers, budgets, or order IDs; enforce `redact_secrets()` inside `memory_store.upsert_memory()` + `<= 1,500`-char screen OCR/translation cap.
   - Standardize friendly Tier-2 titles (`hud.py`, `floating_hud.py`, `console.py`), visible spoken confirm hint, `"Hey OMNI"`/`"Hey Jarvis"` fallback consistency, `"Use Offline Mode"` parity, and plain Android diagnostic labels.
