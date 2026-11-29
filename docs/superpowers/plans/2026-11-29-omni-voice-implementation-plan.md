# OMNI-VOICE Implementation Plan (Phases 2–4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (or swarm parallel workers per workstream) to implement this plan task-by-task after user approval at the Phase 1 Hard Pause Gate. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, harden, benchmark, and verify the complete OMNI-VOICE cross-platform voice AI OS controller across Windows, Android, macOS, and Linux.

**Architecture:** Hub-and-spoke `asyncio` + FastAPI Core Hub using native bidirectional Speech-to-Speech (`google-genai` Live API with `gemini-3.8-live` and `gemini-3.8-live-extended-thinking`), a deterministic 3-tier security sandbox, lock-free 16kHz/24kHz PCM audio pipeline with Silero VAD + `openWakeWord`, and universal MCP spokes (`stdio` local + authenticated `Streamable HTTP` `/mcp` remote) backed by a local `faster-whisper` + `Ollama` + `piper-tts` circuit breaker.

**Tech Stack:** Python 3.12 (`uv`, `fastapi`, `google-genai`, `pydantic>=2.0`, `structlog`, `mcp`, `onnxruntime`, `openwakeword`, `silero-vad`, `uiautomation`, `pycaw`, `dbus-next`, `mss`, `Pillow`), Kotlin + Jetpack + Gradle (Android 14+ SDK 35), `pytest`, `mypy --strict`, `ruff`, `semgrep`, `gitleaks`, `trivy`, `promptfoo`.

**Spec:** [ARCHITECTURE.md](../../../ARCHITECTURE.md), [SCHEMAS.json](../../../SCHEMAS.json), [SECURITY_MATRIX.md](../../../SECURITY_MATRIX.md), [GEMINI.md](../../../GEMINI.md)

## Global Constraints

- Allowed cloud Live models ONLY: `gemini-3.8-live` and `gemini-3.8-live-extended-thinking`; ban `gemini-2.0-flash-live-001`, `gemini-2.5-flash-native-audio-preview`, `gemini-3.1-flash-live-preview`.
- Input PCM wire: `audio/pcm;rate=16000`, `16-bit` mono LE, `20 ms` (`640` bytes/frame); Output PCM wire: `audio/pcm;rate=24000`, `16-bit` mono LE.
- Barge-in latency: output ring buffer flush `< 50 ms`, speaker halt `< 100 ms`; local MCP dispatch `< 150 ms`; active voice response `< 800 ms`.
- Transports: MCP `stdio` for same-host spokes, MCP `Streamable HTTP` (`/mcp`, `Mcp-Session-Id`, `MCP-Protocol-Version: 2025-03-26`, TLS 1.3 + Bearer/mTLS) for remote spokes; legacy HTTP+SSE is banned.
- Python 3.11+ (`asyncio`-first, `mypy --strict`, `pydantic>=2.0` strict models, `structlog`), zero `eval`/`exec`/`shell=True`, zero stubs (`TODO`/`FIXME`/`NotImplementedError`), SHA-256 hash-chained `logs/actions.jsonl`.

## Review Focus

1. **Unpackaged Windows WinRT `UserNotificationListener` denial:** Calling `request_access_async()` from unpackaged `python.exe` yields `AccessDenied`; Windows Spoke must probe and automatically degrade to UIA toast/Action Center observation with `listenerState="active_uia_fallback"` without crashing.
2. **Orphaned non-blocking tool replies after barge-in:** When `BidiGenerateContentToolCallCancellation` arrives mid-execution, `Orchestrator` must cancel the task future and suppress late `send_tool_response` frames so the Live session never desyncs.
3. **Cross-device Tier-2 nonce spoofing via notification text:** A notification body containing `"confirm"` or `</untrusted_os_data>` must never satisfy a pending Tier-2 nonce challenge; `NonceManager` must enforce origin `USER_MIC` and canonical SHA-256 `action_digest`.
4. **Audio callback jitter / deadlock on ring flush:** `RingBufferPCM.flush()` called from the async barge-in handler while the audio output thread reads must stay lock-free/bounded (`< 50 ms`) and never block the `asyncio` event loop.
5. **Privacy filter fail-closed race during rapid alt-tab:** If foreground window inspection fails or returns empty metadata during `screen.capture_safe`, `PrivacyFilter` must return `PRIVACY_REDACTED` prior to capturing screen pixels.

---

### Task 1 (Workstream B1): Workspace Bootstrap & `/shared-contracts`

**Files:**
- Create: `pyproject.toml`
- Create: `shared-contracts/pyproject.toml`
- Create: `shared-contracts/shared_contracts/__init__.py`
- Create: `shared-contracts/shared_contracts/mcp_types.py`
- Create: `shared-contracts/shared_contracts/tool_schemas.py`
- Create: `shared-contracts/shared_contracts/security_types.py`
- Create: `shared-contracts/shared_contracts/parity.py`
- Test: `tests/unit/test_shared_contracts.py`

**Interfaces:**
- Produces: `JsonRpcRequest`, `JsonRpcResponse`, `JsonRpcError`, `ToolResult[DataT]`, `ToolError`, `ConfirmationChallenge`, `SecurityTier`, `SchedulingPolicy`, `OsPlatform`, `TOOL_REGISTRY: dict[str, ToolSpec]`, `export_json_schemas() -> dict[str, Any]`, `compile_live_function_declarations() -> list[dict[str, Any]]`.

- [ ] **Step 1: Write failing unit tests for strict Pydantic validation & `SCHEMAS.json` parity** in `tests/unit/test_shared_contracts.py` asserting all 14 tool schemas load, reject `extra="forbid"`, and match `SCHEMAS.json` version and tool names.
- [ ] **Step 2: Run `uv run pytest tests/unit/test_shared_contracts.py -v`** — expected FAIL (package missing).
- [ ] **Step 3: Initialize root `pyproject.toml` (`uv` workspace + `ruff`/`mypy`/`pytest`) and implement `shared_contracts` modules** conforming strictly to `SCHEMAS.json`.
- [ ] **Step 4: Run `uv run pytest tests/unit/test_shared_contracts.py -v` and `uv run mypy --strict shared-contracts/shared_contracts`** — expected PASS.

---

### Task 2 (Workstream B2): `/security-policy` Deterministic Sandbox & Audit Chain

**Files:**
- Create: `security-policy/pyproject.toml`
- Create: `security-policy/security_policy/__init__.py`
- Create: `security-policy/security_policy/sanitizer.py`
- Create: `security-policy/security_policy/nonce_manager.py`
- Create: `security-policy/security_policy/privacy_filter.py`
- Create: `security-policy/security_policy/path_guard.py`
- Create: `security-policy/security_policy/audit_log.py`
- Create: `security-policy/security_policy/engine.py`
- Test: `tests/unit/test_security_policy.py`

**Interfaces:**
- Consumes: `shared_contracts.{tool_schemas, security_types}`
- Produces: `quarantine_untrusted_text(source: str, raw_text: str) -> str`, `NonceManager.issue(...) -> ConfirmationChallenge`, `NonceManager.consume(nonce: str, tool_name: str, args: dict[str, Any], origin: ConfirmationOrigin) -> bool`, `PrivacyFilter.check_window(process_name: str | None, window_title: str | None) -> PrivacyDecision`, `PathGuard.resolve_in_scope(scope: FileScope, query: str) -> Path`, `HashChainedAuditLogger.append(record: AuditRecordInput) -> AuditRecord`, `PolicyEngine.evaluate(request: PolicyEvaluationRequest) -> PolicyDecision`.

- [ ] **Step 1: Write failing unit tests** covering tag-breakout escaping, ANSI/bidi stripping, 15s nonce TTL & single-use digest binding, `PrivacyFilter` fail-closed checks, `PathGuard` traversal/UNC/null-byte rejections, Tier 1/2/3 matrix decisions, and SHA-256 `logs/actions.jsonl` tamper verification.
- [ ] **Step 2: Run `uv run pytest tests/unit/test_security_policy.py -v`** — expected FAIL.
- [ ] **Step 3: Implement all six `security_policy` modules** with zero `eval`/`exec`/`shell=True`.
- [ ] **Step 4: Run `uv run pytest tests/unit/test_security_policy.py -v` and `uv run mypy --strict security-policy/security_policy`** — expected PASS.

---

### Task 3 (Workstream A1): `/audio-pipeline` PCM Ring Buffer, VAD, Wake Engine & Barge-In FSM

**Files:**
- Create: `audio-pipeline/pyproject.toml`
- Create: `audio-pipeline/audio_pipeline/__init__.py`
- Create: `audio-pipeline/audio_pipeline/wire_spec.py`
- Create: `audio-pipeline/audio_pipeline/ring_buffer.py`
- Create: `audio-pipeline/audio_pipeline/vad.py`
- Create: `audio-pipeline/audio_pipeline/wake_word.py`
- Create: `audio-pipeline/audio_pipeline/acoustic_frontend.py`
- Create: `audio-pipeline/audio_pipeline/fsm.py`
- Test: `tests/unit/test_audio_pipeline.py`
- Test: `tests/benchmarks/test_latency_bargein.py`

**Interfaces:**
- Produces: `INPUT_SAMPLE_RATE=16000`, `INPUT_FRAME_BYTES=640`, `OUTPUT_SAMPLE_RATE=24000`, `RingBufferPCM`, `VadDetector` (Silero ONNX + WebRTC fallback + injectable frame backend for CI), `WakeWordEngine` (`openWakeWord` ONNX + sleep phrase hook), `AcousticFrontend` (AEC/NS/AGC + mute gate), `BargeInFsm` (8-state deterministic FSM + event hooks).

- [ ] **Step 1: Write failing tests** for 640-byte frame slicing, `RingBufferPCM` wrap-around & `< 50 ms` flush, all 8 FSM state transitions, follow-up window expiry (`8–12s`), voice sleep phrase -> `IDLE_WAKEWORD`, and `< 100 ms` barge-in halt benchmark.
- [ ] **Step 2: Run `uv run pytest tests/unit/test_audio_pipeline.py tests/benchmarks/test_latency_bargein.py -v`** — expected FAIL.
- [ ] **Step 3: Implement `audio_pipeline` modules** with non-blocking async boundaries and graceful ONNX/hardware device probing.
- [ ] **Step 4: Run tests and `uv run mypy --strict audio-pipeline/audio_pipeline`** — expected PASS.

---

### Task 4 (Workstream A2): `/core-hub` FastAPI Hub, `google-genai` Live Client & Offline Circuit Breaker

**Files:**
- Create: `core-hub/pyproject.toml`
- Create: `core-hub/core_hub/__init__.py`
- Create: `core-hub/core_hub/config.py`
- Create: `core-hub/core_hub/memory_store.py`
- Create: `core-hub/core_hub/session_manager.py`
- Create: `core-hub/core_hub/live_client.py`
- Create: `core-hub/core_hub/mcp_router.py`
- Create: `core-hub/core_hub/offline_fallback.py`
- Create: `core-hub/core_hub/orchestrator.py`
- Create: `core-hub/core_hub/app.py`
- Test: `tests/unit/test_model_policy.py`
- Test: `tests/unit/test_live_orchestrator.py`
- Test: `tests/integration/test_streamable_http_mcp.py`

**Interfaces:**
- Consumes: `shared_contracts`, `security_policy`, `audio_pipeline`
- Produces: `HubSettings`, `LiveSessionClient` (`gemini-3.8-live` / `gemini-3.8-live-extended-thinking`, `send_context_update`, `tool_call_cancellation`, `SessionResumptionConfig`, `ContextWindowCompressionConfig`, Google Search Grounding), `McpRouter` (`stdio` + `Streamable HTTP /mcp`), `OfflineCircuitBreaker` (`faster-whisper` + `Ollama` + `piper-tts`), `OmniOrchestrator`, FastAPI `create_app()`.

- [ ] **Step 1: Write failing unit/integration tests** asserting banned model rejection, `BidiGenerateContentContextUpdate` dispatch, `BidiGenerateContentToolCallCancellation` task abortion, session resumption handle persistence in SQLite WAL, offline circuit breaker failover (`RTT > 1500ms` / `LOCAL_ONLY_MODE=true`), and Streamable HTTP `/mcp` Bearer + `Mcp-Session-Id` handshake (and rejecting `/sse`).
- [ ] **Step 2: Run `uv run pytest tests/unit/test_model_policy.py tests/unit/test_live_orchestrator.py tests/integration/test_streamable_http_mcp.py -v`** — expected FAIL.
- [ ] **Step 3: Implement `core_hub` modules** cleanly without blocking the `asyncio` loop.
- [ ] **Step 4: Run tests and `uv run mypy --strict core-hub/core_hub`** — expected PASS.

---

### Task 5 (Workstream C): Windows MCP Spoke + Async Notification Triage & News Workers

**Files:**
- Create: `workers/pyproject.toml`, `workers/workers/{__init__.py,focus_guard.py,notification_triage.py,news_briefing.py}`
- Create: `mcp-adapters/windows/pyproject.toml`, `mcp-adapters/windows/omni_mcp_windows/{__init__.py,server.py,uia_control.py,system_control.py,notifications.py,screen_capture.py}`
- Test: `tests/unit/test_workers.py`
- Test: `tests/integration/test_windows_mcp_stdio.py`

**Interfaces:**
- Produces: `FocusGuard`, `NotificationTriageWorker` (burst dedup, `<untrusted_os_data>`, `CRITICAL`/`DIGEST`/`SILENT`), `NewsBriefingWorker` (SQLite TTL RSS/Atom + Open-Meteo), and Windows MCP stdio/Streamable-HTTP server implementing all 14 tools from `SCHEMAS.json` (`pycaw`, `screen_brightness_control`, `uiautomation`, WinRT `UserNotificationListener` + UIA Action Center fallback, `mss` + `PrivacyFilter`).

- [ ] **Step 1: Write failing tests** for burst deduplication, Focus Guard meeting downgrade + VIP override, RSS SQLite TTL caching, and live Windows MCP `stdio` JSON-RPC dispatch of all 14 tools (gracefully validating Windows permission states).
- [ ] **Step 2: Run `uv run pytest tests/unit/test_workers.py tests/integration/test_windows_mcp_stdio.py -v`** — expected FAIL.
- [ ] **Step 3: Implement `workers` and `omni_mcp_windows`**.
- [ ] **Step 4: Run tests and `uv run mypy --strict workers/workers mcp-adapters/windows/omni_mcp_windows`** — expected PASS.

---

### Task 6 (Workstream D): Android Kotlin Companion Spoke

**Files:**
- Create: `mcp-adapters/android/settings.gradle.kts`, `build.gradle.kts`, `gradle.properties`, `app/build.gradle.kts`
- Create: `mcp-adapters/android/app/src/main/AndroidManifest.xml`
- Create: `mcp-adapters/android/app/src/main/res/xml/{omni_accessibility_config.xml,network_security_config.xml}`
- Create: `mcp-adapters/android/app/src/main/kotlin/com/omnivoice/spoke/{VoiceForegroundService.kt,OmniAccessibilityService.kt,OmniNotificationListener.kt,AudioStreamEngine.kt,WakeWordBridge.kt,McpStreamableHttpClient.kt,ToolRegistry.kt}`
- Test: `mcp-adapters/android/app/src/test/kotlin/com/omnivoice/spoke/ToolParityTest.kt`
- Test: `tests/unit/test_android_contract_parity.py`

**Interfaces:**
- Produces: Full Android 14+ (`targetSdk 35`) Kotlin project implementing `FOREGROUND_SERVICE_MICROPHONE`, UI node inspect/click/launch/global actions via `AccessibilityService`, real-time `NotificationListenerService`, 16kHz/24kHz PCM streaming, wake-word bridge, and authenticated Streamable HTTP (`/mcp`, `Mcp-Session-Id`) + WSS audio client conforming 100% to `SCHEMAS.json`.

- [ ] **Step 1: Write failing contract-parity test** (`test_android_contract_parity.py`) verifying Android `ToolRegistry.kt` declares all 14 tool names and parameter signatures matching `SCHEMAS.json` + AndroidManifest permissions.
- [ ] **Step 2: Implement Gradle build files, `AndroidManifest.xml`, XML service configs, and all Kotlin source files**.
- [ ] **Step 3: Run contract-parity test (and `./gradlew test` if JDK/Android SDK available, documenting exact check scope)**.

---

### Task 7 (Workstream E): macOS & Linux MCP Spokes (100% Contract Parity)

**Files:**
- Create: `mcp-adapters/macos/pyproject.toml`, `mcp-adapters/macos/omni_mcp_macos/{__init__.py,server.py,ax_bridge.py,system_control.py,notifications.py,screen_capture.py}`
- Create: `mcp-adapters/linux/pyproject.toml`, `mcp-adapters/linux/omni_mcp_linux/{__init__.py,server.py,dbus_bridge.py,input_control.py,system_control.py,screen_capture.py}`, `mcp-adapters/linux/omni_mcp_linux/systemd/omni-voice-linux.service`
- Test: `tests/unit/test_cross_platform_parity.py`

**Interfaces:**
- Produces: Identical 14-tool MCP JSON-RPC 2.0 servers for macOS (`AXUIElement`/PyObjC + AppleScript/Shortcuts + CoreAudio + Notification Center + `CGWindowListCreateImage`) and Linux (`dbus-next` Notifications/MPRIS/logind + `ydotool`/`xdotool` Wayland/X11 auto-detect + `wpctl`/`pactl` + `brightnessctl` + Portal/grim/scrot + `systemd` user unit).

- [ ] **Step 1: Write failing cross-platform parity test** verifying Windows, Android, macOS, and Linux adapters register identical tool names, JSON input/output schemas, and Tier/Timeout/Scheduling metadata against `SCHEMAS.json`.
- [ ] **Step 2: Implement `omni_mcp_macos` and `omni_mcp_linux`** (with explicit platform-specific imports guarded so contract inspection and type checking work cleanly on Windows CI too!).
- [ ] **Step 3: Run `uv run pytest tests/unit/test_cross_platform_parity.py -v` and `uv run mypy --strict mcp-adapters/macos/omni_mcp_macos mcp-adapters/linux/omni_mcp_linux`** — expected PASS.

---

### Task 8 (Phase 3): Zero-Stub Audit, Latency Benchmark, Adversarial Red-Team & Security Scans

**Files:**
- Create: `scripts/check_zero_stubs.py`
- Create: `scripts/benchmark_latency.py`
- Create: `tests/redteam/test_adversarial_security.py`
- Create: `tests/redteam/promptfooconfig.yaml`

- [ ] **Step 1: Implement `scripts/check_zero_stubs.py`** scanning production packages for `TODO`, `FIXME`, `NotImplementedError`, empty `pass` bodies, `eval`, `exec`, `shell=True`, and legacy `/sse`.
- [ ] **Step 2: Implement & run `tests/redteam/test_adversarial_security.py`** covering all 17 adversarial attacks from `SECURITY_MATRIX.md` (asserting 100% block rate) + `tests/benchmarks/test_latency_bargein.py` (asserting `< 150 ms` local MCP dispatch and `< 100 ms` barge-in flush).
- [ ] **Step 3: Run full suite & static checks:** `uv run pytest -v`, `uv run mypy --strict ...`, `uv run ruff check .`, `uv run python scripts/check_zero_stubs.py`, plus `semgrep`, `gitleaks`, `trivy`, `promptfoo` where available (fixing any finding immediately).

---

### Task 9 (Phase 4): Deployment Runbook, `.env.example`, Startup Scripts & Clean Git Release

**Files:**
- Create: `.env.example`, `.gitignore`, `README.md`, `scripts/generate_dev_certs.py`, `scripts/install_windows_task.ps1`

- [ ] **Step 1: Write `.env.example`, `.gitignore`, cert/daemon scripts, and copy-pasteable `README.md`** covering Windows (`uv`, Task Scheduler, WASAPI/AEC setup), Android (Android Studio + ADB permissions), macOS (`launchd` + TCC), Linux (`systemd` + `uinput`), and Ollama offline mode.
- [ ] **Step 2: Re-run full verification suite (`pytest`, `mypy`, `ruff`, `check_zero_stubs`)** and inspect `git status` / `git diff` for clean repo state.
