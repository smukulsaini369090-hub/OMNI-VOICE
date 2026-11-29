# GEMINI.md — OMNI-VOICE Engineering Constitution & Workspace Rules

> **Scope:** Applies unconditionally to the primary architect agent and every spawned swarm worker or subagent working inside this repository.

## 1. Mission & Architecture Mandate

**OMNI-VOICE** is a production-grade, sub-800ms end-to-end, 100% hands-free voice operating system controller running across **Windows, Android, macOS, and Linux** via a Python `asyncio` + FastAPI Core Hub and standardized **Model Context Protocol (MCP)** OS spokes.

## 2. Non-Negotiable Model & Protocol Rules

### 2.1 Allowed & Adaptive Gemini Live Model Routing
- **Priority 1 — Primary Fast Voice Model:** `gemini-3.8-live` (plus any newer stable `gemini-*-live` discovered via `models.list()`).
- **Priority 2 — Complex Reasoning Escalation Model:** `gemini-3.8-live-extended-thinking` (MUST include `types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH)` on `LiveConnectConfig`; omitting `thinking_level` triggers WebSocket `1007` rejection).
- **Priority 3 — Dynamic Verified Live Fallback:** When Priority 1 & 2 return `404`/`403`/`429` on the active API key, `AdaptiveModelRouter` dynamically selects the highest-ranked `bidiGenerateContent`-capable Gemini model enabled for that key.
- **Priority 4 — Zero-Error Offline Fallback:** Local `Ollama` model (auto-detected from running local daemon) + local STT/TTS when all cloud keys/models are unavailable.
- **HARD BAN (Zero Tolerance):** Never reference or instantiate deprecated or non-Live model IDs in runtime code, configs, or defaults:
  - `gemini-2.0-flash-live-001`
  - `gemini-2.0-flash-live-preview-04-09`
  - `gemini-2.5-flash-native-audio-preview`
  - `gemini-2.5-flash-native-audio-preview-09-2025`
  - `gemini-3.1-flash-live-preview`
  - Any static text-only `generateContent` model inside the real-time cloud voice loop.
- **Exception:** The automated CI/test model-ban test (`tests/unit/test_model_policy.py`) may reference banned strings solely as test assertion fixtures inside `tests/`.

### 2.2 Live API Session & Audio Wire Invariants
- **Cloud Voice Mode:** Native bidirectional Speech-to-Speech via the official `google-genai` Python SDK (`client.aio.live.connect`) over stateful WSS (and optional LiveKit WebRTC ingress). Sequential `STT -> LLM -> TTS` is **forbidden** in cloud mode.
- **Capture Audio Wire Spec:** `audio/pcm;rate=16000` — 16 kHz, 16-bit signed mono little-endian PCM, deterministic 20 ms chunks (`320` samples = `640` bytes/frame).
- **Playback Audio Wire Spec:** `audio/pcm;rate=24000` — 24 kHz, 16-bit signed mono little-endian PCM backed by a lock-free SPSC ring/jitter buffer.
- **Barge-In Latency Ceiling:** Ring buffer flush `< 50 ms`; hardware playback halt `< 100 ms`; cancel aborted in-flight tool futures immediately upon receiving `BidiGenerateContentToolCallCancellation`.
- **Dynamic Context Updates:** Use `BidiGenerateContentContextUpdate` (`session.send_context_update(...)`) to push active focus state, foreground window metadata, and tool sets without tearing down the WebSocket.
- **Long-Lived Session Resilience:** Maintain `SessionResumptionConfig` handle persistence in SQLite, `ContextWindowCompressionConfig` sliding window, heartbeat keepalives, and automatic ephemeral token refresh for 8+ hour sessions.
- **Non-Blocking Tool Execution:** Declare OS tools with `behavior="NON_BLOCKING"` and return `FunctionResponse` using explicit scheduling (`INTERRUPT`, `WHEN_IDLE`, `SILENT`).
- **Offline Circuit Breaker:** Fallback to local `faster-whisper` (INT8) + `Ollama` + `piper-tts` ONLY when network drops, sustained RTT exceeds `1500 ms`, WebSocket retries exhaust, or `LOCAL_ONLY_MODE=true`.

### 2.3 Universal MCP Transport Rules
- **Same-Host Spokes (Windows, macOS, Linux):** MCP JSON-RPC 2.0 over `stdio`.
- **Cross-Device Spokes (Android <-> Core Hub):** Authenticated MCP **Streamable HTTP** (`/mcp` unified POST/GET endpoint, `Mcp-Session-Id`, `MCP-Protocol-Version: 2025-03-26`, TLS 1.3 + Bearer/mTLS over LAN/Tailscale). Legacy HTTP+SSE (`/sse` + `/message`) is **banned**.
- **Contract Parity:** Every OS spoke MUST conform identically to `SCHEMAS.json` and `shared-contracts/shared_contracts/`.

## 3. Coding Standards & Zero-Stub Law

### 3.1 Python (3.11+ / Target Runtime 3.12)
- Use `uv` for dependency management and script execution (`uv sync`, `uv run ...`).
- Strict type hints on every function, method, class attribute, and return value (`mypy --strict` must pass with 0 errors).
- `pydantic >= 2.0` with `ConfigDict(strict=True, extra="forbid")` for all MCP schemas, tool parameters, and security policy payloads.
- `asyncio`-first: **never** block the event loop with synchronous I/O, `time.sleep()`, synchronous HTTP (`requests`), or blocking Win32/COM/audio calls (offload blocking OS/COM/FFI calls via `asyncio.to_thread` or dedicated worker threads).
- Structured JSON logging via `structlog` everywhere; never `print()` in library/daemon code.
- Never call full Gen-2 `gc.collect()` inside hot per-call Win32/WASAPI/UIA COM scopes (`com_thread_scope()`); explicitly `del` COM interfaces and call at most `gc.collect(0)` before `CoUninitialize()` so stdio roundtrips remain `< 30 ms`.
- PowerShell 5.1 launchers (`*.ps1`) MUST quote path arguments containing spaces before passing `-ArgumentList` strings to `Start-Process` and must merge session `PATH` cleanly without clobbering existing `.env` overrides.

### 3.2 Kotlin (Android Companion Spoke)
- Idiomatic Kotlin with Coroutines (`SupervisorJob`, `Dispatchers.IO`, structured cancellation).
- Android 14+ (`targetSdk 35`) compliant `FOREGROUND_SERVICE_MICROPHONE` declaration and foreground type on `startForeground(...)`.
- Clean `AccessibilityService`, `NotificationListenerService`, and `AudioRecord`/`AudioTrack` lifecycle teardown in `onDestroy()`.

### 3.3 Zero-Stub Law (Enforced Automatically)
- **Zero** `TODO`, `FIXME`, `XXX`, `HACK`, `NotImplementedError`, `pass`-only stubs, or fake mock drivers passed off as real OS drivers in production directories (`core-hub/`, `shared-contracts/`, `audio-pipeline/`, `security-policy/`, `workers/`, `mcp-adapters/`).
- If an OS API requires a runtime privilege or optional native package (e.g., Windows WinRT `UserNotificationListener` requiring MSIX package identity on unpackaged Win32 Python, or macOS Accessibility/Screen Recording consent), implement explicit permission probing, graceful fallback (e.g., UIA notification toast observer on unpackaged Windows), and structured `ToolError` reporting—never silent failures.

## 4. Mandatory Security & Privacy Boundaries

1. **Untrusted Data Quarantine:** Wrap ALL external OS/web data (notifications, clipboard text, UI node labels, window titles, OCR/file snippets, RSS feeds) in `<untrusted_os_data source="...">...</untrusted_os_data>` after neutralizing breakout tags and ANSI control sequences.
2. **Deterministic 3-Tier Policy Engine:** Evaluate policy in Python **before** every tool execution:
   - **Tier 1:** Auto-execute (read-only status, volume/brightness, media, allowlisted app launch, read notifications, weather/news/search, timers).
   - **Tier 2:** Cryptographic voice confirmation (`nonce` via `secrets.token_urlsafe`, 15s TTL, SHA-256 canonical `action_digest`, single-use). Spoken approval must come from verified user audio turn after challenge issuance.
   - **Tier 3:** Hard-blocked by default (`rm -rf`, `Remove-Item -Recurse`, registry/BIOS/BCD edits, credential/keychain/cookie dumps, banking/UPI transfers, `sudo`/UAC bypass, arbitrary shell execution).
3. **Strict Execution Bans:** Zero `eval()`, `exec()`, `pickle.loads()`, `yaml.load()` without `SafeLoader`, `subprocess(..., shell=True)`, or `os.system()`. Canonicalize all filesystem paths via `Path.resolve()` and enforce allowed root boundaries.
4. **Privacy Redaction Filter:** `screen.capture_safe` (and sensitive UI text inspection) MUST fail closed BEFORE reading screen pixels when the foreground window/process matches banking apps, password managers (`Bitwarden`, `1Password`, `KeePass`), private/incognito browsers, or user blocklist patterns.
5. **Tamper-Evident Audit Log:** Append every tool proposal, tier decision, nonce outcome, and latency metric to `logs/actions.jsonl` with SHA-256 hash chaining (`prev_hash` -> `entry_hash`).

## 5. Verification & Gate Commands

- **Zero Suppressions & Live-First Gate Rule:** Never disable or weaken `ruff`, `mypy`, `bandit`, `semgrep`, or `gitleaks` rules or substitute mocks when live hardware, browser UI, or scanners can run cleanly. Always stop temporary Hub/tray listeners after verification so port `8765` has zero orphan processes.

Every Phase 2/3 change MUST pass these checks before claiming completion:

```powershell
# 1. Automated Tests & Benchmarks (unit, contract parity, latency/barge-in, red-team)
uv run pytest -v

# 2. Strict Type Checking
uv run mypy --strict shared-contracts/shared_contracts security-policy/security_policy audio-pipeline/audio_pipeline core-hub/core_hub workers/workers mcp-adapters/windows/omni_mcp_windows mcp-adapters/macos/omni_mcp_macos mcp-adapters/linux/omni_mcp_linux scripts/tray_app.py scripts/health_check.py scripts/benchmark_latency.py scripts/check_zero_stubs.py

# 3. Linting & Formatting
uv run ruff check .

# 4. Zero-Stub Audit
uv run python scripts/check_zero_stubs.py --strict-dirs

# 5. Security Scanners & Red-Team (run when installed in environment / CI)
uvx semgrep scan --config auto --error --exclude .venv --exclude models --exclude data --exclude logs --exclude certs .
gitleaks detect --source . --redact --no-banner
gitleaks detect --no-git --source core-hub --redact --no-banner
uv run --no-sync bandit -r shared-contracts security-policy audio-pipeline core-hub workers mcp-adapters scripts -ll
trivy fs . --severity HIGH,CRITICAL --skip-dirs .venv
$env:PROMPTFOO_DISABLE_TELEMETRY="1"; $env:PROMPTFOO_PYTHON=(Join-Path $PWD ".venv\Scripts\python.exe"); npx -y promptfoo@latest eval -c tests/redteam/promptfooconfig.yaml --no-progress-bar
```
