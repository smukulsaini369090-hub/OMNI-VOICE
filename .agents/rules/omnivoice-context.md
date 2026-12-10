---
trigger: always_on
description: "OMNI-VOICE immutable model routing, 16k/24k PCM wire specs, MCP 2025-03-26 transport, mypy --strict, and 3-tier security invariants (preserved from GEMINI.md)."
---

# OMNI-VOICE Core Engineering & Security Invariants

1. **Adaptive Gemini Live Routing & Hard Model Ban:**
   - Primary voice: `gemini-3.8-live` (and newer `gemini-*-live`); extended thinking: `gemini-3.8-live-extended-thinking` (MUST include `types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH)` on `LiveConnectConfig`). Dynamic fallback via `AdaptiveModelRouter`. Offline fallback via `Ollama` + local STT/TTS.
   - **HARD BAN** in runtime/config/defaults (permitted solely inside `tests/unit/test_model_policy.py` fixtures): `gemini-2.0-flash-live-001`, `gemini-2.0-flash-live-preview-04-09`, `gemini-2.5-flash-native-audio-preview`, `gemini-2.5-flash-native-audio-preview-09-2025`, `gemini-3.1-flash-live-preview`, and static text-only `generateContent` inside the real-time cloud loop.

2. **Audio Wire & Latency Invariants:**
   - Capture: `audio/pcm;rate=16000` (16-bit mono LE, `20 ms` = `320` samples = `640` bytes).
   - Playback: `audio/pcm;rate=24000` (16-bit mono LE, lock-free SPSC ring/jitter buffer; `<50 ms` ring flush, `<100 ms` barge-in halt).
   - Non-blocking tools (`behavior="NON_BLOCKING"`, explicit `INTERRUPT` / `WHEN_IDLE` / `SILENT` scheduling); cancel in-flight tool futures on `BidiGenerateContentToolCallCancellation`.
   - `OfflineCircuitBreaker` activates local offline STT/LLM/TTS when network drops, RTT > `1500 ms`, retries exhaust, or `LOCAL_ONLY_MODE=true`.

3. **MCP 2025-03-26 & Multi-Package Strictness:**
   - Same-host OS spokes run MCP JSON-RPC 2.0 over `stdio` (avoid full Gen-2 `gc.collect()` inside `com_thread_scope()`, max `gc.collect(0)` before `CoUninitialize()`). Cross-device Android spoke uses Streamable HTTP (`/mcp`, `Mcp-Session-Id`, `MCP-Protocol-Version: 2025-03-26`); legacy HTTP+SSE (`/sse`) stays `410 Gone`.
   - Strict contract parity across `SCHEMAS.json`, `shared-contracts/shared_contracts/`, `mcp-adapters/`, `core-hub/`, `workers/`, and `web/`.
   - Python 3.12 (`uv` workspace, `mypy --strict`, `ruff`, `pydantic>=2` `ConfigDict(strict=True, extra="forbid")`, `asyncio`-first, `structlog`, zero stubs per `scripts/check_zero_stubs.py`).
   - PS 5.1 launchers (`*.ps1`) must quote spaced paths cleanly and preserve `.env`. Always stop test/Hub listeners on port `:8765` after verification.

4. **Security & Privacy Fail-Closed Boundaries:**
   - Quarantine external OS/web text in `<untrusted_os_data source="...">...</untrusted_os_data>`.
   - Enforce deterministic 3-tier `security-policy` (Tier 1 auto, Tier 2 single-use 15s-TTL `secrets.token_urlsafe` nonce + SHA-256 `action_digest`, Tier 3 hard block).
   - Never use `eval`, `exec`, `pickle.loads`, unsafe `yaml.load`, `subprocess(..., shell=True)`, or `os.system()`. Keep `screen.capture_safe` fail-closed and tamper-evident hash-chained `logs/actions.jsonl` intact.
