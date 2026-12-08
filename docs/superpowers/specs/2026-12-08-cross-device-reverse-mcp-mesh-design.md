# OMNI-VOICE v2.7.0 Design Spec: Cross-Device Reverse MCP Mesh & Target Routing

**Date:** 2026-12-08  
**Status:** Validated Brainstorming Specification (Ready for Implementation Planning)  
**Baseline:** OMNI-VOICE `v2.6.2` (`fcf609b` on `main`, 21 Universal MCP Tools + `memory.*` / `routine.*`)  
**Scope:** Architectural specification only — **no code modified during `/brainstorming`**

---

## 1. Current Context Discovery (Grounded in Codebase)

Before selecting what to design next, the active codebase was audited across `core-hub/`, `shared-contracts/`, `security-policy/`, and `mcp-adapters/android/`:

1. **Android Already Implemented the Reverse Streamable HTTP Client (`v2.6.2`):**
   - [`VoiceForegroundService.kt`](../../../mcp-adapters/android/app/src/main/kotlin/com/omnivoice/spoke/VoiceForegroundService.kt#L292-L293) calls `client.initialize()` (`POST /mcp`) and launches `client.startServerRequestStream(toolRegistry, this)` (`GET /mcp` with `Accept: text/event-stream`).
   - [`McpStreamableHttpClient.kt`](../../../mcp-adapters/android/app/src/main/kotlin/com/omnivoice/spoke/McpStreamableHttpClient.kt#L152-L390) parses server-pushed `event: message\ndata: <json-rpc>` frames, invokes `handleIncomingServerCall(frameJson, registry)` against all 21 Android tools in `ToolRegistry.kt`, and `POST`s the JSON-RPC `2.0` response (`{"jsonrpc":"2.0","id":...,"result"|"error":...}`) back to `/mcp`, accepting HTTP `200..299` acks.
2. **Core Hub Only Completes Half of the Loop:**
   - [`app.py`](../../../core-hub/core_hub/app.py#L2748-L2804) already creates `_McpSessionState(outbound_queue=asyncio.Queue())` and streams `outbound_queue` items on `GET /mcp`, while [`app.py#L2694`](../../../core-hub/core_hub/app.py#L2694) already inspects `_meta.platform` / `params.platform` for inbound `/mcp` calls.
   - However, **three blocking gaps prevent cross-device execution today:**
     - **Gap 1:** Nothing ever enqueues outbound JSON-RPC requests into `session_state.outbound_queue` or tracks active SSE connectivity.
     - **Gap 2:** [`POST /mcp`](../../../core-hub/core_hub/app.py#L2575-L2582) strictly requires payload `"method"` and rejects JSON-RPC response objects (`{"jsonrpc":"2.0","id":...,"result"|"error":...}`) with `HTTP 400 "Missing JSON-RPC method"`.
     - **Gap 3:** `mcp_router.register_spoke(...)` is only called once at startup for `cfg.host_platform` ([`app.py#L790`](../../../core-hub/core_hub/app.py#L790)). [`orchestrator.py`](../../../core-hub/core_hub/orchestrator.py#L3644) (Gemini Live dispatch) and [`orchestrator.py#L2578`](../../../core-hub/core_hub/orchestrator.py#L2578) (`_routine_step_dispatcher`) always pass `platform=self._settings.host_platform`, and `RoutineStepInput` (`routines.py`) has no `targetPlatform` field.
3. **Resulting User Impact Today:**
   - Even when Android is paired via QR/mTLS (`_omnivoice._tcp` / `/ws/audio`), saying *"Turn on my phone's flashlight"*, *"Read my Android notifications"*, or running a cross-device routine runs on Windows (often returning `UNSUPPORTED_ON_PLATFORM`) instead of routing to Android's already-running `ToolRegistry.kt`.

---

## 2. Structured Brainstorming Q&A Record (Recommended Selections Applied)

Because the user invoked `/brainstorming` with delegation to choose `(Recommended)` answers while away, each decision gate was resolved sequentially with explicit alternatives:

| Gate | Question | Options Considered | Selected `(Recommended)` Choice & Rationale |
| :--- | :--- | :--- | :--- |
| **Q1** | Which `v2.7.0` capability unlocks the highest reliability and product value right now? | **A (Recommended):** Cross-Device Reverse MCP Mesh & Target Routing<br>**B:** Scheduled Cron Routines<br>**C:** Local Voiceprint Speaker Verification<br>**D:** SQLite FTS5 Document RAG | **Option A.** Completes an already half-built architectural loop (`McpStreamableHttpClient.kt` reverse loop exists; Core Hub bridge is missing) and unlocks true multi-device control across Windows + Android without touching Android APK binaries for `v2.6.2` parity. |
| **Q2** | How should tools accept a target device (`windows` vs `android`) while obeying `GEMINI.md` 21-tool `SCHEMAS.json` parity? | **A (Recommended):** Strip optional Hub-level `targetPlatform` at Orchestrator/Live declaration boundary + add `device.list_spokes` Hub tool + optional `targetPlatform` on `RoutineStepInput`<br>**B:** Mutate all 21 universal Pydantic schemas in `SCHEMAS.json`<br>**C:** Duplicate every tool per OS (`android__system.control_center`) | **Option A.** Keeps `SCHEMAS.json` (`CONTRACT_VERSION`) and `ToolParityTest.kt` 100% pure across all 4 OS spokes with `extra="forbid"`, avoids doubling Gemini Live tool declarations (protecting `< 800 ms` model TTFB), and keeps backward compatibility with shipped `v2.6.2` Android APKs. |
| **Q3** | How should Core Hub push MCP calls to paired Android spokes cleanly without breaking reconnects? | **A (Recommended):** Session-bound `ReverseMcpSessionTransport` backed by `_McpSessionState` (`POST /mcp` response correlation + active `GET /mcp` SSE stream tracking)<br>**B:** Tunnel JSON-RPC over `/ws/audio`<br>**C:** Open an inbound TLS HTTP server socket inside Android app | **Option A.** Follows `GEMINI.md` Rule 2.3 (`/mcp` Streamable HTTP separation, `/sse` banned), reuses `McpStreamableHttpClient.kt`'s live SSE loop verbatim, and works behind mobile carrier/NAT/Android background firewalls. |
| **Q4** | How are cross-device calls secured against prompt injection, response spoofing, and orphan futures? | **A (Recommended):** Synchronous `PolicyEngine` + device-scoped `OsPlatform` audit + CSPRNG/monotonic correlation IDs on `pending_outbound` + mandatory `quarantine_untrusted_text(source=f"{tool}@android")`<br>**B:** Auto-allow trusted paired Android actions without Tier-2 nonces | **Option A.** Enforces identical Tier-1/2/3 boundaries on Windows and Android, rejects injected `"result"` posts for unknown/expired `req_id`s, and cancels remote calls cleanly on `BidiGenerateContentToolCallCancellation`. |
| **Q5** | What latency budgets, offline behavior, and scope cuts (`YAGNI`) govern `v2.7.0`? | **A (Recommended):** `< 150 ms` p95 LAN reverse RPC; fail fast (`<= 300 ms`) with `TARGET_NOT_FOUND` if SSE reader absent; single active `OsPlatform.ANDROID` spoke slot (`deviceId` metadata ready); defer cron scheduler & voiceprints to `v2.8.0` | **Option A.** Prevents deadlocked tool hangs during flaky Wi-Fi handoffs while delivering immediate multi-device value in a clean, minimal diff. |

---

## 3. Non-Functional Requirements & Explicit Assumptions

- **Latency & Responsiveness:**
  - Local `stdio` host dispatch stays unchanged (`~22–25 ms` p50/p95).
  - Reverse Android LAN/Tailscale `/mcp` round-trip target: `<= 150 ms` p95 (`timeout_ms` governed per `ToolSpec`, capped strictly).
  - Unconnected/dropped Android SSE stream guard: wait at most `300 ms` during initial handshake grace window, then return structured `ToolError(code=TARGET_NOT_FOUND, retryable=True, remediationHint="Open OMNI Voice on Android or verify Wi-Fi/Tailscale pairing.")` cleanly without hanging the Live session.
- **Scale & Concurrency:** Single active `OsPlatform.ANDROID` spoke slot registered at a time per Core Hub (`device_id` tracked on `_McpSessionState` for clean eviction when a phone reconnects, and structured for future `device_id` multi-device maps). Multiple concurrent `NON_BLOCKING` requests correlate cleanly by unique request `id` (`"rev_<nonce>"`).
- **Security & Privacy:** Fail closed (`PolicyEngine`, `NonceManager`, `PrivacyFilter`, SHA-256 `HashChainedAuditLogger`, Bearer + TLS 1.3 + SHA-256 cert pinning on `/mcp`, rate limiting, untrusted `<untrusted_os_data>` quarantine).
- **Backward Compatibility:** Must interoperate seamlessly with shipped `OMNI-VOICE v2.6.2` Android APK (`McpStreamableHttpClient.kt` clientInfo `"omni-voice-android-spoke"`), plus optionally read additive headers (`X-Omni-Spoke-Platform`, `X-Omni-Device-Id`, `X-Omni-Device-Name`) from future builds.
- **Cost & Zero-Dependency Rule:** Zero paid infrastructure (`₹0`), zero new external dependencies (`asyncio`, FastAPI, Pydantic v2, `mcp` already installed).

### Explicit Assumptions
1. **A1:** During active sessions, only one primary paired Android device serves `OsPlatform.ANDROID` (`latest authenticated live SSE session wins`, cleanly evicting stale prior Android SSE connections).
2. **A2:** Shipped `v2.6.2` Android clients identify via `params.clientInfo.name == "omni-voice-android-spoke"` on `POST /mcp` (`initialize`) before opening `GET /mcp` (`Accept: text/event-stream`) — verified at [`McpStreamableHttpClient.kt#L90`](../../../mcp-adapters/android/app/src/main/kotlin/com/omnivoice/spoke/McpStreamableHttpClient.kt#L90).
3. **A3:** Existing `POST /mcp` response handling on Android (`McpStreamableHttpClient.kt#L250`) accepts `HTTP 202 Accepted` with empty body when sending JSON-RPC replies to Hub-initiated commands.
4. **A4:** Local `Ollama` fallback tool schemas can consume the same optional `targetPlatform` routing attribute injected at the Hub Live/LLM declaration boundary without changing `TOOL_REGISTRY` / `SCHEMAS.json`.

---

## 4. Understanding Lock Summary

- **What is being built:** A bidirectional Reverse MCP Streamable HTTP bridge inside Core Hub (`app.py`, `mcp_router.py`, `orchestrator.py`, `routines.py`, `hub_tools.py`, `console.py`) enabling voice commands, multi-step routines, and external `/mcp` callers to inspect and invoke tools across **all connected OS spokes** (`windows`, `android`, `macos`, `linux`).
- **Why it exists:** Android's client-side reverse SSE handler is already built in `v2.6.2`, yet Core Hub lacks the server-side push/response correlator, dynamic spoke lifecycle registry, and target-device routing needed to control the user's phone from PC voice (and vice versa).
- **Who it is for:** Hands-free OMNI-VOICE users operating both their desktop (`Windows`/`macOS`/`Linux`) and paired Android companion together over home LAN or Tailscale.
- **Key Constraints:** Strict adherence to `GEMINI.md` (zero `SCHEMAS.json` parity regressions, `mypy --strict` 0 errors, `asyncio`-first, synchronous `PolicyEngine` before dispatch, TLS 1.3 Streamable HTTP `/mcp` only, `₹0` cost, backward-compatible with `v2.6.2` APK).
- **Explicit Non-Goals (`YAGNI` for `v2.7.0`):**
  - Multi-phone fleet addressing by arbitrary custom names (`"Pixel vs OnePlus"` simultaneously).
  - Cron/event-triggered autonomous routine daemon (`v2.8.0`).
  - Acoustic ECAPA speaker-verification / voiceprint gating (`v2.8.0`).
  - Local SQLite FTS5 file-content RAG (`v2.8.0`).

---

## 5. Architecture Approaches Evaluated

### Option 1 (Recommended / Selected): Hub-Envelope Reverse Streamable HTTP Bridge + Pre-Dispatch `targetPlatform` Extraction
- Core Hub wraps each active authenticated remote spoke session (`_McpSessionState`) inside a `ReverseMcpSessionTransport(McpSpokeTransport)` and dynamically registers/unregisters `OsPlatform.ANDROID` inside `McpRouter`.
- `POST /mcp` recognizes incoming JSON-RPC `2.0` response objects (`"id"` + `"result"`/`"error"`, zero `"method"`), resolves `session.pending_outbound[req_id]`, and returns `HTTP 202 Accepted`.
- `compile_live_function_declarations(include_target_platform=True)` injects an optional `targetPlatform` enum ONLY at the LLM declaration layer (`parity.py` / `session_manager.py`), while `OmniOrchestrator.evaluate_and_dispatch()` extracts `targetPlatform` prior to strict Pydantic tool validation.
- **Pros:** Minimal surface area (~4–5 focused Hub modules), zero changes to the 21 `SCHEMAS.json` spoke contracts, immediately compatible with already-released Android `v2.6.2`, preserves full `< 800 ms` speed.
- **Cons:** LLM relies on `targetPlatform` hint & `BidiGenerateContentContextUpdate` spoke roster instead of hardcoded separate phone tool names; single-active-Android-per-platform until optional `deviceId` routing is added later.

### Option 2: Expand All 21 Canonical Tool Schemas in `SCHEMAS.json` with `targetPlatform`
- Add optional `targetPlatform` field directly to every `StrictBaseModel` input schema in `tool_schemas.py`, regenerate `SCHEMAS.json`, update all 4 OS spokes + `ToolParityTest.kt`.
- **Rejected (YAGNI):** Causes broad churn across all 4 OS adapters even though OS spokes never self-route tools (`extra="forbid"` at spoke level exists precisely to validate local args), and temporarily breaks parity checks if external clients omit or mirror strict schema versions.

### Option 3: Tunnel Reverse Tool RPC over `/ws/audio` WebSocket
- Bypass `/mcp` Streamable HTTP for Hub->Android calls and wrap JSON-RPC frames inside binary/text WebSocket control packets on `/ws/audio`.
- **Rejected:** Duplicates existing Streamable HTTP SSE transport already shipped in `McpStreamableHttpClient.kt` & `app.py`, breaks `GEMINI.md` Rule 2.3 transport separation (`/mcp` control vs `/ws/audio` PCM), and prevents standalone `/mcp`-only remote spokes (secondary laptops without audio uplink) from ever joining cleanly.

---

## 6. Final Incremental Design Specification

### 6.1 End-to-End Reverse MCP Topology

```mermaid
flowchart LR
    Voice["User Voice / Routine Step / /mcp Caller"] --> Orch["OmniOrchestrator + RoutineExecutor"]
    Orch -->|"Extract targetPlatform (strip before spoke schema)"| Policy["PolicyEngine + NonceManager + SHA-256 Audit"]
    Policy -->|"platform=WINDOWS (Host)"| Stdio["StdioMcpSpokeClient (Local Windows/macOS/Linux)"]
    Policy -->|"platform=ANDROID (Remote)"| Rev["ReverseMcpSessionTransport"]
    Rev -->|"Enqueue JsonRpcRequest + await Future[req_id]"| SSE["GET /mcp SSE Stream (outbound_queue)"]
    SSE -->|"event: message (tools/call)"| Android["Android ToolRegistry.kt (21 Tools)"]
    Android -->|"POST /mcp (JsonRpcResponse + Mcp-Session-Id)"| PostAck["POST /mcp Response Correlator (202 Accepted)"]
    PostAck -->|"Resolve pending_outbound[req_id]"| Rev
```

### 6.2 Core Hub Components & Contracts

1. **Session & SSE Stream State (`core-hub/core_hub/app.py`):**
   - Extend `_McpSessionState` with:
     - `spoke_platform: OsPlatform | None = None`
     - `device_id: str | None = None`
     - `device_label: str | None = None`
     - `active_sse_streams: int = 0`
     - `sse_ready_event: asyncio.Event`
     - `pending_outbound: dict[str, asyncio.Future[dict[str, Any]]]`
   - During `POST /mcp` (`method == "initialize"`): detect remote spoke identity cleanly from optional headers (`X-Omni-Spoke-Platform`, `X-Omni-Device-Id`, `X-Omni-Device-Name`) OR `params.clientInfo.name == "omni-voice-android-spoke"`.
   - When `GET /mcp` opens with `session_state`: increment `active_sse_streams`, set `sse_ready_event`, register `ReverseMcpSessionTransport` in `active_orchestrator.mcp_router.register_spoke(spoke_platform, transport)` (replacing any prior session for that platform and failing its leftover `pending_outbound` futures safely), notify orchestrator to emit a live `BidiGenerateContentContextUpdate` + Operator Console `/ws/ui` `registeredSpokes` update, and decrement/unregister inside `finally:` when the last SSE stream for that `session_state` exits or `DELETE /mcp` / expiry fires.
   - During `POST /mcp` response correlation: check **before** `method` validation whether `payload` has `"id" in payload` and `"method" not in payload` and `("result" in payload or "error" in payload)` with valid `Mcp-Session-Id`. Enforce `id == stringified pending key`; if matched, set `Future` result/exception cleanly (`future.done()` guarded) and return `Response(status_code=202, headers=resp_headers)`. Reject unsolicited/expired response IDs cleanly (`HTTP 404` / `-32001` or `-32600`) and record auth/anomaly telemetry without mutating active dispatches.

2. **Reverse Spoke Transport (`core-hub/core_hub/mcp_router.py`):**
   - Add `class ReverseMcpSessionTransport` implementing `McpSpokeTransport` (`platform`, `list_tools`, `call_tool`, `close`, plus `cancel_request(req_id)`).
   - `call_tool(tool_name, arguments)`:
     - Checks `sse_ready_event` (awaits up to `300 ms` handshake grace if `closed_event` not set). If no active SSE reader attaches within grace window, returns `_error_envelope(..., code=ToolErrorCode.TARGET_NOT_FOUND, retryable=True, message="Target spoke offline...")`.
     - Mints unguessable correlation ID `f"rev_{secrets.token_urlsafe(12)}"`, creates `asyncio.Future` inside `pending_outbound`, pushes JSON-RPC `2.0` `"tools/call"` request into `session_state.outbound_queue`, awaits result within timeout (`TOOL_REGISTRY[tool_name].timeout_ms / 1000.0`), unwraps structured `ToolResultEnvelope`, and ensures cleanup in `finally:` (`pending_outbound.pop(req_id, None)`).
     - Passes result through `_quarantine_envelope(..., platform=self._platform)` so all untrusted Android data (`notifications.read`, `clipboard.manage`, `ui.inspect`) carries `<untrusted_os_data source="tool@android">` escaping automatically!
   - Integrates cleanly with `McpRouter.cancel_tool_call(call_id)` so barge-in cancellations abort pending Hub wait futures immediately instead of waiting for phone timeout.

3. **Target Routing Across Orchestrator, Gemini Live & Routines (`parity.py`, `orchestrator.py`, `hub_tools.py`, `routines.py`):**
   - **`shared_contracts/parity.py`:** Add optional parameter `include_target_platform: bool = False` to `compile_live_function_declarations()` (default `False` so every existing parity unit test & `SCHEMAS.json` stays 100% invariant!). When `True`, injects an optional property `"targetPlatform": {"type": "string", "enum": ["host", "windows", "android", "macos", "linux"], "description": "..."}` into compiled LLM function parameter schemas without touching `SCHEMAS.json`.
   - **`core_hub/hub_tools.py`:** Add Tier-1 Hub tool `device.list_spokes` returning currently registered platforms (`["windows", "android"]`), host platform, and spoke transport readiness metadata (`connected`, `activeSse`, `deviceLabel`).
   - **`core_hub/orchestrator.py`:**
     - Add helper `_resolve_target_platform_and_clean_args(explicit_platform, raw_args) -> tuple[OsPlatform, dict[str, Any]]`: pops `"targetPlatform"` (or legacy alias `"target_platform"`) before `PolicyEngine` Pydantic validation; resolves `"host"`/`None` -> `self._settings.host_platform`, or maps `"windows"|"android"|"macos"|"linux"` -> canonical `OsPlatform`.
     - Trigger `push_context_update()` automatically whenever a spoke connects or disconnects (`registeredSpokes` summary pushed cleanly via `session.send_context_update(...)`).
     - Ensure `evaluate_and_dispatch()` propagates `platform` cleanly even during `OfflineCircuitBreaker` (`Ollama`) fallback!
   - **`security_policy/nonce_manager.py` & `security_policy/engine.py`:**
     - Extend `canonical_action_digest(tool_name, args, *, platform: OsPlatform | str | None = None)` and `NonceManager.issue(...)` / `NonceManager.consume(...)` with backward-compatible optional `platform` binding (omitted key keeps existing callers/tests unchanged; when `PolicyEngine` evaluates `request`, pass `platform=request.platform` so Tier-2 nonces bind cryptographically to the target device!).
     - Annotate cross-device Tier-2 challenge reasons when `request.platform != host_platform` (e.g. prefix/suffix naming `[Target: android]`) so spoken confirmation prompts unmistakably tell the user *which* device is about to run the Tier-2 action.
   - **`core_hub/routines.py` & `core_hub/console.py`:**
     - Add `target_platform: Literal["host", "windows", "android", "macos", "linux"] = Field(default="host", alias="targetPlatform")` to `RoutineStepInput` and `RoutineManageStepInput`.
     - `_routine_step_dispatcher()` passes step-level resolved `target_platform` into `evaluate_and_dispatch(platform=...)`.
     - Add optional **Target Device** selector (`Host (Auto)`, `Windows`, `Android`) per step inside the Visual Routine Builder in `console.py` (`>= 44px` touch target, zero `innerHTML`).

### 6.3 Data Flow & Edge Cases
1. **Cross-Device Voice Turn:** User speaks into Windows mic: *"Turn on my phone's flashlight"* -> `gemini-3.8-live` calls `system.control_center(target="flashlight", action="on", targetPlatform="android")` -> Orchestrator strips `targetPlatform`, passes `platform=OsPlatform.ANDROID` to `PolicyEngine` (`ALLOW`, `TIER_1`), `McpRouter.dispatch` selects `ReverseMcpSessionTransport(ANDROID)` -> enqueues JSON-RPC `tools/call` on Android's `GET /mcp` stream -> Android toggles camera torch (`ToolRegistry.kt`) & `POST`s JSON-RPC result -> Hub returns `202`, resolves `Future`, logs SHA-256 audit entry (`platform="android"`), Gemini speaks confirmation in `< 800 ms` flow.
2. **Simultaneous Android Reconnect Race:** Android switches from LAN Wi-Fi to 5G Tailscale (`VoiceForegroundService` `ConnectivityManager.NetworkCallback`). New `/mcp initialize` + `GET /mcp` authenticates and replaces `OsPlatform.ANDROID` in `mcp_router`; old session's `closed_event` triggers clean teardown after unregistering ONLY if the slot still points to the old transport identity (guarded swap prevents an old cleanup handler from deleting the newly registered transport!).
3. **Barge-In Mid-Phone-Action:** User interrupts mid-call (`BidiGenerateContentToolCallCancellation`) -> `orchestrator` cancels in-flight dispatch `asyncio.Task` -> `mcp_router.cancel_tool_call` removes `req_id` from `pending_outbound` and suppresses any late Android reply -> Zero `send_tool_response` leak.
4. **Tier-2 Cross-Device Safety:** *"Restart my phone"* or *"Send Enter on Android dictation"* pops `targetPlatform="android"`, evaluates `TIER_2` on `OsPlatform.ANDROID`, mints a canonical `NonceManager` digest including the target `platform` so confirming `"restart Notepad"` or another host action cannot approve `"restart phone"`, requires `USER_MIC` or `ANDROID_MIC` speech after challenge timestamp, and logs immutable `logs/actions.jsonl`.

### 6.4 Verification Strategy
- **Unit Tests (`tests/unit/test_reverse_mcp_transport.py`):**
  - Mock `_McpSessionState` handshake timing, `SSE` stream guard (fail-fast `TARGET_NOT_FOUND` vs delivery within 300ms), `POST /mcp` response correlation (`202`), forged/mismatched `req_id` rejection, `quarantine_untrusted_text` on Android replies, barge-in cancellation mid-flight, and `targetPlatform` stripping while keeping `SCHEMAS.json` parity (`verify_registry_against_canonical_json() == []`).
- **Integration Tests (`tests/integration/test_cross_device_mesh.py`):**
  - FastAPI `TestClient` / `httpx.AsyncClient` full round-trip: `POST /mcp` (`initialize` as `"omni-voice-android-spoke"`) -> background `GET /mcp` SSE consumer simulating Android `ToolRegistry` -> Hub dispatches `system.control_center(target="flashlight", action="on", targetPlatform="android")` and a 2-step cross-device routine (`Step 1: windows app.launch` + `Step 2: android system.control_center`) -> asserts both succeed end-to-end with SHA-256 audit verification.
- **Static & Hygiene Gates (matching `GEMINI.md`):** `uv run pytest -v`, `uv run mypy --strict ...`, `uv run ruff check .`, `uv run python scripts/check_zero_stubs.py --strict-dirs`, `gitleaks`.

---

## 7. Complete Decision Log

| # | Decision | Alternatives Considered | Why Selected | Reversibility |
| :-: | :--- | :--- | :--- | :--- |
| **D1** | Select Cross-Device Reverse MCP Mesh & Target Routing for `v2.7.0` | Scheduled cron routines, acoustic speaker ID, FTS5 file RAG | Unlocks dormant client code already shipped in Android `v2.6.2` (`McpStreamableHttpClient.kt`) for max user impact cleanly | High (additive Hub layer) |
| **D2** | Inject optional `targetPlatform` only at Live/LLM declaration boundary (`compile_live_function_declarations(include_target_platform=True)`) | Add field to all 21 `SCHEMAS.json` input schemas; duplicate tools per OS (`android__*`) | Preserves 100% 4-OS `SCHEMAS.json` contract parity, avoids doubling Gemini Live tool list, keeps Android `v2.6.2` compatible | High (flag-controlled) |
| **D3** | Build `ReverseMcpSessionTransport` over Streamable HTTP `/mcp` (`GET` push + `POST` `202` response correlation) | Overload `/ws/audio` WebSocket; Android inbound HTTP listener | Compliant with `GEMINI.md` Rule 2.3 and `McpStreamableHttpClient.kt`; traversal-safe over Tailscale/CGNAT | High (encapsulated in `McpSpokeTransport`) |
| **D4** | Bind `NonceManager` digest + audit records explicitly to resolved `OsPlatform`, enforce `<= 300 ms` fail-fast on missing SSE stream, swap spokes by identity reference | Auto-trust remote phone confirmations; unbounded timeout queues | Prevents cross-device privilege escalation, late-disconnect race bugs, and hanging voice turns | High |
| **D5** | Track single active `OsPlatform.ANDROID` slot with nullable `deviceId` field | Full multi-phone fleet address book in `v2.7.0` | Applies YAGNI cleanly while keeping schema future-proof for `deviceId` multi-device maps | Medium/Easy (dict key extension) |
