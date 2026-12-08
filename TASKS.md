# TASKS.md — OMNI-VOICE v2.7.0 Cross-Device Reverse MCP Mesh

**Design Spec:** [docs/superpowers/specs/2026-12-08-cross-device-reverse-mcp-mesh-design.md](docs/superpowers/specs/2026-12-08-cross-device-reverse-mcp-mesh-design.md)  
**Architecture Contract:** [ARCHITECTURE.md](ARCHITECTURE.md)

## Sequential Execution Plan

- [x] **Task 1: Target Platform Extraction, Live Declaration Compilation & Tier-2 Platform Digest Binding**
  - **Targets:** `shared-contracts/shared_contracts/parity.py`, `shared-contracts/shared_contracts/__init__.py`, `security-policy/security_policy/nonce_manager.py`, `security-policy/security_policy/engine.py`, `tests/unit/test_reverse_mcp_transport.py`
  - **Scope:** Add `extract_target_platform(args, *, default_platform)` + `compile_live_function_declarations(include_target_platform=False)` (default `False` keeps `SCHEMAS.json` parity unchanged); extend `canonical_action_digest` and `NonceManager.issue/consume` with optional `platform` binding passed from `PolicyEngine.evaluate()` plus `[Target: <platform>]` annotation when `platform` diverges or explicitly targets remote spoke.
  - **Gate:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_shared_contracts.py tests/unit/test_security_policy.py tests/unit/test_reverse_mcp_transport.py -v` and `.\.venv\Scripts\mypy.exe --strict shared-contracts/shared_contracts security-policy/security_policy`

- [x] **Task 2: Reverse Streamable HTTP Spoke Transport & Session Lifecycle**
  - **Targets:** `core-hub/core_hub/mcp_router.py`, `core-hub/core_hub/app.py`, `tests/unit/test_reverse_mcp_transport.py`, `tests/integration/test_cross_device_mesh.py`
  - **Scope:** Add `ReverseMcpSessionTransport` implementing `McpSpokeTransport` (SSE readiness wait `<= 300 ms`, fast-fail `TARGET_NOT_FOUND`, unique `rev_<token>` correlation futures, `_quarantine_envelope`, barge-in `cancel_request`, spoke metadata property); extend `_McpSessionState` in `app.py` with spoke identity detection (`X-Omni-Spoke-Platform` header or `clientInfo.name == "omni-voice-android-spoke"`), `POST /mcp` JSON-RPC response correlation returning `202 Accepted`, `GET /mcp` SSE stream attach/teardown with identity-safe unregister + topology callback, and `DELETE /mcp` / expiry cleanup.
  - **Gate:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_reverse_mcp_transport.py tests/integration/test_streamable_http_mcp.py tests/integration/test_cross_device_mesh.py -v`

- [x] **Task 3: `device.list_spokes` Hub Tool & Cross-Device Routing in Orchestrator, SessionManager & Offline Fallback**
  - **Targets:** `core-hub/core_hub/hub_tools.py`, `core-hub/core_hub/orchestrator.py`, `core-hub/core_hub/offline_fallback.py`, `core-hub/core_hub/session_manager.py`, `tests/unit/test_reverse_mcp_transport.py`, `tests/integration/test_cross_device_mesh.py`
  - **Scope:** Register Tier-1 `device.list_spokes` in `HUB_TOOL_SPECS` using injected `spokes_provider`; strip & resolve `targetPlatform` in `OmniOrchestrator.evaluate_and_dispatch()` and `OfflineCircuitBreaker.execute_offline_turn()` before strict Pydantic/Policy validation; pass `platform=target_platform` into `PolicyEngine`, `canonical_action_digest`, `PendingTier2Challenge`, and `McpRouter.dispatch`; push live `BidiGenerateContentContextUpdate` + UI state snapshot on spoke connect/disconnect (`on_spoke_topology_changed`); enable `include_target_platform=True` in `LiveSessionManager.compile_live_tools()` and `OllamaFallbackBackend._build_ollama_tools()`; document cross-device routing rule in `DEFAULT_SYSTEM_INSTRUCTION`.
  - **Gate:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_reverse_mcp_transport.py tests/unit/test_live_orchestrator.py tests/unit/test_voice_routines.py tests/unit/test_v2_memory_persona_reconnect.py tests/integration/test_cross_device_mesh.py -v`

- [x] **Task 4: Cross-Device Voice Routines (`targetPlatform` per step) & Visual Routine Builder UI**
  - **Targets:** `core-hub/core_hub/routines.py`, `core-hub/core_hub/memory_store.py`, `core-hub/core_hub/orchestrator.py`, `core-hub/core_hub/console.py`, `tests/unit/test_voice_routines.py`, `tests/integration/test_cross_device_mesh.py`
  - **Scope:** Add optional `target_platform` (`"host"|"windows"|"android"|"macos"|"linux"`, alias `"targetPlatform"`) on `RoutineStepInput`, `RoutineManageStepInput`, `VoiceRoutineStepData`, SQLite persistence, routine validation/serialization, and `RoutineExecutor.execute_routine` (preserving 3-arg `dispatch_step` signature compatibility); render per-step Target Device selector and target badge chips in Operator Console Visual Routine Builder (`console.py`, CSP-safe DOM nodes, zero `innerHTML`).
  - **Gate:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_voice_routines.py tests/integration/test_cross_device_mesh.py -v` and `.\.venv\Scripts\python.exe -m pytest tests/unit/test_security_hardening_gate.py -v`

- [x] **Task 5: Operator Console UI Verification & Docs Sync**
  - **Targets:** `CHANGELOG.md`, `ARCHITECTURE.md`, `TASKS.md`, live temporary FastAPI Hub verification in Chromium
  - **Scope:** Verified Operator Console Visual Routine Builder Target Device selector + Connected Spokes (`windows, android`) + strict CSP + zero console/HTTP errors across `1440x900` & `390x844` on temporary port `18765`, stopped listener cleanly, and updated `CHANGELOG.md` + `ARCHITECTURE.md`.
  - **Gate:** Chromium QA pass (`18` requests, `0` failures) + zero orphan ports.

- [x] **Task 6: Full Pre-Ship Verification Gates & Local Git Commit**
  - **Targets:** Repository-wide `pytest`, `mypy --strict`, `ruff`, `check_zero_stubs.py --strict-dirs`, `bandit`, `gitleaks`
  - **Scope:** Run all verification gates required by `GEMINI.md`, mark all tasks `[x]` cleanly in `TASKS.md`, and create a clean atomic local commit on `main` (without `git push`).
  - **Gate:** All `GEMINI.md` verification commands exit `0`.
