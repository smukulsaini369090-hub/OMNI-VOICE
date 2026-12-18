# TASKS.md — OMNI-VOICE v2.7.0 Release & Hardening Ledger

**Design Spec:** [docs/superpowers/specs/2026-12-08-cross-device-reverse-mcp-mesh-design.md](docs/superpowers/specs/2026-12-08-cross-device-reverse-mcp-mesh-design.md)  
**Architecture Contract:** [ARCHITECTURE.md](ARCHITECTURE.md)

## Sequential Execution Plan (`v2.7.0` Shipped + Pass 1 Hardening)

- [x] **Task 1: Target Platform Extraction, Live Declaration Compilation & Tier-2 Platform Digest Binding**
  - **Targets:** `shared-contracts/shared_contracts/parity.py`, `shared-contracts/shared_contracts/__init__.py`, `security-policy/security_policy/nonce_manager.py`, `security-policy/security_policy/engine.py`, `tests/unit/test_reverse_mcp_transport.py`
  - **Scope:** Added `extract_target_platform` + `compile_live_function_declarations(include_target_platform=False)` and bound `canonical_action_digest` / `NonceManager` / `PolicyEngine` to resolved `OsPlatform`.

- [x] **Task 2: Reverse Streamable HTTP Spoke Transport & Session Lifecycle**
  - **Targets:** `core-hub/core_hub/mcp_router.py`, `core-hub/core_hub/app.py`, `tests/unit/test_reverse_mcp_transport.py`, `tests/integration/test_cross_device_mesh.py`
  - **Scope:** Added `ReverseMcpSessionTransport` with `POST /mcp` HTTP `202` correlation, `GET /mcp` SSE disconnect cleanup, bounded `outbound_queue(maxsize=64)`, liveness tracking, single-writer SSE superseding, and cancelled RPC filtering.

- [x] **Task 3: `device.list_spokes` Hub Tool & Cross-Device Orchestration**
  - **Targets:** `core-hub/core_hub/hub_tools.py`, `core-hub/core_hub/orchestrator.py`, `core-hub/core_hub/offline_fallback.py`, `core-hub/core_hub/session_manager.py`
  - **Scope:** Registered all 5 Hub tools alongside the 21 universal OS MCP tools, enabled cross-device routing in live & offline modes, added bounded FIFO Tier-2 challenge queue (`maxlen=8`), and propagated paused offline routine states.

- [x] **Task 4: Cross-Device Voice Routines (`targetPlatform` per step) & Visual Routine Builder UI**
  - **Targets:** `core-hub/core_hub/routines.py`, `core-hub/core_hub/memory_store.py`, `core-hub/core_hub/console.py`, `tests/unit/test_voice_routines.py`, `tests/integration/test_cross_device_mesh.py`
  - **Scope:** Added per-step `targetPlatform` persistence, execution, and Visual Routine Builder target device UI with strict SHA-256 CSP compliance.

- [x] **Task 5: Pass 1 Security, Android Spoke, Win32 HUD DPI & Ops Hardening**
  - **Targets:** `core-hub/core_hub/{app,console,hud,secret_store,vision_stream}.py`, `omni_mcp_windows/screen_capture.py`, `mcp-adapters/android/**`, `scripts/{floating_hud,tray_app}.py`, `start_omni_voice.ps1`
  - **Scope:** Loopback UI capability token (`X-Omni-UI-Token`), fail-closed vision overlap/TOCTOU checks, vault advisory locking, Android off-loop SSE dispatch & camera bind-generation fix, Win32 Per-Monitor DPI HUD scaling (`GetDpiForWindow` / `WM_DPICHANGED`), and `start_omni_voice.ps1` stderr logging + pairing token preservation.

- [x] **Task 6: Version `2.7.0` Truth Sync, CI Expansion & Pre-Ship Verification Gates**
  - **Targets:** `pyproject.toml`, `.github/workflows/ci.yml`, `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `TASKS.md`, `web/`
  - **Scope:** Synchronized `2.7.0` across Python, Android, docs, and web showcase; removed unused mypy overrides; added Android Gradle & Next.js CI jobs; verified `pytest`, `mypy --strict`, `ruff`, `check_zero_stubs.py`, and web build gates.

- [x] **Task 7: Wave 1 + Wave 2 Institutional Hardening (`v2.9.0`)**
  - **Targets:** `core-hub/core_hub/{time_parser,vector_index,hub_tools,memory_store,app,console,hud,orchestrator,offline_fallback,session_manager}.py`, `workers/workers/scheduler.py`, `security-policy/security_policy/path_guard.py`, `scripts/{floating_hud,setup_models,tray_app,OmniVoiceLauncher}.*`, `web/e2e/`, `tests/unit/test_wave2_*.py`
  - **Scope:** Stabilized persistent reminders scheduler + hybrid FTS5/MiniLM knowledge index (8 Hub tools total) + Playwright E2E; hardened PathGuard/vector_index TOCTOU & corrupted-BLOB handling; added forward-only `PRAGMA user_version` migrations (`SCHEMA_VERSION = 2`) + retention pruning, auth-gated redacted `GET /admin/diagnostics/export`, soak/chaos tests, config/doc drift reconciliation, and `v2.9.0` version parity.
