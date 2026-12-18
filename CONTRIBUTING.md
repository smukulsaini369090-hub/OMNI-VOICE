# Contributing to OMNI-VOICE

Thank you for contributing to **OMNI-VOICE**! Please follow the setup, coding standards, and verification gates below so every change preserves sub-800ms voice latency, cross-platform MCP parity, and the 3-tier security sandbox.

---

## 1. Local Development Setup

### Prerequisites
- **Python 3.11+** (target runtime **3.12**) and [`uv`](https://docs.astral.sh/uv/)
- **Windows 11**, **macOS 14+**, or **Linux** (Wayland/X11)
- Optional: **Ollama** (for local offline LLM fallback) and **.NET Framework `csc.exe`** on Windows (for building `OMNI-VOICE.exe`)

### Bootstrap Workspace & Models
```bash
# 1. Install all runtime and dev dependencies
uv sync --all-groups

# 2. Download Silero VAD, openWakeWord, and optional Piper TTS ONNX models
uv run python scripts/setup_models.py
# Or verify existing models without downloading:
uv run python scripts/setup_models.py --check
# Or skip Piper TTS if using Windows SAPI / cloud-only voice:
uv run python scripts/setup_models.py --skip-piper

# 3. Create your local environment config (never commit .env!)
cp .env.example .env
```

---

## 2. Engineering & Security Standards

All contributions must comply with [`.agents/rules/omnivoice-context.md`](.agents/rules/omnivoice-context.md) and [`SECURITY_MATRIX.md`](SECURITY_MATRIX.md):

- **Allowed Gemini Live Models Only:** Use `gemini-3.8-live`, `gemini-3.8-live-extended-thinking` (with `ThinkingConfig(thinking_level=HIGH)`), or `AdaptiveModelRouter` / `Ollama` fallback. Never introduce deprecated or non-Live model IDs.
- **Strict Typing & Validation:** Every Python function, method, and return value requires strict type annotations (`mypy --strict`). All MCP schemas and policy payloads use Pydantic v2 (`ConfigDict(strict=True, extra="forbid")`).
- **Async-First:** Never block the `asyncio` event loop with `time.sleep()`, synchronous HTTP (`requests`), or blocking Win32/COM/audio calls—offload blocking FFI/COM calls via `asyncio.to_thread` or dedicated threads.
- **Zero-Stub Law:** No `TODO`, `FIXME`, `XXX`, `HACK`, `NotImplementedError`, `pass`-only stubs, or mock drivers in production directories.
- **No Suppression Escape Hatches:** Do not add `# noqa`, `# type: ignore`, or `# nosec` to bypass lint, type, or security gates unless strictly justified in an existing rule boundary.
- **Zero Unsafe Primitives:** Never use `eval()`, `exec()`, `pickle.loads()`, `yaml.load()` without `SafeLoader`, `subprocess(..., shell=True)`, or `os.system()`. Always canonicalize paths via `Path.resolve()` and quarantine untrusted external strings with `quarantine_untrusted_text`.
- **Cross-Platform MCP Parity:** Keep [`SCHEMAS.json`](SCHEMAS.json), [`shared-contracts/shared_contracts/tool_schemas.py`](shared-contracts/shared_contracts/tool_schemas.py), and all 4 OS spokes (Windows, macOS, Linux, Android) in sync.

---

## 3. Test-Driven Development & Verification Gates

Write failing unit/red-team tests first (**Red -> Green -> Refactor**), then run all local verification checks before opening a PR:

```bash
# 1. Lint & formatting
uv run ruff check .

# 2. Strict static type checking
uv run mypy --strict shared-contracts/shared_contracts security-policy/security_policy audio-pipeline/audio_pipeline core-hub/core_hub workers/workers mcp-adapters/windows/omni_mcp_windows mcp-adapters/macos/omni_mcp_macos mcp-adapters/linux/omni_mcp_linux scripts/tray_app.py scripts/health_check.py scripts/benchmark_latency.py scripts/check_zero_stubs.py scripts/setup_models.py

# 3. Zero-stub & banned-primitive AST audit
uv run python scripts/check_zero_stubs.py --strict-dirs

# 4. Full test suite (unit, integration, red-team)
uv run pytest -v

# 5. Latency & SLA benchmark
uv run python scripts/benchmark_latency.py
```

---

## 4. Pull Request Checklist

- [ ] Tests added/updated for new behavior or bug fixes (`tests/unit/`, `tests/integration/`, or `tests/redteam/`).
- [ ] `uv run ruff check .` passes with zero warnings or errors.
- [ ] `uv run mypy --strict ...` passes with zero errors.
- [ ] `uv run python scripts/check_zero_stubs.py --strict-dirs` reports `"passed": true` and `"violationCount": 0`.
- [ ] `uv run pytest -v` passes completely without skipped regressions.
- [ ] No secrets, `.env` files, private certificates/keys, or personal paths (`C:\Users\...`) are included in diffs.
- [ ] Documentation (`README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`) updated if public CLI flags, schemas, or workflows changed.
