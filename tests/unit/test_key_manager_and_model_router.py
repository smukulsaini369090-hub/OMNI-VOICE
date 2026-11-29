"""Unit and integration tests for multi-key failover (ApiKeyManager) and Adaptive ModelRouter."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings, load_clean_env
from fastapi.testclient import TestClient
from shared_contracts.security_types import BANNED_LIVE_MODELS

# Synthetic test-only placeholder keys (never real credentials)
FAKE_AQ_KEY = "AQ.FakeTestCandidate0000000000000000000000001"
FAKE_TYPO_KEY = "AlzaFakeTestCandidate000000000000000000000002"
FAKE_REPAIRED_KEY = "AIzaFakeTestCandidate000000000000000000000002"
FAKE_BACKUP_KEY = "AIzaFakeTestCandidate000000000000000000000003"


@dataclass
class _FakeModelInfo:
    name: str
    supported_actions: list[str] = field(default_factory=list)
    display_name: str = ""


class _FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def test_mask_api_key_never_exposes_secret_middle() -> None:
    from core_hub.key_manager import mask_api_key

    masked = mask_api_key(FAKE_REPAIRED_KEY)
    assert masked == f"{FAKE_REPAIRED_KEY[:6]}...{FAKE_REPAIRED_KEY[-4:]}"
    assert FAKE_REPAIRED_KEY not in masked
    assert mask_api_key("short") == "***"


def test_load_clean_env_unsets_vertex_and_google_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"GEMINI_API_KEYS={FAKE_AQ_KEY},{FAKE_TYPO_KEY}\n"
        f"GEMINI_API_KEY={FAKE_TYPO_KEY}\n"
        "GEMINI_FAST_MODEL=gemini-3.8-live\n"
        "GEMINI_THINKING_MODEL=gemini-3.8-live-extended-thinking\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GOOGLE_API_KEY", "stale-google-key-should-be-cleared")
    monkeypatch.setenv("GOOGLE_GENAI_USE_VERTEXAI", "true")
    monkeypatch.delenv("GEMINI_API_KEYS", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    load_clean_env(env_file)

    assert "GOOGLE_API_KEY" not in os.environ
    assert "GOOGLE_GENAI_USE_VERTEXAI" not in os.environ
    assert FAKE_AQ_KEY in os.environ["GEMINI_API_KEYS"]


async def test_key_manager_startup_probe_ocr_repair_and_discard_invalid() -> None:
    from core_hub.key_manager import ApiKeyManager, KeyHealthState, KeyProbeOutcome

    probed_keys: list[str] = []

    async def fake_probe(candidate_key: str) -> KeyProbeOutcome:
        probed_keys.append(candidate_key)
        if candidate_key.startswith("AQ."):
            return KeyProbeOutcome(
                ok=False,
                status_code=401,
                error_code="ACCESS_TOKEN_TYPE_UNSUPPORTED",
                message="AQ tokens require OAuth2 bearer, not api_key",
                permanent=True,
            )
        if candidate_key == FAKE_REPAIRED_KEY:
            return KeyProbeOutcome(ok=True, status_code=200, message="OK")
        return KeyProbeOutcome(
            ok=False,
            status_code=400,
            error_code="API_KEY_INVALID",
            message="API key not valid",
            permanent=True,
        )

    manager = ApiKeyManager(
        raw_keys=[FAKE_AQ_KEY, FAKE_TYPO_KEY],
        probe_fn=fake_probe,
    )
    statuses = await manager.probe_all()

    assert FAKE_REPAIRED_KEY in probed_keys
    active = manager.get_active_key()
    assert active == FAKE_REPAIRED_KEY
    repaired_records = [s for s in statuses if s.masked_key.endswith(FAKE_REPAIRED_KEY[-4:])]
    assert repaired_records
    assert any(s.repaired_from_ocr for s in repaired_records)
    assert any(s.state == KeyHealthState.DISABLED for s in statuses if s.masked_key.startswith("AQ."))  # noqa: E501


async def test_key_manager_failover_exponential_cooldown_and_recovery() -> None:
    from core_hub.key_manager import ApiKeyManager, KeyHealthState, KeyProbeOutcome

    clock = _FakeClock(1000.0)
    probe_should_succeed = True

    async def fake_probe(candidate_key: str) -> KeyProbeOutcome:
        if probe_should_succeed:
            return KeyProbeOutcome(ok=True, status_code=200, message="OK")
        return KeyProbeOutcome(
            ok=False, status_code=429, error_code="RESOURCE_EXHAUSTED", permanent=False
        )

    manager = ApiKeyManager(
        raw_keys=[FAKE_REPAIRED_KEY, FAKE_BACKUP_KEY],
        probe_fn=fake_probe,
        clock=clock,
    )
    await manager.probe_all()
    assert manager.get_active_key() == FAKE_REPAIRED_KEY

    # First 429 puts key1 on 60s cooldown and rotates to key2
    fail1 = manager.report_failure(FAKE_REPAIRED_KEY, status_code=429, error_code="RESOURCE_EXHAUSTED")  # noqa: E501
    assert fail1.rotated is True
    assert fail1.all_keys_exhausted is False
    assert manager.get_active_key() == FAKE_BACKUP_KEY

    # Fail key2 -> all keys exhausted, triggers offline fallback condition
    fail2 = manager.report_failure(FAKE_BACKUP_KEY, status_code=429, error_code="RESOURCE_EXHAUSTED")  # noqa: E501
    assert fail2.all_keys_exhausted is True
    assert manager.get_active_key() is None

    # Advance past 60s -> recovery probe brings keys back
    clock.advance(61.0)
    recovered = await manager.recover_cooled_keys()
    assert recovered is True
    assert manager.get_active_key() == FAKE_REPAIRED_KEY

    # Escalating cooldowns: 60s -> 300s -> 900s
    manager.report_failure(FAKE_REPAIRED_KEY, status_code=429, error_code="RESOURCE_EXHAUSTED")
    clock.advance(301.0)
    await manager.recover_cooled_keys()
    manager.report_failure(FAKE_REPAIRED_KEY, status_code=503, error_code="UNAVAILABLE")
    statuses = {s.masked_key: s for s in manager.status_snapshot()}
    k1_status = statuses[f"{FAKE_REPAIRED_KEY[:6]}...{FAKE_REPAIRED_KEY[-4:]}"]
    assert k1_status.state == KeyHealthState.COOLDOWN
    assert k1_status.cooldown_remaining_s == pytest.approx(900.0, abs=1.0)


async def test_model_router_discovery_priority_demotion_and_ollama_fallback() -> None:
    from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
    from core_hub.model_router import AdaptiveModelRouter

    clock = _FakeClock(5000.0)
    discovered = [
        _FakeModelInfo(
            name="models/gemini-2.0-flash-live-001",
            supported_actions=["bidiGenerateContent"],
        ),
        _FakeModelInfo(
            name="models/gemini-2.5-flash",
            supported_actions=["generateContent"],
        ),
        _FakeModelInfo(
            name="models/gemini-3.8-live",
            supported_actions=["bidiGenerateContent", "generateContent"],
        ),
        _FakeModelInfo(
            name="models/gemini-3.8-live-extended-thinking",
            supported_actions=["bidiGenerateContent", "generateContent"],
        ),
        _FakeModelInfo(
            name="models/gemini-live-2.5-flash-preview",
            supported_actions=["bidiGenerateContent"],
        ),
    ]

    async def fake_list_models(_api_key: str) -> list[Any]:
        return discovered

    async def fake_probe_key(_key: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200)

    async def fake_ollama_tags(_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    key_mgr = ApiKeyManager(raw_keys=[FAKE_REPAIRED_KEY], probe_fn=fake_probe_key, clock=clock)
    await key_mgr.probe_all()

    router = AdaptiveModelRouter(
        settings=HubSettings(ollama_model="qwen2.5:3b"),
        key_manager=key_mgr,
        list_models_fn=fake_list_models,
        ollama_tags_fn=fake_ollama_tags,
        clock=clock,
    )
    caps = await router.discover_models(force=True)
    discovered_ids = [c.model_id for c in caps]
    for banned in BANNED_LIVE_MODELS:
        assert banned not in discovered_ids
    assert "gemini-2.5-flash" not in discovered_ids

    # Priority 1: fast primary
    sel1 = await router.select_best_model(complex_workflow=False)
    assert sel1.model_id == "gemini-3.8-live"
    assert sel1.is_offline_ollama is False

    # Priority 2: complex workflow picks extended-thinking
    sel_complex = await router.select_best_model(complex_workflow=True)
    assert sel_complex.model_id == "gemini-3.8-live-extended-thinking"

    # High TTFB (>1500ms) x3 demotes Priority 1 cleanly
    for _ in range(3):
        router.record_turn_outcome("gemini-3.8-live", ttfb_ms=1750.0)
    sel_after_slow = await router.select_best_model(complex_workflow=False)
    assert sel_after_slow.model_id == "gemini-3.8-live-extended-thinking"

    # 404 demotes extended-thinking -> Priority 3 dynamic verified bidi model
    router.record_turn_outcome("gemini-3.8-live-extended-thinking", status_code=404)
    sel_fallback = await router.select_best_model(complex_workflow=False)
    assert sel_fallback.model_id == "gemini-live-2.5-flash-preview"
    assert sel_fallback.priority_tier == 3

    # 404 on Priority 3 + exhausted cloud -> Priority 4 auto-detected Ollama model
    router.record_turn_outcome("gemini-live-2.5-flash-preview", status_code=404)
    sel_offline = await router.select_best_model(complex_workflow=False)
    assert sel_offline.is_offline_ollama is True
    assert sel_offline.model_id == "qwen2.5:3b"
    assert sel_offline.priority_tier == 4


def test_admin_reload_keys_endpoint_is_authenticated_loopback_and_masked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"GEMINI_API_KEYS={FAKE_REPAIRED_KEY}\nOMNI_MCP_BEARER_TOKEN=local-admin-bearer-token\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OMNI_MCP_BEARER_TOKEN", "local-admin-bearer-token")
    monkeypatch.setenv("GEMINI_API_KEYS", FAKE_REPAIRED_KEY)

    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub.db",
        audit_log_path=tmp_path / "actions.jsonl",
        streamable_http_bearer_token="local-admin-bearer-token",
    )
    app = create_app(settings=settings, dotenv_path=env_file)

    with TestClient(app) as client:
        unauth = client.post("/admin/reload-keys")
        assert unauth.status_code == 401

        resp = client.post(
            "/admin/reload-keys",
            headers={"Authorization": "Bearer local-admin-bearer-token"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["reloaded"] is True
        assert FAKE_REPAIRED_KEY not in str(body)
        assert f"{FAKE_REPAIRED_KEY[:6]}...{FAKE_REPAIRED_KEY[-4:]}" in str(body)


async def test_live_client_and_orchestrator_failover_across_404_and_429(tmp_path: Path) -> None:
    import contextlib
    from collections.abc import AsyncIterator

    from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
    from core_hub.live_client import LiveSessionClient
    from core_hub.memory_store import AsyncSQLiteMemoryStore
    from core_hub.model_router import AdaptiveModelRouter
    from core_hub.offline_fallback import CircuitState
    from core_hub.orchestrator import OmniOrchestrator
    from google.genai import types

    clock = _FakeClock(9000.0)
    attempts: list[tuple[str, str | None]] = []

    class _FakeSession:
        async def send_context_update(self, *, system_instruction: Any = None, tools: Any = None) -> None:  # noqa: E501
            return None

        async def send_tool_response(self, *, function_responses: Any) -> None:
            return None

        async def send_realtime_input(self, **kwargs: Any) -> None:
            return None

        async def send_client_content(self, *, turns: Any = None, turn_complete: bool = True) -> None:  # noqa: E501
            return None

        async def receive(self) -> AsyncIterator[types.LiveServerMessage]:
            if False:
                yield types.LiveServerMessage()

        async def close(self) -> None:
            return None

    async def fake_probe(candidate_key: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200)

    async def fake_list_models(_api_key: str) -> list[Any]:
        return [
            _FakeModelInfo(name="models/gemini-3.8-live", supported_actions=["bidiGenerateContent"]),  # noqa: E501
            _FakeModelInfo(
                name="models/gemini-3.8-live-extended-thinking",
                supported_actions=["bidiGenerateContent"],
            ),
            _FakeModelInfo(
                name="models/gemini-live-2.5-flash-preview",
                supported_actions=["bidiGenerateContent"],
            ),
        ]

    async def fake_ollama(_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    key_mgr = ApiKeyManager(
        raw_keys=[FAKE_REPAIRED_KEY, FAKE_BACKUP_KEY],
        probe_fn=fake_probe,
        clock=clock,
    )
    settings = HubSettings(
        sqlite_db_path=tmp_path / "orch.db",
        audit_log_path=tmp_path / "audit.jsonl",
        max_wss_reconnect_retries=1,
        ollama_model="qwen2.5:3b",
    )
    router = AdaptiveModelRouter(
        settings=settings,
        key_manager=key_mgr,
        list_models_fn=fake_list_models,
        ollama_tags_fn=fake_ollama,
        clock=clock,
    )

    @contextlib.asynccontextmanager
    async def fake_connector(model: str, _cfg: types.LiveConnectConfig) -> AsyncIterator[_FakeSession]:  # noqa: E501
        active = key_mgr.get_active_key()
        attempts.append((model, active))
        if model == "gemini-3.8-live":
            err = RuntimeError("MODEL_NOT_FOUND")
            err.code = 404
            raise err
        if active == FAKE_REPAIRED_KEY:
            err = RuntimeError("RESOURCE_EXHAUSTED")
            err.code = 429
            raise err
        yield _FakeSession()

    live = LiveSessionClient(
        settings,
        key_manager=key_mgr,
        model_router=router,
        connector_factory=fake_connector,
    )
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=AsyncSQLiteMemoryStore(tmp_path / "orch.db"),
        key_manager=key_mgr,
        model_router=router,
        live_client=live,
    )
    try:
        await orch.start(connect_live=True, probe_keys_on_start=True)
        assert live.connected is True
        assert live.active_model == "gemini-3.8-live-extended-thinking"
        assert attempts[0] == ("gemini-3.8-live", FAKE_REPAIRED_KEY)
        assert attempts[1][1] == FAKE_BACKUP_KEY
        assert orch.circuit_breaker.state == CircuitState.CLOSED
    finally:
        await orch.close()

