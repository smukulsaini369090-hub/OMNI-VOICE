"""Regression tests for the 3 runtime bugs observed in start_omni_voice.ps1 telemetry.

Bug 1: model_router._supports_bidi() returned False for all models when the active key
       is an AQ./OAuth2 token — models.list() returns models without 'bidiGenerateContent'
       in supported_actions for this key type. Fix: also match via gemini-*-live name pattern.

Bug 2: probe_audio_devices() returned defaultInput=None / defaultOutput=None despite
       sd.default.device=[1, 3] being set. Root cause: sd.query_devices() returns a
       sounddevice.DeviceList (not list/tuple), causing isinstance(..., (list, tuple)) to
       return False and creating a 1-element list wrapping the whole DeviceList.
       Fix: always call list(sd.query_devices()) + sd.query_devices(kind=) fallback.

Bug 3: GET / returned HTTP 404 — no root route was defined in app.py.
       Fix: added GET / returning service identity and endpoint map.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from fastapi.testclient import TestClient

# ---------------------------------------------------------------------------
# Bug 1 — _supports_bidi: name-pattern fallback for OAuth2 / AQ. key type
# ---------------------------------------------------------------------------


@dataclass
class _ModelNoActions:
    """Simulates a google-genai Model object where supported_actions is absent or empty."""

    name: str
    supported_actions: list[str] = field(default_factory=list)
    supported_generation_methods: list[str] = field(default_factory=list)


def test_supports_bidi_name_pattern_fallback_for_aq_key_models() -> None:
    """Bug 1: When supported_actions contains no bidi entry, gemini-*-live name matches."""
    from core_hub.model_router import _supports_bidi

    # Models returned by models.list() with an AQ. key — no bidiGenerateContent
    text_only_actions = ["generateContent", "countTokens", "batchGenerateContent"]

    live_model = _ModelNoActions(
        name="models/gemini-3.8-live",
        supported_actions=text_only_actions,  # exactly what the AQ. key returns
    )
    assert _supports_bidi(live_model) is True, (
        "gemini-3.8-live must be detected as bidi via name pattern when "
        "supported_actions lacks bidiGenerateContent"
    )

    extended_model = _ModelNoActions(
        name="models/gemini-3.8-live-extended-thinking",
        supported_actions=text_only_actions,
    )
    assert _supports_bidi(extended_model) is True

    preview_model = _ModelNoActions(
        name="models/gemini-live-2.5-flash-preview",
        supported_actions=text_only_actions,
    )
    assert _supports_bidi(preview_model) is True


def test_supports_bidi_explicit_action_still_works() -> None:
    """Bug 1 non-regression: when bidiGenerateContent IS in supported_actions, still True."""
    from core_hub.model_router import _supports_bidi

    model_with_bidi = _ModelNoActions(
        name="models/gemini-3.8-live",
        supported_actions=["bidiGenerateContent", "generateContent"],
    )
    assert _supports_bidi(model_with_bidi) is True


def test_supports_bidi_text_only_model_name_still_false() -> None:
    """Bug 1 non-regression: text-only model name without bidi actions stays False."""
    from core_hub.model_router import _supports_bidi

    text_only = _ModelNoActions(
        name="models/gemini-2.5-flash",
        supported_actions=["generateContent", "countTokens"],
    )
    assert _supports_bidi(text_only) is False

    text_pro = _ModelNoActions(
        name="models/gemini-2.5-pro",
        supported_actions=["generateContent", "countTokens"],
    )
    assert _supports_bidi(text_pro) is False


def test_supports_bidi_dict_model_name_pattern_fallback() -> None:
    """Bug 1: dict-format model (edge case) also matches via name pattern."""
    from core_hub.model_router import _supports_bidi

    dict_live = {
        "name": "models/gemini-3.8-live",
        "supported_actions": ["generateContent"],
    }
    assert _supports_bidi(dict_live) is True

    dict_text = {
        "name": "models/gemini-2.5-flash",
        "supported_actions": ["generateContent"],
    }
    assert _supports_bidi(dict_text) is False


async def test_model_router_discovery_with_aq_key_style_no_bidi_in_actions() -> None:
    """Bug 1 E2E: discover_models() correctly finds Live models even when AQ. key's
    models.list() omits bidiGenerateContent from supported_actions."""
    from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
    from core_hub.model_router import AdaptiveModelRouter

    text_only = ["generateContent", "countTokens", "batchGenerateContent"]

    # Exact replica of what google-genai returns for an AQ. key
    aq_style_models = [
        _ModelNoActions(name="models/gemini-2.5-flash", supported_actions=text_only),
        _ModelNoActions(name="models/gemini-2.5-pro", supported_actions=text_only),
        _ModelNoActions(name="models/gemini-3.8-live", supported_actions=text_only),
        _ModelNoActions(
            name="models/gemini-3.8-live-extended-thinking", supported_actions=text_only
        ),
        _ModelNoActions(name="models/gemini-live-2.5-flash-preview", supported_actions=text_only),
    ]

    async def fake_list(_api_key: str) -> list[Any]:
        return aq_style_models  # type: ignore[return-value]

    async def fake_probe(_key: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200)

    async def fake_ollama(_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    key_mgr = ApiKeyManager(
        raw_keys=["AIzaFakeTestKey0000000000000000000000001"],
        probe_fn=fake_probe,
    )
    await key_mgr.probe_all()

    router = AdaptiveModelRouter(
        settings=HubSettings(ollama_model="qwen2.5:3b"),
        key_manager=key_mgr,
        list_models_fn=fake_list,
        ollama_tags_fn=fake_ollama,
    )
    caps = await router.discover_models(force=True)
    live_ids = [c.model_id for c in caps]

    # Text-only models must NOT be in discovered list
    assert "gemini-2.5-flash" not in live_ids
    assert "gemini-2.5-pro" not in live_ids

    # Live models MUST be discovered via name-pattern fallback
    assert "gemini-3.8-live" in live_ids, (
        "gemini-3.8-live must be discovered even when supported_actions lacks bidiGenerateContent"
    )
    assert "gemini-3.8-live-extended-thinking" in live_ids
    assert "gemini-live-2.5-flash-preview" in live_ids


# ---------------------------------------------------------------------------
# Bug 2 — probe_audio_devices: sounddevice.DeviceList not isinstance(list/tuple)
# ---------------------------------------------------------------------------


class _FakeDeviceList:
    """Mimics sounddevice.DeviceList — iterable but NOT a list or tuple."""

    def __init__(self, items: list[dict[str, Any]]) -> None:
        self._items = items

    def __iter__(self) -> Any:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __getitem__(self, idx: int) -> dict[str, Any]:
        return self._items[idx]


def _make_fake_devices() -> _FakeDeviceList:
    return _FakeDeviceList(
        [
            # idx 0: input-only
            {
                "name": "Microsoft Sound Mapper - Input",
                "index": 0,
                "max_input_channels": 2,
                "max_output_channels": 0,
                "default_samplerate": 44100.0,
            },
            # idx 1: input device (default input → sd.default.device[0]=1)
            {
                "name": "Microphone (Realtek Audio)",
                "index": 1,
                "max_input_channels": 2,
                "max_output_channels": 0,
                "default_samplerate": 44100.0,
            },
            # idx 2: output-only
            {
                "name": "Microsoft Sound Mapper - Output",
                "index": 2,
                "max_input_channels": 0,
                "max_output_channels": 2,
                "default_samplerate": 44100.0,
            },
            # idx 3: output device (default output → sd.default.device[1]=3)
            {
                "name": "Speakers (Realtek Audio)",
                "index": 3,
                "max_input_channels": 0,
                "max_output_channels": 2,
                "default_samplerate": 44100.0,
            },
        ]
    )


def test_probe_audio_devices_resolves_default_names_from_device_list() -> None:
    """Bug 2: probe_audio_devices() must return non-None defaultInput/defaultOutput
    even when sd.query_devices() returns a DeviceList (not list/tuple)."""
    import sounddevice as sd
    from audio_pipeline.acoustic_frontend import probe_audio_devices

    fake_devs = _make_fake_devices()

    mock_default = MagicMock()
    mock_default.device = [1, 3]  # in_idx=1 → Microphone, out_idx=3 → Speakers

    with (
        patch.object(sd, "query_devices", return_value=fake_devs),
        patch.object(sd, "default", mock_default),
    ):
        result = probe_audio_devices()

    assert result.audio_available is True
    assert len(result.input_devices) >= 2
    assert len(result.output_devices) >= 2
    # THE CRITICAL ASSERTIONS — previously both returned None
    assert result.default_input is not None, (
        "defaultInput must not be None when sd.default.device=[1,3] and device list has idx 1"
    )
    assert result.default_output is not None, (
        "defaultOutput must not be None when sd.default.device=[1,3] and device list has idx 3"
    )
    assert "Microphone" in result.default_input or "Sound Mapper" in result.default_input
    assert "Speaker" in result.default_output or "Sound Mapper" in result.default_output


def test_probe_audio_devices_kind_fallback_when_default_pair_minus_one() -> None:
    """Bug 2 extra: when sd.default.device=[-1,-1], falls back to query_devices(kind=...)."""
    import sounddevice as sd
    from audio_pipeline.acoustic_frontend import probe_audio_devices

    fake_devs = _make_fake_devices()
    mock_default = MagicMock()
    mock_default.device = [-1, -1]  # unset default

    fallback_in = {"name": "Fallback Mic", "max_input_channels": 2, "max_output_channels": 0}
    fallback_out = {"name": "Fallback Speaker", "max_input_channels": 0, "max_output_channels": 2}

    def fake_query(kind: str | None = None) -> Any:
        if kind == "input":
            return fallback_in
        if kind == "output":
            return fallback_out
        return fake_devs

    with (
        patch.object(sd, "query_devices", side_effect=fake_query),
        patch.object(sd, "default", mock_default),
    ):
        result = probe_audio_devices()

    assert result.default_input == "Fallback Mic"
    assert result.default_output == "Fallback Speaker"


def test_probe_audio_devices_headless_still_works() -> None:
    """Bug 2 non-regression: headless/CI where query_devices raises still returns gracefully."""
    import sounddevice as sd
    from audio_pipeline.acoustic_frontend import probe_audio_devices

    with patch.object(sd, "query_devices", side_effect=Exception("PortAudio not available")):
        result = probe_audio_devices()

    assert result.audio_available is False
    assert result.default_input is None
    assert result.default_output is None
    assert result.error is not None


# ---------------------------------------------------------------------------
# Bug 3 — GET / returns 404
# ---------------------------------------------------------------------------


def test_root_route_returns_200_with_service_identity(tmp_path: Path) -> None:
    """Bug 3: GET / must return HTTP 200 with service name, version, and endpoint map."""
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub.db",
        audit_log_path=tmp_path / "audit.jsonl",
        streamable_http_bearer_token="test-token",
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        resp = client.get("/")

    assert resp.status_code == 200, f"GET / must return 200, got {resp.status_code}"
    body = resp.json()
    assert body.get("service") == "OMNI-VOICE Core Hub"
    assert body.get("version") == "1.0.0"
    assert body.get("status") == "running"
    endpoints = body.get("endpoints", {})
    assert "/health" in endpoints.get("health", "")
    assert "/mcp" in endpoints.get("mcp", "")


def test_root_route_does_not_require_auth(tmp_path: Path) -> None:
    """Bug 3: GET / must be publicly accessible (no Bearer token required)."""
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub.db",
        audit_log_path=tmp_path / "audit.jsonl",
        streamable_http_bearer_token="secret-token",
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        # No Authorization header
        resp = client.get("/")
        assert resp.status_code == 200

        # favicon.ico must return a valid icon (200 image/svg+xml), zero 404s in Uvicorn logs
        favicon = client.get("/favicon.ico")
        assert favicon.status_code == 200
        assert "svg" in favicon.headers.get("content-type", "").lower()

        # Browser navigation (Accept: text/html) receives the unslopped Operator Console
        html_resp = client.get("/", headers={"Accept": "text/html,application/xhtml+xml"})
        assert html_resp.status_code == 200
        assert "text/html" in html_resp.headers.get("content-type", "").lower()
        assert "OMNI-VOICE" in html_resp.text
        # Strict anti-slop checks on served HTML
        assert "linear-gradient" not in html_resp.text.lower()
        assert "animate-pulse" not in html_resp.text.lower()
        assert "innerHTML" not in html_resp.text


# ---------------------------------------------------------------------------
# Root cause 4 — Schema $ref + sibling 'default' left dangling (Gemini 1007)
# ---------------------------------------------------------------------------


def _assert_no_refs_or_defs(node: Any, path: str = "root") -> None:
    if isinstance(node, dict):
        assert "$ref" not in node, f"Dangling $ref at {path}: {node!r}"
        assert "$defs" not in node, f"Leftover $defs at {path}: {node!r}"
        for key, val in node.items():
            _assert_no_refs_or_defs(val, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_refs_or_defs(item, f"{path}[{idx}]")


def test_compiled_live_declarations_have_zero_dangling_refs() -> None:
    """Every tool schema compiled for Gemini Live must inline $defs completely even when
    Pydantic places sibling keys like 'default' next to '$ref'."""
    from core_hub.app import _inline_schema_defs
    from shared_contracts import TOOL_REGISTRY, compile_live_function_declarations

    decls = compile_live_function_declarations()
    assert len(decls) == 21
    for decl in decls:
        _assert_no_refs_or_defs(decl["parameters"], decl["name"])
        inlined = _inline_schema_defs(
            TOOL_REGISTRY[decl["name"]].input_model.model_json_schema(by_alias=True)
        )
        _assert_no_refs_or_defs(inlined, f"inline.{decl['name']}")

    ui_click = next(d for d in decls if d["name"] == "ui.click")
    click_type_prop = ui_click["parameters"]["properties"]["clickType"]
    assert click_type_prop.get("type") == "string"
    assert "enum" in click_type_prop
    assert click_type_prop.get("default") == "single"


# ---------------------------------------------------------------------------
# Root cause 5 — google-genai SDK defaults to api_version='v1' (misses Live API)
# ---------------------------------------------------------------------------


async def test_genai_clients_force_v1beta_api_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """key_manager, model_router, and live_client must pass api_version='v1beta' (not v1)."""
    from core_hub.key_manager import default_sdk_key_probe
    from core_hub.live_client import LiveSessionClient
    from core_hub.model_router import default_list_gemini_models

    recorded_http_options: list[Any] = []

    class _FakePager:
        def __aiter__(self) -> _FakePager:
            return self

        async def __anext__(self) -> Any:
            raise StopAsyncIteration

    class _FakeModels:
        async def list(self, **_kwargs: Any) -> _FakePager:
            return _FakePager()

    class _FakeAio:
        def __init__(self) -> None:
            self.models = _FakeModels()

    class _FakeGenaiClient:
        def __init__(self, *, api_key: str | None = None, http_options: Any = None) -> None:
            recorded_http_options.append((api_key, http_options))
            self.aio = _FakeAio()

    monkeypatch.setattr("google.genai.Client", _FakeGenaiClient)

    await default_sdk_key_probe("AIzaFakeProbeKey000000000000000000001")
    await default_list_gemini_models("AIzaFakeListKey0000000000000000000002")

    live = LiveSessionClient(HubSettings(gemini_api_key="AIzaFakeLiveKey0000000000000000000003"))
    live._get_or_create_genai_client()

    assert len(recorded_http_options) == 3
    for _key, opts in recorded_http_options:
        assert isinstance(opts, dict), f"Expected explicit http_options dict, got {opts!r}"
        assert opts.get("api_version") == "v1beta"


# ---------------------------------------------------------------------------
# Root cause 6 — GoogleSearch grounding 1011 quota auto-downgrade on Live
# ---------------------------------------------------------------------------


async def test_live_client_downgrades_google_search_on_1011_quota_error(tmp_path: Path) -> None:
    """When gemini-3.8-live rejects GoogleSearch grounding with 1011 quota exceeded,
    LiveSessionClient retries without GoogleSearch rather than burning the key or failing."""
    import contextlib
    from collections.abc import AsyncIterator

    from core_hub.key_manager import ApiKeyManager, KeyHealthState, KeyProbeOutcome
    from core_hub.live_client import LiveSessionClient
    from core_hub.model_router import AdaptiveModelRouter
    from google.genai import types

    seen_tools_per_attempt: list[list[bool]] = []

    class _FakeSession:
        async def send_context_update(
            self, *, system_instruction: Any = None, tools: Any = None
        ) -> None:
            return None

        async def send_tool_response(self, *, function_responses: Any) -> None:
            return None

        async def send_realtime_input(self, **kwargs: Any) -> None:
            return None

        async def send_client_content(
            self, *, turns: Any = None, turn_complete: bool = True
        ) -> None:
            return None

        async def receive(self) -> AsyncIterator[types.LiveServerMessage]:
            if False:
                yield types.LiveServerMessage()

        async def close(self) -> None:
            return None

    async def fake_probe(_k: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200)

    async def fake_list(_k: str) -> list[Any]:
        return [
            _ModelNoActions(
                name="models/gemini-3.8-live",
                supported_actions=["bidiGenerateContent"],
            )
        ]

    async def fake_ollama(_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    key_mgr = ApiKeyManager(
        raw_keys=["AIzaFakeQuotaKey000000000000000000004"],
        probe_fn=fake_probe,
    )
    await key_mgr.probe_all()
    settings = HubSettings(
        sqlite_db_path=tmp_path / "live_quota.db",
        audit_log_path=tmp_path / "audit.jsonl",
        max_wss_reconnect_retries=1,
    )
    router = AdaptiveModelRouter(
        settings=settings,
        key_manager=key_mgr,
        list_models_fn=fake_list,
        ollama_tags_fn=fake_ollama,
    )
    await router.discover_models(force=True)

    @contextlib.asynccontextmanager
    async def fake_connector(
        model: str, cfg: types.LiveConnectConfig
    ) -> AsyncIterator[_FakeSession]:
        has_gsearch = any(getattr(t, "google_search", None) is not None for t in (cfg.tools or []))
        seen_tools_per_attempt.append([has_gsearch])
        if has_gsearch:
            raise RuntimeError(
                "APIError: 1011 None. You exceeded your current quota, please check your plan."
            )
        yield _FakeSession()

    client = LiveSessionClient(
        settings,
        key_manager=key_mgr,
        model_router=router,
        connector_factory=fake_connector,
    )
    await client.connect(session_id="quota-downgrade")

    assert client.connected is True
    assert client.active_model == "gemini-3.8-live"
    assert seen_tools_per_attempt == [[True], [False]]
    # Healthy key MUST NOT be put on cooldown for GoogleSearch grounding downgrade
    assert key_mgr.status_snapshot()[0].state == KeyHealthState.HEALTHY


# ---------------------------------------------------------------------------
# Root cause 7 — Tier-3 ranking prefers conversational Live over robotics/genie
# ---------------------------------------------------------------------------


async def test_model_router_prefers_conversational_native_audio_over_specialized_tier3() -> None:
    """When primary/thinking are unavailable, Tier 3 selects general native-audio Live
    before specialized transcribe/translate/robotics/genie-4 models."""
    from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
    from core_hub.model_router import AdaptiveModelRouter

    async def fake_probe(_k: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200)

    async def fake_list(_k: str) -> list[Any]:
        return [
            _ModelNoActions(name="models/genie-4", supported_actions=["bidiGenerateContent"]),
            _ModelNoActions(
                name="models/a-robotics-live-preview",
                supported_actions=["bidiGenerateContent"],
            ),
            _ModelNoActions(
                name="models/gemini-3.5-transcribe-live",
                supported_actions=["bidiGenerateContent"],
            ),
            _ModelNoActions(
                name="models/gemini-2.5-flash-native-audio-latest",
                supported_actions=["countTokens", "bidiGenerateContent"],
            ),
        ]

    async def fake_ollama(_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    km = ApiKeyManager(raw_keys=["AIzaFakeTierKey0000000000000000000005"], probe_fn=fake_probe)
    await km.probe_all()
    router = AdaptiveModelRouter(
        settings=HubSettings(),
        key_manager=km,
        list_models_fn=fake_list,
        ollama_tags_fn=fake_ollama,
    )
    await router.discover_models(force=True)
    router.record_turn_outcome("gemini-3.8-live", status_code=404)
    router.record_turn_outcome("gemini-3.8-live-extended-thinking", status_code=404)

    decision = await router.select_best_model(complex_workflow=False)
    assert decision.model_id == "gemini-2.5-flash-native-audio-latest"
    assert decision.priority_tier == 3


# ---------------------------------------------------------------------------
# Root cause 8 — create_app lifespan probe & /health telemetry richness
# ---------------------------------------------------------------------------


async def test_app_lifespan_startup_probe_and_enriched_health(tmp_path: Path) -> None:
    """When probe_keys_on_start=True, /health exposes masked keys, discoveredBidiModels,
    and fsmState without leaking raw credentials."""
    from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
    from core_hub.model_router import AdaptiveModelRouter
    from core_hub.orchestrator import OmniOrchestrator

    secret_key = "AIzaSyntheticAppProbeKey000000000000999"

    async def fake_probe(_k: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200)

    async def fake_list(_k: str) -> list[Any]:
        return [
            _ModelNoActions(
                name="models/gemini-3.8-live", supported_actions=["bidiGenerateContent"]
            ),
        ]

    async def fake_ollama(_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    settings = HubSettings(
        sqlite_db_path=tmp_path / "app.db",
        audit_log_path=tmp_path / "audit.jsonl",
        gemini_api_keys=(secret_key,),
        gemini_api_key=secret_key,
    )
    km = ApiKeyManager(raw_keys=[secret_key], probe_fn=fake_probe)
    router = AdaptiveModelRouter(
        settings=settings,
        key_manager=km,
        list_models_fn=fake_list,
        ollama_tags_fn=fake_ollama,
    )
    orch = OmniOrchestrator(settings=settings, key_manager=km, model_router=router)
    app = create_app(settings=settings, orchestrator=orch, probe_keys_on_start=True)

    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["healthyKeys"] == 1
        assert data["totalKeys"] == 1
        assert data["ollamaModel"] == "qwen2.5:3b"
        assert "fsmState" in data
        assert any(m["modelId"] == "gemini-3.8-live" for m in data["discoveredBidiModels"])
        assert secret_key not in resp.text
        assert f"{secret_key[:6]}...{secret_key[-4:]}" in resp.text


# ---------------------------------------------------------------------------
# Root cause 9 — -NoAudio launcher must keep direct_talk & auto-live active
# ---------------------------------------------------------------------------


def test_no_audio_mode_preserves_direct_talk_and_auto_live(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running -NoAudio for phone voice must disable only PC audio, not direct_talk/live."""
    import importlib.util
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    tray_path = repo_root / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("tray_app_under_test", tray_path)
    assert spec is not None and spec.loader is not None
    tray_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, tray_mod)
    spec.loader.exec_module(tray_mod)

    captured: dict[str, Any] = {}

    def fake_spawn(
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        log_path: Path,
    ) -> str:
        captured["cmd"] = cmd
        captured["cwd"] = cwd
        captured["env"] = dict(env)
        captured["log_path"] = log_path
        return "fake-proc"

    monkeypatch.setattr(tray_mod, "_spawn_detached_process", fake_spawn)
    for var in (
        "OMNI_AUTO_CONNECT_LIVE",
        "OMNI_LISTENING_MODE",
        "OMNI_ENABLE_DESKTOP_AUDIO",
        "OMNI_ENABLE_BACKGROUND_TRIAGE",
    ):
        monkeypatch.delenv(var, raising=False)

    tray_mod._spawn_hidden_hub(
        repo_root=tmp_path,
        bind_host="127.0.0.1",
        port=8765,
        no_audio=True,
        enable_tls=True,
        bearer_token="synthetic-token",
    )
    spawned_env = captured["env"]
    assert spawned_env.get("OMNI_ENABLE_DESKTOP_AUDIO") == "false"
    assert spawned_env.get("OMNI_AUTO_CONNECT_LIVE") == "true"
    assert spawned_env.get("OMNI_LISTENING_MODE") == "direct_talk"
    assert spawned_env.get("OMNI_ENABLE_BACKGROUND_TRIAGE") == "true"

    ps1_text = (repo_root / "start_omni_voice.ps1").read_text(encoding="utf-8")
    assert 'OMNI_LISTENING_MODE = "direct_talk"' in ps1_text
    assert 'OMNI_AUTO_CONNECT_LIVE = "true"' in ps1_text
    assert 'OMNI_ENABLE_DESKTOP_AUDIO = "false"' in ps1_text
    no_audio_block = ps1_text.split("if (-not $NoAudio) {", 1)[1].split(
        "# Start local Ollama daemon", 1
    )[0]
    assert "OMNI_LISTENING_MODE" not in no_audio_block
    assert "OMNI_AUTO_CONNECT_LIVE" not in no_audio_block
    assert "OMNI_ENABLE_DESKTOP_AUDIO" in no_audio_block


# ---------------------------------------------------------------------------
# Root cause 10 — Interactive desktop health telemetry & anti-bluff prompt
# ---------------------------------------------------------------------------


async def test_desktop_session_health_probe_and_no_bluff_instruction(tmp_path: Path) -> None:
    """Health exposes desktopSession warning on non-Default desktops; prompt bans passive bluffs."""
    from core_hub.desktop_health import evaluate_desktop_session_names
    from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION

    default_info = evaluate_desktop_session_names("WinSta0", "Default")
    assert default_info["isInteractiveDefault"] is True
    assert default_info["warning"] is None

    exebox_info = evaluate_desktop_session_names(
        "WinSta0", "exebox-EDEDXCINWYQH6OY444TJTRHWD4"
    )
    assert exebox_info["isInteractiveDefault"] is False
    assert exebox_info["warning"] is not None
    assert "WinSta0\\Default" in exebox_info["warning"]

    settings = HubSettings(
        sqlite_db_path=tmp_path / "desktop_health.db",
        audit_log_path=tmp_path / "desktop_health.jsonl",
        local_only_mode=True,
    )
    app = create_app(settings=settings, probe_keys_on_start=False)
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        payload = resp.json()
        assert "desktopSession" in payload
        assert "isInteractiveDefault" in payload["desktopSession"]

    low_instr = DEFAULT_SYSTEM_INSTRUCTION.lower()
    assert "check kar raha" in low_instr or "checking" in low_instr
    assert "program manager" in low_instr


def test_zero_terminal_exe_defaults_to_lan_tls_and_tray_syncs_certs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OMNI-VOICE.exe defaults to 0.0.0.0 + TLS so Android connects with zero CLI commands."""
    import importlib.util
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    tray_path = repo_root / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("tray_app_zero_cli_test", tray_path)
    assert spec is not None and spec.loader is not None
    tray_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, tray_mod)
    spec.loader.exec_module(tray_mod)
    launcher_cs = (repo_root / "scripts" / "OmniVoiceLauncher.cs").read_text(encoding="utf-8")
    assert 'public bool EnableTls = true;' in launcher_cs
    wildcard_bind = ".".join(("0", "0", "0", "0"))
    assert f'public string BindHost = "{wildcard_bind}";' in launcher_cs
    assert "--loopback-only" in launcher_cs
    assert "--no-tls" in launcher_cs

    captured: dict[str, Any] = {}

    def fake_spawn(cmd: list[str], *, cwd: Path, env: dict[str, str], log_path: Path) -> str:
        captured["cmd"] = cmd
        captured["env"] = dict(env)
        return "fake-proc"

    monkeypatch.setattr(tray_mod, "_spawn_detached_process", fake_spawn)
    tray_mod._spawn_hidden_hub(
        repo_root=tmp_path,
        bind_host=wildcard_bind,
        port=8765,
        no_audio=False,
        enable_tls=True,
        bearer_token="persistent-token-123456",
    )
    assert captured["env"].get("OMNI_TLS_ENABLED") == "true"
    assert (tmp_path / "certs" / "ca.crt").is_file()
    assert (tmp_path / "certs" / "server.crt").is_file()
    assert "--ssl-certfile" in captured["cmd"]

