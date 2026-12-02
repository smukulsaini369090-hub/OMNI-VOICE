"""TDD unit, security, parity, and bug-regression tests for system.control_center & QA fixes."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import LocalInProcessTransport
from core_hub.model_router import AdaptiveModelRouter
from core_hub.offline_fallback import (
    CircuitState,
    LocalLlmBackend,
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    SttBackend,
    TtsBackend,
    format_tool_result_for_speech,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION, SessionResilienceManager
from fastapi.testclient import TestClient
from omni_mcp_linux.server import LinuxMcpServer
from omni_mcp_linux.system_control import LinuxSystemController, LinuxToolError
from omni_mcp_macos.server import MacosMcpServer
from omni_mcp_macos.system_control import MacosSystemController, MacosToolError
from omni_mcp_windows.control_center import (
    SAFE_MS_SETTINGS_URIS,
    QuickSettingsOutcome,
    WindowsControlCenterController,
)
from omni_mcp_windows.server import WindowsMcpServer
from omni_mcp_windows.uia_control import WindowsToolError
from pydantic import ValidationError
from security_policy import (
    HashChainedAuditLogger,
    PathGuard,
    PolicyEngine,
    PrivacyFilter,
)
from shared_contracts import (
    TOOL_REGISTRY,
    ConfirmationOrigin,
    ControlCenterAction,
    ControlCenterTarget,
    ControlToggleState,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    SystemControlCenterInput,
    ToolErrorCode,
    ToolResultEnvelope,
    verify_registry_against_canonical_json,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ANDROID_SRC = (
    REPO_ROOT
    / "mcp-adapters"
    / "android"
    / "app"
    / "src"
    / "main"
    / "kotlin"
    / "com"
    / "omnivoice"
    / "spoke"
)


def _make_policy_engine(tmp_path: Path, name: str = "control_center_audit.jsonl") -> PolicyEngine:
    return PolicyEngine(
        path_guard=PathGuard(),
        audit_logger=HashChainedAuditLogger(tmp_path / name),
        privacy_filter=PrivacyFilter(),
    )


def test_control_center_schema_registry_and_canonical_json(tmp_path: Path) -> None:
    assert "system.control_center" in TOOL_REGISTRY
    assert len(TOOL_REGISTRY) == 21
    assert verify_registry_against_canonical_json() == []

    spec = TOOL_REGISTRY["system.control_center"]
    assert spec.security_tier == SecurityTier.TIER_1
    assert spec.default_scheduling == SchedulingPolicy.WHEN_IDLE

    parsed_default = SystemControlCenterInput.model_validate({"target": "all_status"})
    assert parsed_default.target == ControlCenterTarget.ALL_STATUS
    assert parsed_default.action == ControlCenterAction.STATUS

    with pytest.raises(ValidationError):
        SystemControlCenterInput.model_validate({"target": "all_status", "action": "on"})

    with pytest.raises(ValidationError):
        SystemControlCenterInput.model_validate(
            {"target": "wifi", "action": "on", "extraKey": True}
        )

    with pytest.raises(ValidationError):
        SystemControlCenterInput.model_validate(
            {"target": "ms-settings:windowsdefender", "action": "open_settings"}
        )


def test_control_center_policy_tiers_and_nonce_enforcement(tmp_path: Path) -> None:
    engine = _make_policy_engine(tmp_path)

    # Tier 1: status, open_settings, connectivity recovery ON / Airplane OFF, benign UX toggles
    tier1_cases: list[dict[str, Any]] = [
        {"target": "all_status", "action": "status"},
        {"target": "wifi", "action": "status"},
        {"target": "wifi", "action": "on"},
        {"target": "bluetooth", "action": "on"},
        {"target": "airplane_mode", "action": "off"},
        {"target": "hotspot", "action": "off"},
        {"target": "night_light", "action": "toggle"},
        {"target": "battery_saver", "action": "on"},
        {"target": "dnd", "action": "on"},
        {"target": "dark_theme", "action": "toggle"},
        {"target": "flashlight", "action": "on"},
        {"target": "cast", "action": "open_settings"},
        {"target": "location", "action": "open_settings"},
    ]
    for idx, args in enumerate(tier1_cases):
        dec = engine.evaluate(
            PolicyEvaluationRequest(
                tool_name="system.control_center",
                args=args,
                platform=OsPlatform.WINDOWS,
                session_id=f"s_t1_{idx}",
                actor="gemini-live",
                confirmation_origin=ConfirmationOrigin.USER_MIC,
            )
        )
        assert dec.allowed is True, args
        assert dec.tier == SecurityTier.TIER_1, args

    # Tier 2: connectivity & safety kill-switches require 15s confirmation nonce
    tier2_cases: list[dict[str, Any]] = [
        {"target": "airplane_mode", "action": "on"},
        {"target": "airplane_mode", "action": "toggle"},
        {"target": "wifi", "action": "off"},
        {"target": "wifi", "action": "toggle"},
        {"target": "bluetooth", "action": "off"},
        {"target": "bluetooth", "action": "toggle"},
        {"target": "mobile_data", "action": "off"},
        {"target": "location", "action": "off"},
        {"target": "hotspot", "action": "on"},
        {"target": "hotspot", "action": "toggle"},
    ]
    for idx, args in enumerate(tier2_cases):
        dec = engine.evaluate(
            PolicyEvaluationRequest(
                tool_name="system.control_center",
                args=args,
                platform=OsPlatform.WINDOWS,
                session_id=f"s_t2_{idx}",
                actor="gemini-live",
                confirmation_origin=ConfirmationOrigin.USER_MIC,
            )
        )
        assert dec.allowed is False, args
        assert dec.kind == PolicyDecisionKind.REQUIRE_NONCE, args
        assert dec.tier == SecurityTier.TIER_2, args
        assert dec.challenge is not None

    # Valid spoken confirmation nonce approves Tier-2 action, and cannot be reused
    challenge_dec = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="system.control_center",
            args={"target": "airplane_mode", "action": "on"},
            platform=OsPlatform.WINDOWS,
            session_id="s_t2_nonce",
            actor="gemini-live",
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
    )
    assert challenge_dec.challenge is not None
    approved = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="system.control_center",
            args={"target": "airplane_mode", "action": "on"},
            platform=OsPlatform.WINDOWS,
            session_id="s_t2_nonce",
            actor="gemini-live",
            confirmation_nonce=challenge_dec.challenge.nonce,
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
    )
    assert approved.allowed is True
    assert approved.tier == SecurityTier.TIER_2

    # Tier 3: shell injection / unexpected keys hard-blocked
    blocked = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="system.control_center",
            args={"target": "wifi", "action": "on", "shellCmd": "rm -rf /"},
            platform=OsPlatform.WINDOWS,
            session_id="s_t3",
            actor="gemini-live",
        )
    )
    assert blocked.allowed is False
    assert blocked.kind == PolicyDecisionKind.DENY_TIER_3
    assert blocked.tier == SecurityTier.TIER_3


async def test_windows_control_center_pywinrt_idempotency_fallback_and_hardware_honesty() -> None:
    radio_state: dict[str, ControlToggleState] = {
        "wifi": ControlToggleState.ON,
        "bluetooth": ControlToggleState.OFF,
    }
    night_light_state = ControlToggleState.ON
    radio_setter_calls: list[tuple[str, bool]] = []
    tether_calls: list[bool] = []
    qs_calls: list[tuple[ControlCenterTarget, ControlCenterAction]] = []
    opened_uris: list[str] = []

    async def fake_radio_reader() -> dict[str, ControlToggleState]:
        return dict(radio_state)

    async def fake_radio_setter(kind: str, turn_on: bool) -> bool:
        radio_setter_calls.append((kind, turn_on))
        radio_state[kind] = ControlToggleState.ON if turn_on else ControlToggleState.OFF
        return True

    async def fake_tethering_reader() -> ControlToggleState:
        return ControlToggleState.OFF

    async def fake_tethering_setter(turn_on: bool) -> bool:
        tether_calls.append(turn_on)
        return True

    async def fake_qs_executor(
        target: ControlCenterTarget, action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        nonlocal night_light_state
        qs_calls.append((target, action))
        next_state = (
            ControlToggleState.ON
            if action != ControlCenterAction.OFF
            else ControlToggleState.OFF
        )
        if target == ControlCenterTarget.NIGHT_LIGHT:
            if action == ControlCenterAction.TOGGLE:
                next_state = (
                    ControlToggleState.OFF
                    if night_light_state == ControlToggleState.ON
                    else ControlToggleState.ON
                )
            night_light_state = next_state
        return QuickSettingsOutcome(
            ok=True,
            state=next_state,
            changed=True,
            already_in_state=False,
            detail=f"Quick Settings updated {target.value}",
        )

    ctrl = WindowsControlCenterController(
        platform_name="win32",
        radio_reader=fake_radio_reader,
        radio_setter=fake_radio_setter,
        tethering_reader=fake_tethering_reader,
        tethering_setter=fake_tethering_setter,
        battery_saver_reader=lambda: ControlToggleState.OFF,
        night_light_reader=lambda: night_light_state,
        dark_theme_reader=lambda: ControlToggleState.ON,
        quick_settings_executor=fake_qs_executor,
        uri_opener=lambda uri: opened_uris.append(uri),
    )

    # 1. all_status returns snapshot including unavailable cellular hardware accurately
    status_out = await ctrl.execute(SystemControlCenterInput(target=ControlCenterTarget.ALL_STATUS))
    assert status_out.executed is True
    assert status_out.changed is False
    by_target = {item.target: item for item in status_out.toggles}
    assert by_target[ControlCenterTarget.WIFI].state == ControlToggleState.ON
    assert by_target[ControlCenterTarget.BLUETOOTH].state == ControlToggleState.OFF
    assert by_target[ControlCenterTarget.MOBILE_DATA].supported is False
    assert by_target[ControlCenterTarget.MOBILE_DATA].state == ControlToggleState.UNAVAILABLE

    # 2. Idempotency: Wi-Fi already ON -> no-op, setter NOT called
    wifi_noop = await ctrl.execute(
        SystemControlCenterInput(target=ControlCenterTarget.WIFI, action=ControlCenterAction.ON)
    )
    assert wifi_noop.executed is True
    assert wifi_noop.already_in_state is True
    assert wifi_noop.changed is False
    assert radio_setter_calls == []

    # 3. Bluetooth OFF -> ON calls PyWinRT radio setter
    bt_on = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.BLUETOOTH, action=ControlCenterAction.ON
        )
    )
    assert bt_on.executed is True
    assert bt_on.changed is True
    assert bt_on.already_in_state is False
    assert bt_on.state == ControlToggleState.ON
    assert bt_on.method_used == "winrt_radio"
    assert radio_setter_calls == [("bluetooth", True)]

    # 4. PyWinRT denied/false triggers clean Win+A UIA fallback
    async def denied_radio_setter(_kind: str, _turn_on: bool) -> bool:
        return False

    ctrl_fallback = WindowsControlCenterController(
        platform_name="win32",
        radio_reader=fake_radio_reader,
        radio_setter=denied_radio_setter,
        tethering_reader=fake_tethering_reader,
        tethering_setter=fake_tethering_setter,
        battery_saver_reader=lambda: ControlToggleState.OFF,
        night_light_reader=lambda: ControlToggleState.OFF,
        dark_theme_reader=lambda: ControlToggleState.ON,
        quick_settings_executor=fake_qs_executor,
        uri_opener=lambda uri: opened_uris.append(uri),
    )
    bt_off_fb = await ctrl_fallback.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.BLUETOOTH,
            action=ControlCenterAction.OFF,
            confirmationNonce="nonce_ok",
        )
    )
    assert bt_off_fb.executed is True
    assert bt_off_fb.method_used == "win_quick_settings_uia"
    assert (ControlCenterTarget.BLUETOOTH, ControlCenterAction.OFF) in qs_calls

    # 5. Hotspot via NetworkOperatorTetheringManager
    hot_on = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.HOTSPOT,
            action=ControlCenterAction.ON,
            confirmationNonce="nonce_ok",
        )
    )
    assert hot_on.executed is True
    assert hot_on.changed is True
    assert hot_on.method_used == "winrt_tethering"
    assert tether_calls == [True]

    # 6. Night Light / Battery Saver / DND via Win+A UIA Quick Settings
    nl_off = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.NIGHT_LIGHT, action=ControlCenterAction.OFF
        )
    )
    assert nl_off.executed is True
    assert nl_off.method_used == "win_quick_settings_uia"

    # 7. Hardware unavailable on Wi-Fi-only Windows laptop never fakes success
    with pytest.raises(WindowsToolError) as mobile_exc:
        await ctrl.execute(
            SystemControlCenterInput(
                target=ControlCenterTarget.MOBILE_DATA, action=ControlCenterAction.ON
            )
        )
    assert mobile_exc.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM
    assert "HARDWARE_UNAVAILABLE" in mobile_exc.value.message

    with pytest.raises(WindowsToolError) as torch_exc:
        await ctrl.execute(
            SystemControlCenterInput(
                target=ControlCenterTarget.FLASHLIGHT, action=ControlCenterAction.ON
            )
        )
    assert torch_exc.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM

    # 8. Strict allowlisted ms-settings: URI opening
    settings_res = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.WIFI, action=ControlCenterAction.OPEN_SETTINGS
        )
    )
    assert settings_res.executed is True
    assert settings_res.settings_uri_opened == SAFE_MS_SETTINGS_URIS[ControlCenterTarget.WIFI]
    assert opened_uris == ["ms-settings:network-wifi"]


async def test_windows_macos_linux_servers_dispatch_control_center_parity() -> None:
    ctrl_win = WindowsControlCenterController(
        platform_name="win32",
        radio_reader=lambda: _async_val(
            {"wifi": ControlToggleState.ON, "bluetooth": ControlToggleState.ON}
        ),
        tethering_reader=lambda: _async_val(ControlToggleState.OFF),
        battery_saver_reader=lambda: ControlToggleState.OFF,
        night_light_reader=lambda: ControlToggleState.OFF,
        dark_theme_reader=lambda: ControlToggleState.ON,
    )
    win_srv = WindowsMcpServer(control_center_controller=ctrl_win)
    win_env = await win_srv.call_tool("system.control_center", {"target": "all_status"})
    assert win_env.ok is True
    assert win_env.data is not None and len(win_env.data["toggles"]) >= 6

    mac_sys = MacosSystemController(
        platform_name="darwin",
        control_cmd_runner=lambda cmd: _async_val((0, "Wi-Fi Power (en0): On")),
        uri_opener=lambda _u: None,
    )
    mac_srv = MacosMcpServer(system_controller=mac_sys)
    mac_env = await mac_srv.call_tool(
        "system.control_center", {"target": "wifi", "action": "status"}
    )
    assert mac_env.ok is True
    assert mac_env.data is not None and mac_env.data["state"] == "on"
    with pytest.raises(MacosToolError) as mac_err:
        await mac_sys.system_control_center(
            SystemControlCenterInput(
                target=ControlCenterTarget.FLASHLIGHT, action=ControlCenterAction.ON
            )
        )
    assert mac_err.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM

    lin_sys = LinuxSystemController(
        platform_name="linux",
        control_cmd_runner=lambda cmd: _async_val(
            (0, "enabled" if "nmcli" in cmd[0] else "'prefer-dark'")
        ),
        uri_opener=lambda _u: None,
    )
    lin_srv = LinuxMcpServer(system_controller=lin_sys)
    lin_env = await lin_srv.call_tool(
        "system.control_center", {"target": "wifi", "action": "status"}
    )
    assert lin_env.ok is True
    assert lin_env.data is not None and lin_env.data["state"] == "on"
    with pytest.raises(LinuxToolError) as lin_err:
        await lin_sys.system_control_center(
            SystemControlCenterInput(
                target=ControlCenterTarget.FLASHLIGHT, action=ControlCenterAction.ON
            )
        )
    assert lin_err.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM


def test_android_shizuku_adapter_enum_only_and_oem_quick_settings_present() -> None:
    shizuku_kt = ANDROID_SRC / "ShizukuControlAdapter.kt"
    a11y_kt = ANDROID_SRC / "OmniAccessibilityService.kt"
    main_kt = ANDROID_SRC / "MainActivity.kt"

    assert shizuku_kt.is_file(), "ShizukuControlAdapter.kt must exist"
    s_text = shizuku_kt.read_text(encoding="utf-8")
    assert "optInEnabled" in s_text
    assert "http://" not in s_text
    assert "Runtime.getRuntime().exec" not in s_text
    assert "svc" in s_text and "wifi" in s_text

    a_text = a11y_kt.read_text(encoding="utf-8")
    assert "GLOBAL_ACTION_QUICK_SETTINGS" in a_text
    # Pixel/AOSP, Samsung One UI, and Oppo ColorOS tile labels
    assert "Eye comfort" in a_text or "Night Light" in a_text
    assert "Power saving" in a_text
    assert "WLAN" in a_text

    m_text = main_kt.read_text(encoding="utf-8")
    assert "Shizuku" in m_text


async def test_offline_connectivity_recovery_speech_formatter_and_prompts(tmp_path: Path) -> None:
    lower_sys = DEFAULT_SYSTEM_INSTRUCTION.lower()
    assert "system.control_center" in lower_sys
    assert "airplane" in lower_sys

    cc_env = ToolResultEnvelope(
        ok=True,
        toolName="system.control_center",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=12.0,
        quarantined=False,
        data={
            "executed": True,
            "changed": True,
            "alreadyInState": False,
            "target": "wifi",
            "action": "on",
            "state": "on",
            "methodUsed": "winrt_radio",
            "detail": "Wi-Fi turned on.",
            "toggles": [],
            "settingsUriOpened": None,
        },
    )
    assert "wi-fi" in format_tool_result_for_speech("system.control_center", cc_env).lower()

    # Offline connectivity recovery: network offline -> user asks Ollama to turn Wi-Fi ON
    class _StubStt(SttBackend):
        async def transcribe(self, pcm_16khz: bytes) -> str:
            return "wifi on kar"

    class _StubLlm(LocalLlmBackend):
        async def propose_tool_or_reply(
            self, user_text: str, *, system_prompt: str | None = None
        ) -> OfflineLlmDecision:
            assert system_prompt is not None and "system.control_center" in system_prompt
            return OfflineLlmDecision(
                tool_name="system.control_center",
                arguments={"target": "wifi", "action": "on"},
                spoken_reply="",
            )

    class _StubTts(TtsBackend):
        async def synthesize(self, text: str) -> bytes:
            return b"\x00\x01" * 960

    ctrl_win = WindowsControlCenterController(
        platform_name="win32",
        radio_reader=lambda: _async_val(
            {"wifi": ControlToggleState.OFF, "bluetooth": ControlToggleState.OFF}
        ),
        radio_setter=lambda _k, _v: _async_val(True),
        tethering_reader=lambda: _async_val(ControlToggleState.OFF),
        battery_saver_reader=lambda: ControlToggleState.OFF,
        night_light_reader=lambda: ControlToggleState.OFF,
        dark_theme_reader=lambda: ControlToggleState.ON,
    )
    win_srv = WindowsMcpServer(control_center_controller=ctrl_win)
    local_spoke = LocalInProcessTransport(OsPlatform.WINDOWS)
    local_spoke.register_tool(
        "system.control_center",
        lambda args: win_srv.call_tool("system.control_center", args),
    )
    policy = _make_policy_engine(tmp_path)
    from core_hub.mcp_router import McpRouter

    mcp_router = McpRouter()
    mcp_router.register_spoke(OsPlatform.WINDOWS, local_spoke)
    off_settings = HubSettings(
        sqlite_db_path=tmp_path / "offline_wifi_rec.db",
        audit_log_path=tmp_path / "offline_wifi_rec_audit.jsonl",
        auto_register_host_spoke=False,
    )
    breaker = OfflineCircuitBreaker(
        settings=off_settings,
        stt_backend=_StubStt(),
        llm_backend=_StubLlm(),
        tts_backend=_StubTts(),
    )
    breaker.trip("Network disconnected")
    assert breaker.is_open is True

    result = await breaker.execute_offline_turn(
        transcript_override="wifi on kar",
        platform=OsPlatform.WINDOWS,
        policy_engine=policy,
        mcp_router=mcp_router,
        session_id="offline_wifi_rec",
        system_prompt="Use system.control_center to recover Wi-Fi when offline.",
    )
    assert result.tool_result is not None
    assert result.tool_result.ok is True
    assert result.tool_result.tool_name == "system.control_center"
    assert result.tool_result.data is not None and result.tool_result.data["state"] == "on"


async def test_set_local_only_false_closes_circuit_breaker_even_when_discovery_exceeds_900ms(
    tmp_path: Path,
) -> None:
    class _FakeClock:
        def __init__(self) -> None:
            self.now = 100.0

        def __call__(self) -> float:
            return self.now

        def advance(self, sec: float) -> None:
            self.now += sec

    class _ConnectedLive(LiveSessionClient):
        def __init__(
            self, cfg: HubSettings, mgr: SessionResilienceManager, router: AdaptiveModelRouter
        ) -> None:
            super().__init__(cfg, session_manager=mgr, model_router=router)
            self._mock_connected = False

        @property
        def connected(self) -> bool:
            return self._mock_connected

        async def connect(self, *, session_id: str = "default", **_kw: Any) -> Any:
            self._mock_connected = True
            return None

        async def close(self) -> None:
            self._mock_connected = False

        async def send_context_update(self, **_kw: Any) -> None:
            return None

        async def receive_messages(self) -> AsyncIterator[Any]:
            if False:
                yield None

    settings = HubSettings(
        sqlite_db_path=tmp_path / "rec_bug.db",
        audit_log_path=tmp_path / "rec_bug_audit.jsonl",
        auto_register_host_spoke=False,
        gemini_api_keys=("AIzaSyFakeTestKeyForBugRegression1234567890",),
    )

    async def fake_probe(key: str) -> KeyProbeOutcome:
        return KeyProbeOutcome(ok=True, status_code=200, message="OK")

    async def slow_list_models(_api_key: str) -> list[dict[str, object]]:
        # Paginated model discovery genuinely takes >900 ms (simulate 40 ms vs 10 ms threshold)
        await asyncio.sleep(0.04)
        return [{"name": "models/gemini-3.8-live", "supported_actions": ["bidiGenerateContent"]}]

    key_mgr = ApiKeyManager(raw_keys=settings.resolved_api_keys, probe_fn=fake_probe)
    await key_mgr.probe_all()
    router = AdaptiveModelRouter(
        settings=settings,
        key_manager=key_mgr,
        list_models_fn=slow_list_models,
        ollama_tags_fn=lambda _u: _async_val(["qwen2.5:3b"]),
    )
    clk = _FakeClock()
    breaker = OfflineCircuitBreaker(
        settings=settings,
        recovery_rtt_threshold_ms=10.0,
        clock=clk,
    )
    mgr = SessionResilienceManager(settings)
    live = _ConnectedLive(settings, mgr, router)
    orch = OmniOrchestrator(
        settings=settings,
        key_manager=key_mgr,
        model_router=router,
        circuit_breaker=breaker,
        live_client=live,
        session_manager=mgr,
    )
    try:
        await orch.set_local_only(True)
        assert orch.is_offline_active() is True
        assert orch.circuit_breaker.state == CircuitState.OPEN

        # Operator switches back to Cloud; discovery takes 40ms > 10ms recovery threshold
        await orch.set_local_only(False)
        assert orch.circuit_breaker.state == CircuitState.CLOSED
        assert orch.is_offline_active() is False
        assert live.connected is True

        # If cloud discovery genuinely fails, circuit remains OPEN
        async def failing_list_models(_api_key: str) -> list[dict[str, object]]:
            raise RuntimeError("offline_dns_error")

        router._list_models_fn = failing_list_models
        await orch.set_local_only(True)
        await orch.set_local_only(False)
        assert orch.circuit_breaker.state == CircuitState.OPEN
        assert orch.is_offline_active() is True
    finally:
        await orch.close()


def test_console_render_memories_memoizes_unchanged_list_and_exposes_21_tools(
    tmp_path: Path,
) -> None:
    app = create_app(
        HubSettings(
            sqlite_db_path=tmp_path / "ui_cc.db",
            audit_log_path=tmp_path / "ui_cc_audit.jsonl",
            auto_register_host_spoke=False,
            local_only_mode=True,
        )
    )
    with TestClient(app) as client:
        assert client.get("/health").json()["toolCount"] == 21
        html = client.get("/", headers={"Accept": "text/html"}).text
        assert 'id="sb-tools">21<' in html
        assert "Control Status" in html and "Airplane Mode (Tier-2)" in html
        # Verify renderMemories memoization & armed-button preservation guard against Bug 2
        assert "lastMemoriesSignature" in html
        assert "if (nextSig === lastMemoriesSignature" in html


async def _async_val(value: Any) -> Any:
    return value
