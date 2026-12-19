"""Unit & integration tests for Tier-2 grounding, phantom STT, ThinkingConfig, and headphones."""

from __future__ import annotations

import math
import struct
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from audio_pipeline import (
    INPUT_FRAME_BYTES,
    AudioEndpointInfo,
    DesktopAudioConfig,
    DesktopAudioEngine,
    EndpointKind,
    TopologyEvent,
)
from core_hub.config import AudioAutoSwitchPolicy, AudioProfile, HubSettings, ListeningMode
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import LocalInProcessTransport, McpRouter
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.model_router import AdaptiveModelRouter
from core_hub.orchestrator import OmniOrchestrator, _is_phantom_noise_stt
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION, SessionResilienceManager
from google.genai import types
from security_policy import HashChainedAuditLogger, NonceManager, PolicyEngine
from shared_contracts import (
    ConfirmationOrigin,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
)


class _FakeLiveSession:
    def __init__(self) -> None:
        self.client_contents: list[dict[str, Any]] = []
        self.sent_audio: list[bytes] = []
        self.tool_responses: list[Any] = []

    async def send_realtime_input(self, **kwargs: Any) -> None:
        audio = kwargs.get("audio")
        if audio is not None and getattr(audio, "data", None):
            self.sent_audio.append(bytes(audio.data))

    async def send_tool_response(self, *, function_responses: list[Any]) -> None:
        self.tool_responses.extend(function_responses)

    async def send_client_content(self, *, turns: Any, turn_complete: bool = True) -> None:
        self.client_contents.append({"turns": turns, "turn_complete": turn_complete})

    async def send_context_update(self, **_kwargs: Any) -> None:
        return None

    async def receive(self) -> Any:
        if False:
            yield None


class _MutableClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> float:
        self.now += delta
        return self.now


def _build_orchestrator(
    tmp_path: Path,
    *,
    clock: _MutableClock | None = None,
    connect_live: bool = False,
) -> tuple[OmniOrchestrator, list[dict[str, Any]], _FakeLiveSession | None]:
    active_clock = clock or _MutableClock()
    settings = HubSettings(
        sqlite_db_path=tmp_path / "memory.db",
        audit_log_path=tmp_path / "actions.jsonl",
        host_platform=OsPlatform.WINDOWS,
        audio_profile=AudioProfile.LAPTOP_ECHO_SAFE,
        audio_auto_switch_policy=AudioAutoSwitchPolicy.ASK,
        headphone_confirmation_timeout_s=20.0,
    )
    nonce_mgr = NonceManager(clock=active_clock, wall_clock=active_clock)
    policy = PolicyEngine(
        audit_logger=HashChainedAuditLogger(settings.audit_log_path),
        nonce_manager=nonce_mgr,
    )
    router = McpRouter()
    transport = LocalInProcessTransport(OsPlatform.WINDOWS)

    async def _close_app_ok(args: dict[str, Any]) -> ToolResultEnvelope:
        return ToolResultEnvelope(
            ok=True,
            tool_name="app.focus",
            platform=OsPlatform.WINDOWS,
            security_tier=SecurityTier.TIER_2,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=4.0,
            quarantined=False,
            data={"closed": args.get("targetQuery", "Notepad"), "ok": True},
        )

    transport.register_tool("app.focus", _close_app_ok)
    router.register_spoke(OsPlatform.WINDOWS, transport)

    mem = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    sess_mgr = SessionResilienceManager(settings, memory_store=mem)
    live_client = LiveSessionClient(settings, session_manager=sess_mgr)
    fake_session: _FakeLiveSession | None = None
    if connect_live:
        fake_session = _FakeLiveSession()
        live_client._session = fake_session
        live_client._active_model = settings.primary_model

    orch = OmniOrchestrator(
        settings=settings,
        memory_store=mem,
        session_manager=sess_mgr,
        live_client=live_client,
        mcp_router=router,
        policy_engine=policy,
    )
    ui_events: list[dict[str, Any]] = []
    orch.subscribe_ui_events(ui_events.append)
    return orch, ui_events, fake_session


def test_tier2_hindi_hinglish_english_confirm_cancel_and_negation_guard(
    tmp_path: Path,
) -> None:
    orch, _events, _sess = _build_orchestrator(tmp_path)

    for phrase in ("हाँ", "हां", "हाँ कर दो", "हाँ भेज दो", "haan kar do", "bhej de", "yes", "ok"):
        assert orch._matches_tier2_affirmative(phrase) is True, phrase

    for cancel_phrase in ("नहीं", "मत करो", "nahi", "mat karo", "rehne do", "no", "cancel"):
        assert orch._matches_tier2_negative(cancel_phrase) is True, cancel_phrase
        assert orch._matches_tier2_affirmative(cancel_phrase) is False, cancel_phrase

    for negated_mix in ("हाँ नहीं मत भेजो", "haan nahi", "yes don't do it", "no confirm"):
        assert orch._matches_tier2_negative(negated_mix) is True, negated_mix
        assert orch._matches_tier2_affirmative(negated_mix) is False, negated_mix

    for unrelated in ("maharashtra", "unknown", "khan", "mathematica"):
        assert orch._matches_tier2_affirmative(unrelated) is False, unrelated
        assert orch._matches_tier2_negative(unrelated) is False, unrelated


async def test_duplicate_tier2_call_preserves_nonce_and_sanitizes_non_execution(
    tmp_path: Path,
) -> None:
    clock = _MutableClock()
    orch, _events, _sess = _build_orchestrator(tmp_path, clock=clock, connect_live=True)
    args = {"action": "close", "targetQuery": "Notepad"}

    first_env = await orch.evaluate_and_dispatch(
        tool_name="app.focus",
        args=args,
        call_id="call_1",
    )
    assert first_env.ok is False
    assert first_env.confirmation_challenge is not None
    orig_nonce = first_env.confirmation_challenge.nonce

    sanitized = orch._sanitize_tool_result_for_llm(first_env)
    assert sanitized["executed"] is False
    assert sanitized["executionStatus"] == "ACTION_NOT_EXECUTED_YET"
    assert sanitized["confirmationChallenge"]["nonce"] == "[USER_VOICE_OR_UI_ONLY]"

    clock.advance(2.0)
    second_env = await orch.evaluate_and_dispatch(
        tool_name="app.focus",
        args={**args, "confirmationNonce": "[USER_VOICE_OR_UI_ONLY]"},
        call_id="call_2",
    )
    assert second_env.ok is False
    assert second_env.confirmation_challenge is not None
    assert second_env.confirmation_challenge.nonce == orig_nonce
    assert orch.pending_challenge is not None
    assert orch.pending_challenge.challenge.nonce == orig_nonce

    # Untrusted origin must NOT authorize Tier-2
    untrusted_ok = await orch.handle_user_transcript(
        "हाँ",
        origin=ConfirmationOrigin.UNTRUSTED_TEXT,
    )
    assert untrusted_ok is False

    # Re-issue after untrusted attempt wiped challenge, then approve via live mic Devanagari
    third_env = await orch.evaluate_and_dispatch(
        tool_name="app.focus",
        args=args,
        call_id="call_3",
    )
    assert third_env.confirmation_challenge is not None
    approved = await orch.handle_user_transcript("हाँ", origin=ConfirmationOrigin.USER_MIC)
    assert approved is True
    assert orch.pending_challenge is None

    # Night Light non-executed failure also gets ACTION_NOT_EXECUTED_YET
    nl_fail = ToolResultEnvelope(
        ok=False,
        tool_name="system.control_center",
        platform=OsPlatform.WINDOWS,
        security_tier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.INTERRUPT,
        latency_ms=10.0,
        quarantined=False,
        data={"setting": "night_light", "desiredState": True, "verified": False},
        error=ToolError(
            code=ToolErrorCode.INTERNAL_ERROR,
            message="Night Light state did not reach requested enabled state.",
            retryable=True,
        ),
    )
    nl_sanitized = orch._sanitize_tool_result_for_llm(nl_fail)
    assert nl_sanitized["executed"] is False
    assert nl_sanitized["executionStatus"] == "ACTION_NOT_EXECUTED_YET"


async def test_headphone_hotplug_prompt_confirm_decline_timeout_and_unplug(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _MutableClock(500.0)
    monkeypatch.setattr("core_hub.orchestrator.time.monotonic", clock)
    monkeypatch.setattr("core_hub.orchestrator.time.time", lambda: 1700000000.0 + (clock() - 500.0))

    orch, ui_events, fake_sess = _build_orchestrator(tmp_path, clock=clock, connect_live=True)
    reconfig_calls: list[tuple[str | int | None, str | int | None]] = []
    pinned_calls: list[str | None] = []
    engine_profiles: list[str] = []

    class _FakeAudioEngine:
        running = True
        current_output_device_name = "Speakers (Realtek(R) Audio)"
        config = DesktopAudioConfig(input_device="Microphone Array (Realtek)")

        def pin_output_device(
            self,
            device_name: str | None,
            *,
            hostapi: str | None = None,
        ) -> str | None:
            _ = hostapi
            pinned_calls.append(device_name)
            if device_name:
                self.current_output_device_name = device_name
            return device_name

        def set_audio_profile(self, profile: str) -> str:
            engine_profiles.append(profile)
            return profile

        async def reconfigure_devices(
            self,
            *,
            input_device: str | int | None = None,
            output_device: str | int | None = None,
        ) -> None:
            reconfig_calls.append((input_device, output_device))
            if isinstance(output_device, str):
                self.current_output_device_name = output_device

    orch.set_desktop_audio_engine(_FakeAudioEngine())

    speaker = AudioEndpointInfo(
        endpoint_key="out:speakers",
        device_name="Speakers (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        is_default=True,
        is_built_in=True,
    )
    sony_a2dp = AudioEndpointInfo(
        endpoint_key="out:sony_a2dp",
        device_name="Headphones (Sony WH-1000XM5)",
        kind=EndpointKind.HEADPHONE_BT_A2DP,
    )

    # Plug-in must prompt WITHOUT hijacking laptop_echo_safe
    req = await orch.handle_topology_event(
        TopologyEvent(
            event_type="plugged",
            endpoint=sony_a2dp,
            previous_endpoint=speaker,
            active_endpoints=(speaker, sony_a2dp),
            recommended_output=sony_a2dp,
            recommended_input_name="Microphone Array (Realtek)",
            timestamp_monotonic=clock(),
        )
    )
    assert req is not None
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE
    assert pinned_calls[-1] == "Speakers (Realtek(R) Audio)"
    assert any(ev.get("type") == "headphone_switch_prompt" for ev in ui_events)
    assert fake_sess is not None and len(fake_sess.client_contents) >= 1
    delta = (
        datetime.fromisoformat(req.expires_at_utc)
        - datetime.fromisoformat(req.created_at_utc)
    )
    assert int(round(delta.total_seconds())) == 20

    # Branch A: Spoken confirm switches to headphones_full_duplex & preserves non-HFP mic
    assert await orch.handle_user_transcript("haan kar do") is True
    assert orch.audio_profile == AudioProfile.HEADPHONES_FULL_DUPLEX
    assert orch.pending_headphone_switch is None
    assert reconfig_calls[-1] == ("Microphone Array (Realtek)", "Headphones (Sony WH-1000XM5)")
    assert "headphones_full_duplex" in engine_profiles

    # Branch C: Unplug while playing restores built-in speaker + laptop_echo_safe + 1 info notice
    ui_events.clear()
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="unplugged",
            endpoint=sony_a2dp,
            active_endpoints=(speaker,),
            recommended_output=speaker,
            recommended_input_name="Microphone Array (Realtek)",
            timestamp_monotonic=clock.advance(2.0),
        )
    )
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE
    assert reconfig_calls[-1][1] == "Speakers (Realtek(R) Audio)"
    notices = [
        ev for ev in ui_events if ev.get("type") == "notification" and ev.get("urgency") == "INFO"
    ]
    assert len(notices) == 1

    # Re-plug & Branch B decline: stays on speakers + declined_until_unplugged suppresses nag
    req2 = await orch.handle_topology_event(
        TopologyEvent(
            event_type="plugged",
            endpoint=sony_a2dp,
            previous_endpoint=speaker,
            active_endpoints=(speaker, sony_a2dp),
            recommended_output=sony_a2dp,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert req2 is not None
    assert await orch.handle_user_transcript("laptop pe hi rehne de") is True
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE
    assert sony_a2dp.endpoint_key in orch.declined_until_unplugged
    assert (
        await orch.handle_topology_event(
            TopologyEvent(
                event_type="plugged",
                endpoint=sony_a2dp,
                previous_endpoint=speaker,
                active_endpoints=(speaker, sony_a2dp),
                recommended_output=sony_a2dp,
                timestamp_monotonic=clock.advance(1.0),
            )
        )
        is None
    )

    # Unplug resets declined_until_unplugged so wired earbuds/headset prompt cleanly & timeout works
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="unplugged",
            endpoint=sony_a2dp,
            active_endpoints=(speaker,),
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert sony_a2dp.endpoint_key not in orch.declined_until_unplugged

    wired = AudioEndpointInfo(
        endpoint_key="out:wired",
        device_name="Headphones (Realtek USB2.0 Audio)",
        kind=EndpointKind.HEADPHONE_WIRED,
    )
    req3 = await orch.handle_topology_event(
        TopologyEvent(
            event_type="plugged",
            endpoint=wired,
            previous_endpoint=speaker,
            active_endpoints=(speaker, wired),
            recommended_output=wired,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert req3 is not None
    clock.advance(21.0)
    await orch.handle_user_audio_frame(b"\x00" * INPUT_FRAME_BYTES)
    assert orch.pending_headphone_switch is None
    assert wired.endpoint_key in orch.declined_until_unplugged
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE


async def test_tier2_priority_mic_settling_gate_phantom_stt_and_thinking_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _MutableClock(200.0)
    monkeypatch.setattr("core_hub.orchestrator.time.monotonic", clock)
    orch, _ui_events, fake_sess = _build_orchestrator(tmp_path, clock=clock, connect_live=True)

    # 1. Both Tier-2 and HeadphoneSwitch active -> 'haan' resolves Tier-2 ONLY
    await orch.evaluate_and_dispatch(
        tool_name="app.focus",
        args={"action": "close", "targetQuery": "Notepad"},
        call_id="call_prio",
    )
    wired = AudioEndpointInfo(
        endpoint_key="out:wired",
        device_name="Headphones (3.5mm Jack)",
        kind=EndpointKind.HEADPHONE_WIRED,
    )
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="plugged",
            endpoint=wired,
            active_endpoints=(wired,),
            recommended_output=wired,
        )
    )
    assert orch.pending_challenge is not None
    assert orch.pending_headphone_switch is not None
    assert await orch.handle_user_transcript("haan") is True
    assert orch.pending_challenge is None
    assert orch.pending_headphone_switch is not None
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE

    # 2. Mic uplink settling gate suppresses frames until duration_s elapses
    assert fake_sess is not None
    orch.set_listening_mode(ListeningMode.DIRECT_TALK)
    fake_sess.sent_audio.clear()
    orch.handle_audio_stream_restarted("recovery")
    tone_samples = [
        int(6000 * math.sin(2.0 * math.pi * 440.0 * i / 16000.0))
        for i in range(INPUT_FRAME_BYTES // 2)
    ]
    click_frame = struct.pack(f"<{len(tone_samples)}h", *tone_samples)
    out_gated = await orch.handle_user_audio_frame(click_frame)
    assert out_gated == b"\x00" * INPUT_FRAME_BYTES
    assert fake_sess.sent_audio == []

    clock.advance(0.45)
    for _ in range(8):
        await orch.handle_user_audio_frame(click_frame)
    assert len(fake_sess.sent_audio) >= 1

    # 3. Phantom STT noise vs valid short Hindi/English words
    for bad in ("in.", "uh...", "a!", "¿Qué", "el"):
        assert _is_phantom_noise_stt(bad) is True, bad
    for good in ("haan!", "हाँ।", "ok.", "yes", "no", "in India"):
        assert _is_phantom_noise_stt(good) is False, good

    # 4. Extended thinking fallback always includes ThinkingLevel.HIGH on extended-thinking model
    router = AdaptiveModelRouter(settings=orch.settings, key_manager=orch.key_manager)
    assert router.supports_thinking(orch.settings.escalation_model) is True
    sess_mgr = SessionResilienceManager(orch.settings, memory_store=orch.memory_store)
    cfg = await sess_mgr.build_live_config_for_session(
        "s1",
        extended_thinking=False,
        include_thinking_config=True,
        target_model=orch.settings.escalation_model,
    )
    assert cfg.thinking_config is not None
    assert cfg.thinking_config.thinking_level == types.ThinkingLevel.HIGH

    # 5. Live prompt carries Night Light vs Dark Mode & ACTION_NOT_EXECUTED_YET grounding rules
    assert "ACTION_NOT_EXECUTED_YET" in DEFAULT_SYSTEM_INSTRUCTION
    assert "night_light" in DEFAULT_SYSTEM_INSTRUCTION
    assert "dark_theme" in DEFAULT_SYSTEM_INSTRUCTION
    assert "DesktopAudioEngine" in repr(DesktopAudioEngine)
    _ = SimpleNamespace(ok=True)


async def test_headphone_extra_phrases_expires_at_and_failed_tier2_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify plural speaker decline, Devanagari switch, expiresAt snapshot, and Tier-2 fail."""
    clock = _MutableClock(1000.0)
    monkeypatch.setattr("core_hub.orchestrator.time.monotonic", clock)
    orch, _ui_events, fake_sess = _build_orchestrator(tmp_path, clock=clock, connect_live=True)

    # Override app.focus handler to return ok=False AFTER Tier-2 confirmation
    async def _fail_close(_args: dict[str, Any]) -> ToolResultEnvelope:
        return ToolResultEnvelope(
            ok=False,
            tool_name="app.focus",
            platform=OsPlatform.WINDOWS,
            security_tier=SecurityTier.TIER_2,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=2.0,
            quarantined=False,
            error=ToolError(
                code=ToolErrorCode.TARGET_NOT_FOUND,
                message="Window closed before dispatch",
                retryable=False,
            ),
        )

    transport = orch.mcp_router.get_spoke(OsPlatform.WINDOWS)
    assert isinstance(transport, LocalInProcessTransport)
    transport.register_tool("app.focus", _fail_close)

    await orch.evaluate_and_dispatch(
        tool_name="app.focus",
        args={"action": "close", "targetQuery": "Notepad"},
        call_id="call_fail_after_confirm",
    )
    assert await orch.handle_user_transcript("हाँ", origin=ConfirmationOrigin.USER_MIC) is False
    assert fake_sess is not None
    resp_payload = fake_sess.tool_responses[-1].response
    assert resp_payload["ok"] is False
    assert resp_payload["executed"] is False
    assert resp_payload["executionStatus"] == "ACTION_NOT_EXECUTED_YET"

    # Plural "speakers par hi rakho" and Devanagari "स्विच कर दो" & snapshot expiresAt
    assert orch._matches_headphone_negative("speakers par hi rakho") is True
    assert orch._matches_headphone_affirmative("स्विच कर दो") is True
    assert orch._matches_tier2_negative("कैंसिल") is True
    assert orch._matches_tier2_affirmative("कहाँ") is False
    assert orch._matches_tier2_affirmative("यहाँ") is False

    hp = AudioEndpointInfo(
        endpoint_key="out:buds",
        device_name="Headphones (Pixel Buds)",
        kind=EndpointKind.HEADPHONE_BT_A2DP,
    )
    req = await orch.handle_topology_event(
        TopologyEvent(event_type="plugged", endpoint=hp, active_endpoints=(hp,))
    )
    assert req is not None
    snap = orch.build_ui_snapshot()
    assert snap["pendingHeadphoneSwitch"]["expiresAt"] == req.expires_at_utc
    assert snap["pendingHeadphoneSwitch"]["expiresAtUtc"] == req.expires_at_utc
    assert await orch.handle_user_transcript("speakers par hi rakho") is True
    assert orch.pending_headphone_switch is None
    assert "out:buds" in orch.declined_until_unplugged
    await orch.close()
