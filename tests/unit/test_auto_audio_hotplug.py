"""TDD unit tests for plug-and-play USB/wired/Bluetooth auto audio switching."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from audio_pipeline.desktop_audio import DesktopAudioConfig, DesktopAudioEngine
from audio_pipeline.device_topology import (
    AudioEndpointInfo,
    EndpointKind,
    PeripheralClass,
    TopologyEvent,
    TopologyMonitor,
    classify_endpoint,
    classify_peripheral,
)
from audio_pipeline.ring_buffer import RingBufferPCM
from core_hub.config import AudioAutoSwitchPolicy, AudioProfile, HubSettings
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import McpRouter
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import SessionResilienceManager
from security_policy import HashChainedAuditLogger, NonceManager, PolicyEngine


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self._now = start

    def __call__(self) -> float:
        return self._now

    def advance(self, delta: float) -> float:
        self._now += delta
        return self._now


class _FakeEngine:
    def __init__(
        self,
        *,
        output_device: str = "Speakers (Realtek(R) Audio)",
        input_device: str = "Microphone Array (AMD Audio Device)",
        fail_reconfigure: bool = False,
    ) -> None:
        self.running = True
        self.current_output_device_name: str | None = output_device
        self.current_input_device_name: str | None = input_device
        self.config = DesktopAudioConfig(
            input_device=input_device,
            output_device=output_device,
        )
        self.fail_reconfigure = fail_reconfigure
        self.reconfigure_calls: list[tuple[str | int | None, str | int | None]] = []
        self.pinned_outputs: list[str | None] = []
        self.profiles: list[str] = []

    def pin_output_device(
        self,
        device_name: str | None,
        *,
        hostapi: str | None = None,
    ) -> str | None:
        _ = hostapi
        self.pinned_outputs.append(device_name)
        if device_name:
            self.current_output_device_name = device_name
        return device_name

    def set_audio_profile(self, profile: str) -> str:
        self.profiles.append(profile)
        return profile

    async def reconfigure_devices(
        self,
        *,
        input_device: str | int | None = None,
        output_device: str | int | None = None,
    ) -> None:
        if self.fail_reconfigure:
            raise RuntimeError("Device exclusively locked by another application")
        self.reconfigure_calls.append((input_device, output_device))
        if isinstance(output_device, str):
            self.current_output_device_name = output_device
        if isinstance(input_device, str):
            self.current_input_device_name = input_device
        self.config = self.config.model_copy(
            update={"input_device": input_device, "output_device": output_device}
        )


def _make_orch(
    tmp_path: Path,
    *,
    policy: AudioAutoSwitchPolicy = AudioAutoSwitchPolicy.AUTO,
    protect_bt: bool = True,
    clock: _FakeClock | None = None,
) -> tuple[OmniOrchestrator, list[dict[str, Any]], _FakeEngine]:
    events: list[dict[str, Any]] = []
    settings = HubSettings(
        local_only_mode=True,
        sqlite_db_path=tmp_path / "omni.db",
        audit_log_path=tmp_path / "actions.jsonl",
        audio_profile=AudioProfile.LAPTOP_ECHO_SAFE,
        audio_auto_switch_policy=policy,
        bluetooth_protect_audio_quality=protect_bt,
        headphone_confirmation_timeout_s=20.0,
    )
    active_clock = clock or _FakeClock()
    nonce_mgr = NonceManager(clock=active_clock, wall_clock=active_clock)
    pol = PolicyEngine(
        audit_logger=HashChainedAuditLogger(settings.audit_log_path),
        nonce_manager=nonce_mgr,
    )
    mem = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    sess_mgr = SessionResilienceManager(settings, memory_store=mem)
    live_client = LiveSessionClient(settings, session_manager=sess_mgr)
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=mem,
        session_manager=sess_mgr,
        live_client=live_client,
        mcp_router=McpRouter(),
        policy_engine=pol,
    )
    orch.subscribe_ui_events(events.append)
    engine = _FakeEngine()
    orch.set_desktop_audio_engine(engine)
    return orch, events, engine


def test_classify_peripheral_all_classes() -> None:
    assert (
        classify_peripheral(
            "Headphones (HyperX Cloud III Wireless USB)",
            direction="output",
            enumerator="USBAUDIO",
            has_matching_peer=True,
        )
        == PeripheralClass.USB_HEADSET
    )
    assert (
        classify_peripheral(
            "Microphone (Fifine K669 USB)",
            direction="input",
            enumerator="USBAUDIO",
            has_matching_peer=False,
        )
        == PeripheralClass.USB_MICROPHONE
    )
    assert (
        classify_peripheral(
            "Speakers (USB-C DAC Audio)",
            direction="output",
            enumerator="USBAUDIO",
            has_matching_peer=False,
        )
        == PeripheralClass.USB_SPEAKER_OR_DAC
    )
    assert (
        classify_peripheral(
            "Headphones (Realtek(R) Audio 3.5mm)",
            direction="output",
            form_factor=3,
            enumerator="HDAUDIO",
        )
        == PeripheralClass.WIRED_HEADSET_OR_HEADPHONES
    )
    assert (
        classify_peripheral(
            "Headphones (Sony WH-1000XM5)",
            direction="output",
            enumerator="BTHENUM",
        )
        == PeripheralClass.BLUETOOTH_HEADSET
    )
    assert (
        classify_peripheral(
            "Speakers (Realtek(R) Audio)",
            direction="output",
            enumerator="HDAUDIO",
        )
        == PeripheralClass.INTERNAL_BUILTIN
    )
    assert (
        classify_peripheral(
            "Microphone Array (AMD Audio Device)",
            direction="input",
            enumerator="ACP",
        )
        == PeripheralClass.INTERNAL_BUILTIN
    )
    assert (
        classify_peripheral(
            "ASUS VG248 (NVIDIA High Definition Audio HDMI)",
            direction="output",
        )
        == PeripheralClass.VIRTUAL_OR_MONITOR
    )
    assert (
        classify_peripheral(
            "CABLE Input (VB-Audio Virtual Cable)",
            direction="output",
        )
        == PeripheralClass.VIRTUAL_OR_MONITOR
    )
    # Existing classify_endpoint contract remains intact
    assert (
        classify_endpoint("Headphones (Sony WH-1000XM5)", enumerator="BTHENUM")
        == EndpointKind.BLUETOOTH_A2DP
    )


def test_topology_monitor_coalesces_usb_headset_input_output_storm() -> None:
    clock = _FakeClock(10.0)
    built_in_out = AudioEndpointInfo(
        endpoint_id="out:realtek",
        name="Speakers (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=True,
        is_built_in=True,
    )
    built_in_in = AudioEndpointInfo(
        endpoint_id="in:amd",
        name="Microphone Array (AMD Audio Device)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        is_default=True,
        is_built_in=True,
    )
    usb_out = AudioEndpointInfo(
        endpoint_id="out:hyperx",
        name="Headphones (HyperX Cloud USB)",
        kind=EndpointKind.WIRED_HEADPHONE,
        direction="output",
        enumerator="USBAUDIO",
        is_built_in=False,
    )
    usb_in = AudioEndpointInfo(
        endpoint_id="in:hyperx",
        name="Headset (HyperX Cloud USB)",
        kind=EndpointKind.WIRED_HEADPHONE,
        direction="input",
        enumerator="USBAUDIO",
        is_built_in=False,
    )
    hdmi_out = AudioEndpointInfo(
        endpoint_id="out:hdmi",
        name="DELL U2720Q (HDMI)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_built_in=False,
    )

    state: dict[str, list[AudioEndpointInfo]] = {
        "out": [built_in_out],
        "in": [built_in_in],
    }
    mon = TopologyMonitor(
        enumerate_fn=lambda: state["out"],
        enumerate_inputs_fn=lambda: state["in"],
        debounce_s=1.0,
        clock_fn=clock,
    )
    # Initial baseline snapshot emits nothing
    assert mon.poll_once() == []

    # Virtual HDMI monitor arrival must never steal audio
    state["out"] = [built_in_out, hdmi_out]
    assert mon.poll_once(clock.advance(0.5)) == []
    assert mon.poll_once(clock.advance(1.5)) == []

    # USB headset registers output then input 0.3s later -> coalesces to ONE atomic event
    state["out"] = [built_in_out, hdmi_out, usb_out]
    assert mon.poll_once(clock.advance(0.2)) == []
    state["in"] = [built_in_in, usb_in]
    assert mon.poll_once(clock.advance(0.3)) == []
    emitted = mon.poll_once(clock.advance(1.1))
    assert len(emitted) == 1
    ev = emitted[0]
    assert ev.event_type == "connected"
    assert ev.peripheral_class == PeripheralClass.USB_HEADSET.value
    assert ev.recommended_output is not None and ev.recommended_output.name == usb_out.name
    assert ev.recommended_input is not None and ev.recommended_input.name == usb_in.name
    assert ev.recommended_input_name == usb_in.name


async def test_auto_switch_matrix_usb_headset_mic_speaker_and_bt_a2dp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock(50.0)
    monkeypatch.setattr("core_hub.orchestrator.time.monotonic", clock)
    orch, events, engine = _make_orch(tmp_path, policy=AudioAutoSwitchPolicy.AUTO, clock=clock)
    assert HubSettings().audio_auto_switch_policy == AudioAutoSwitchPolicy.AUTO

    speaker = AudioEndpointInfo(
        endpoint_id="out:realtek",
        name="Speakers (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=True,
        is_built_in=True,
    )
    built_in_mic = AudioEndpointInfo(
        endpoint_id="in:amd",
        name="Microphone Array (AMD Audio Device)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        is_default=True,
        is_built_in=True,
    )
    usb_out = AudioEndpointInfo(
        endpoint_id="out:hyperx",
        name="Headphones (HyperX Cloud USB)",
        kind=EndpointKind.WIRED_HEADPHONE,
        direction="output",
        enumerator="USBAUDIO",
    )
    usb_in = AudioEndpointInfo(
        endpoint_id="in:hyperx",
        name="Headset (HyperX Cloud USB)",
        kind=EndpointKind.WIRED_HEADPHONE,
        direction="input",
        enumerator="USBAUDIO",
    )

    # 1. USB Headset -> switches BOTH input & output + headphones_full_duplex + settling gate
    res = await orch.handle_topology_event(
        TopologyEvent(
            event_type="connected",
            endpoint=usb_out,
            active_endpoints=(speaker, usb_out),
            previous_endpoint=speaker,
            recommended_output=usb_out,
            recommended_input=usb_in,
            recommended_input_name=usb_in.name,
            peripheral_class=PeripheralClass.USB_HEADSET.value,
            timestamp_monotonic=clock(),
        )
    )
    assert res is None  # auto mode does NOT open ask-banner modal
    assert orch.pending_headphone_switch is None
    assert orch.audio_profile == AudioProfile.HEADPHONES_FULL_DUPLEX
    assert engine.reconfigure_calls[-1] == (usb_in.name, usb_out.name)
    assert orch.mic_uplink_suppressed is True
    assert any(ev.get("type") == "audio_device_switched" for ev in events)

    # Revert restores prior speaker + built-in mic + laptop_echo_safe and pins against bounce-back
    reverted = await orch.revert_last_audio_switch()
    assert reverted["ok"] is True
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE
    assert engine.reconfigure_calls[-1] == (built_in_mic.name, speaker.name)
    prev_calls = len(engine.reconfigure_calls)
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="connected",
            endpoint=usb_out,
            active_endpoints=(speaker, usb_out),
            recommended_output=usb_out,
            recommended_input=usb_in,
            recommended_input_name=usb_in.name,
            peripheral_class=PeripheralClass.USB_HEADSET.value,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert len(engine.reconfigure_calls) == prev_calls

    # Unplug clears suppression pin
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="disconnected",
            endpoint=usb_out,
            active_endpoints=(speaker,),
            recommended_output=speaker,
            timestamp_monotonic=clock.advance(1.0),
        )
    )

    # 2. Standalone USB Microphone -> switches INPUT ONLY, keeps speaker & profile intact
    usb_mic = AudioEndpointInfo(
        endpoint_id="in:fifine",
        name="Microphone (Fifine K669 USB)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        enumerator="USBAUDIO",
    )
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="connected",
            endpoint=usb_mic,
            active_endpoints=(speaker,),
            recommended_input=usb_mic,
            recommended_input_name=usb_mic.name,
            peripheral_class=PeripheralClass.USB_MICROPHONE.value,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert engine.reconfigure_calls[-1] == (usb_mic.name, speaker.name)
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE

    # 3. Standalone USB Speaker/DAC -> switches OUTPUT ONLY + laptop_echo_safe
    usb_spk = AudioEndpointInfo(
        endpoint_id="out:dac",
        name="Speakers (USB-C DAC)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        enumerator="USBAUDIO",
    )
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="connected",
            endpoint=usb_spk,
            active_endpoints=(speaker, usb_spk),
            recommended_output=usb_spk,
            peripheral_class=PeripheralClass.USB_SPEAKER_OR_DAC.value,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert engine.reconfigure_calls[-1] == (usb_mic.name, usb_spk.name)
    assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE

    # 4. Bluetooth Headset (A2DP + protected mic) -> switches output to A2DP, keeps USB mic
    bt_out = AudioEndpointInfo(
        endpoint_id="out:sony",
        name="Headphones (Sony WH-1000XM5)",
        kind=EndpointKind.BLUETOOTH_A2DP,
        direction="output",
        enumerator="BTHENUM",
    )
    bt_hfp_in = AudioEndpointInfo(
        endpoint_id="in:sony_hfp",
        name="Headset (Sony WH-1000XM5 Hands-Free)",
        kind=EndpointKind.BLUETOOTH_HFP,
        direction="input",
        enumerator="BTHHFENUM",
    )
    events.clear()
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="connected",
            endpoint=bt_out,
            active_endpoints=(speaker, usb_spk, bt_out),
            recommended_output=bt_out,
            recommended_input=bt_hfp_in,
            recommended_input_name=bt_hfp_in.name,
            peripheral_class=PeripheralClass.BLUETOOTH_HEADSET.value,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert engine.reconfigure_calls[-1] == (usb_mic.name, bt_out.name)
    assert orch.audio_profile == AudioProfile.HEADPHONES_FULL_DUPLEX
    bt_ev = next(ev for ev in events if ev.get("type") == "audio_device_switched")
    assert bt_ev["btMicProtected"] is True

    # Unplug active USB mic -> recovers to built-in mic without losing BT A2DP output
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="disconnected",
            endpoint=usb_mic,
            active_endpoints=(speaker, bt_out),
            recommended_input=built_in_mic,
            recommended_input_name=built_in_mic.name,
            timestamp_monotonic=clock.advance(1.0),
        )
    )
    assert engine.reconfigure_calls[-1] == (built_in_mic.name, bt_out.name)


async def test_failed_probe_aborts_switch_without_breaking_active_stream(tmp_path: Path) -> None:
    orch, events, engine = _make_orch(tmp_path, policy=AudioAutoSwitchPolicy.AUTO)
    engine.fail_reconfigure = True
    usb_mic = AudioEndpointInfo(
        endpoint_id="in:bad",
        name="Microphone (Broken USB)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        enumerator="USBAUDIO",
    )
    await orch.handle_topology_event(
        TopologyEvent(
            event_type="connected",
            endpoint=usb_mic,
            recommended_input=usb_mic,
            recommended_input_name=usb_mic.name,
            peripheral_class=PeripheralClass.USB_MICROPHONE.value,
            timestamp_monotonic=100.0,
        )
    )
    assert engine.current_output_device_name == "Speakers (Realtek(R) Audio)"
    assert engine.current_input_device_name == "Microphone Array (AMD Audio Device)"
    assert not any(ev.get("type") == "audio_device_switched" for ev in events)
    assert any(ev.get("urgency") == "WARNING" for ev in events)


async def test_desktop_audio_reconfigure_probes_before_closing_stream() -> None:
    closed_count = 0

    def _bad_checker(**_kwargs: Any) -> None:
        raise RuntimeError("exclusive mode lock")

    class _DummyStream:
        def __init__(self, **_kwargs: Any) -> None:
            self.active = True

        def start(self) -> None:
            self.active = True

        def stop(self) -> None:
            self.active = False

        def close(self) -> None:
            nonlocal closed_count
            closed_count += 1

    engine = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda _f: None,
        input_stream_factory=_DummyStream,
        output_stream_factory=_DummyStream,
        rate_checker_in=_bad_checker,
        rate_checker_out=_bad_checker,
        config=DesktopAudioConfig(input_device="Old Mic", output_device="Old Speaker"),
    )
    engine._running = True
    engine._in_stream = _DummyStream()
    engine._out_stream = _DummyStream()
    with pytest.raises(RuntimeError, match="No openable"):
        await engine.reconfigure_devices(input_device="Locked Mic", output_device="Locked Spk")
    assert closed_count == 0
    await asyncio.sleep(0)


async def test_audio_auto_switch_policy_persists_in_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "persist.db"
    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    try:
        saved = await store.update_audio_defaults(
            input_device="Mic A",
            output_device="Speaker A",
            auto_switch_policy="ask",
        )
        assert saved.auto_switch_policy == "ask"
        loaded = await store.get_operator_settings()
        assert loaded.audio_defaults.auto_switch_policy == "ask"
        assert loaded.audio_defaults.input_device == "Mic A"
    finally:
        await store.close()
