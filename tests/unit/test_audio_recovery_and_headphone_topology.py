"""TDD unit tests for M1 audio recovery crash-loop fix, topology monitor, and pinning."""

from __future__ import annotations

import asyncio
import contextlib
import sys
from typing import Any

import pytest
import sounddevice as sd
from audio_pipeline import (
    INPUT_FRAME_BYTES,
    AcousticConfig,
    AcousticFrontend,
    AudioEndpointInfo,
    DesktopAudioConfig,
    DesktopAudioEngine,
    DeviceProbeResult,
    EndpointKind,
    RingBufferPCM,
    TopologyEvent,
    TopologyMonitor,
    classify_endpoint,
    com_thread_scope,
    enumerate_active_endpoints,
    probe_openable_stream_settings,
    select_preferred_headphone,
    select_preferred_input_for_output,
    select_preferred_speaker,
)
from core_hub.config import AudioAutoSwitchPolicy, HubSettings
from pydantic import ValidationError


class _FakeStream:
    def __init__(self, *, tag: str = "stream", **kwargs: Any) -> None:
        self.tag = tag
        self.kwargs = kwargs
        self.finished_callback = kwargs.get("finished_callback")
        self.started = False
        self.stopped = False
        self.closed = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def close(self) -> None:
        self.closed = True


def test_probe_openable_stream_settings_raises_runtime_error_when_all_probes_fail() -> None:
    calls: list[tuple[int, int]] = []

    def _always_fail(*, device: Any = None, channels: int = 1, samplerate: int = 16000) -> None:
        _ = device
        calls.append((channels, int(samplerate)))
        raise RuntimeError("PortAudioError: Invalid device/rate")

    with pytest.raises(RuntimeError, match="No openable output stream settings"):
        probe_openable_stream_settings(
            device=99,
            kind="output",
            preferred_rate=24000,
            device_default_rate=48000,
            check_output_fn=_always_fail,
        )

    assert calls[0] == (1, 24000)
    assert (1, 48000) in calls
    assert (2, 48000) in calls


def test_classify_endpoint_and_preference_selectors() -> None:
    assert classify_endpoint("Speaker (Realtek(R) Audio)") == EndpointKind.SPEAKER
    assert classify_endpoint("Speakers (USB Audio Device)") == EndpointKind.SPEAKER
    assert classify_endpoint("Headphone (Realtek(R) Audio)") == EndpointKind.WIRED_HEADPHONE
    assert classify_endpoint("Headphones (USB Audio Device)") == EndpointKind.WIRED_HEADPHONE
    assert classify_endpoint("USB Headset") == EndpointKind.WIRED_HEADPHONE
    assert classify_endpoint("Headphones (pTron TWS)") == EndpointKind.BLUETOOTH_A2DP
    assert classify_endpoint("Headset (pTron TWS Hands-Free)") == EndpointKind.BLUETOOTH_HFP
    assert classify_endpoint("Headphones (Aura+)") == EndpointKind.BLUETOOTH_A2DP
    assert classify_endpoint("Headset (Aura+)") == EndpointKind.BLUETOOTH_HFP

    speaker_builtin = AudioEndpointInfo(
        endpoint_id="out:realtek",
        name="Speaker (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=False,
        is_built_in=True,
    )
    speaker_usb = AudioEndpointInfo(
        endpoint_id="out:usb_spk",
        name="Speakers (USB Audio Device)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=True,
        is_built_in=False,
    )
    hp_a2dp = AudioEndpointInfo(
        endpoint_id="out:ptron_a2dp",
        name="Headphones (pTron TWS)",
        kind=EndpointKind.BLUETOOTH_A2DP,
        direction="output",
        is_default=False,
    )
    hp_hfp = AudioEndpointInfo(
        endpoint_id="out:ptron_hfp",
        name="Headset (pTron TWS Hands-Free)",
        kind=EndpointKind.BLUETOOTH_HFP,
        direction="output",
        is_default=True,
    )

    best_spk = select_preferred_speaker([speaker_usb, speaker_builtin])
    assert best_spk is not None
    assert best_spk.name == "Speaker (Realtek(R) Audio)"

    best_hp = select_preferred_headphone([hp_hfp, hp_a2dp], protect_audio_quality=True)
    assert best_hp is not None
    assert best_hp.kind == EndpointKind.BLUETOOTH_A2DP
    assert best_hp.name == "Headphones (pTron TWS)"

    mic_builtin = AudioEndpointInfo(
        endpoint_id="in:amd",
        name="Microphone Array (AMD Audio Device)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        is_built_in=True,
    )
    mic_bt_hfp = AudioEndpointInfo(
        endpoint_id="in:ptron_hfp",
        name="Headset (pTron TWS Hands-Free)",
        kind=EndpointKind.BLUETOOTH_HFP,
        direction="input",
        is_default=True,
    )
    chosen_mic = select_preferred_input_for_output(
        [mic_bt_hfp, mic_builtin],
        hp_a2dp,
        protect_audio_quality=True,
    )
    assert chosen_mic is not None
    assert chosen_mic.name == "Microphone Array (AMD Audio Device)"


def test_topology_monitor_debounces_bt_pair_and_emits_prompt_unplug() -> None:
    speaker = AudioEndpointInfo(
        endpoint_id="spk_1",
        name="Speaker (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=True,
        is_built_in=True,
    )
    hp_a2dp = AudioEndpointInfo(
        endpoint_id="bt_a2dp",
        name="Headphones (pTron TWS)",
        kind=EndpointKind.BLUETOOTH_A2DP,
        direction="output",
        is_default=False,
    )
    hp_hfp = AudioEndpointInfo(
        endpoint_id="bt_hfp",
        name="Headset (pTron TWS Hands-Free)",
        kind=EndpointKind.BLUETOOTH_HFP,
        direction="output",
        is_default=True,
    )
    mic_builtin = AudioEndpointInfo(
        endpoint_id="mic_1",
        name="Microphone Array (AMD Audio Device)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        is_default=True,
        is_built_in=True,
    )
    mic_hfp = AudioEndpointInfo(
        endpoint_id="mic_hfp",
        name="Headset (pTron TWS Hands-Free)",
        kind=EndpointKind.BLUETOOTH_HFP,
        direction="input",
    )

    state: dict[str, Any] = {"outputs": [speaker], "inputs": [mic_builtin]}
    monitor = TopologyMonitor(
        enumerate_fn=lambda: state["outputs"],
        enumerate_inputs_fn=lambda: state["inputs"],
        debounce_s=1.2,
        poll_interval_s=0.4,
        protect_audio_quality=True,
    )

    # Baseline poll emits nothing
    assert monitor.poll_once(now_monotonic=0.0) == []

    # Bluetooth A2DP arrives at t=1.0, HFP arrives at t=1.4 -> neither emits before 1.2s
    state["outputs"] = [speaker, hp_a2dp]
    assert monitor.poll_once(now_monotonic=1.0) == []

    state["outputs"] = [speaker.is_default and AudioEndpointInfo(
        endpoint_id="spk_1",
        name="Speaker (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=False,
        is_built_in=True,
    ) or speaker, hp_a2dp, hp_hfp]
    state["inputs"] = [mic_builtin, mic_hfp]
    assert monitor.poll_once(now_monotonic=1.4) == []

    # At t=2.2 (1.2s after first arrival), coalesced single connected event picks A2DP + laptop mic
    events = monitor.poll_once(now_monotonic=2.2)
    assert len(events) == 1
    ev = events[0]
    assert ev.event_type == "connected"
    assert ev.endpoint.kind == EndpointKind.BLUETOOTH_A2DP
    assert ev.endpoint.name == "Headphones (pTron TWS)"
    assert ev.recommended_input_name == "Microphone Array (AMD Audio Device)"

    # Unplug emits disconnected immediately with speaker recommendation
    state["outputs"] = [speaker]
    state["inputs"] = [mic_builtin]
    unplug_events = monitor.poll_once(now_monotonic=2.6)
    assert any(e.event_type == "disconnected" for e in unplug_events)
    assert any(
        e.recommended_output is not None and e.recommended_output.name == speaker.name
        for e in unplug_events
        if e.event_type == "disconnected"
    )


def test_portaudio_enumeration_and_com_thread_scope_non_win32_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_devices = [
        {
            "name": "Microsoft Sound Mapper - Output",
            "hostapi": 0,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 44100.0,
        },
        {
            "name": "Speaker (Realtek(R) Audio)",
            "hostapi": 1,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Headphones (pTron TWS)",
            "hostapi": 1,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Microphone Array (AMD Audio Device)",
            "hostapi": 1,
            "max_input_channels": 2,
            "max_output_channels": 0,
            "default_samplerate": 48000.0,
        },
    ]
    fake_hostapis = [{"name": "MME"}, {"name": "Windows WASAPI"}]
    monkeypatch.setattr(sd, "query_devices", lambda kind=None: fake_devices)
    monkeypatch.setattr(sd, "query_hostapis", lambda: fake_hostapis)
    monkeypatch.setattr(sd.default, "device", [3, 1], raising=False)

    endpoints = enumerate_active_endpoints(direction="all", use_core_audio=False)
    names = [ep.name for ep in endpoints]
    assert "Microsoft Sound Mapper - Output" not in names
    assert "Speaker (Realtek(R) Audio)" in names
    assert "Headphones (pTron TWS)" in names
    assert "Microphone Array (AMD Audio Device)" in names

    monkeypatch.setattr(sys, "platform", "linux")
    with com_thread_scope():
        pass


async def test_output_finished_storm_stability_gated_backoff_and_coalesced_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleep_delays: list[float] = []
    orig_sleep = asyncio.sleep

    async def _recording_sleep(delay: float) -> None:
        if delay in {0.03, 0.06, 0.12}:
            sleep_delays.append(delay)
        await orig_sleep(min(delay, 0.02))

    monkeypatch.setattr(asyncio, "sleep", _recording_sleep)

    now = [100.0]

    def _clock() -> float:
        return now[0]

    events: list[tuple[str, bool]] = []
    restarted_reasons: list[str] = []
    out_hooks: list[Any] = []

    def _in_factory(**kw: Any) -> _FakeStream:
        return _FakeStream(tag="in", **kw)

    def _out_factory(**kw: Any) -> _FakeStream:
        st = _FakeStream(tag="out", **kw)
        if st.finished_callback is not None:
            out_hooks.append(st.finished_callback)
        return st

    cfg = DesktopAudioConfig(
        stability_window_s=0.15,
        backoff_delays_s=(0.03, 0.06, 0.12),
        failure_window_s=15.0,
        fallback_failure_threshold=5,
    )
    eng = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda _f: None,
        on_recovery_event=lambda msg, ok: events.append((msg, ok)),
        on_stream_restarted=lambda reason: restarted_reasons.append(reason),
        config=cfg,
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=lambda **_kw: None,
        input_stream_factory=_in_factory,
        output_stream_factory=_out_factory,
        clock=_clock,
    )

    await eng.start()
    assert restarted_reasons == ["start"]
    assert eng.topology_monitor is None

    # Drop #1
    out_hooks[-1]()
    await orig_sleep(0.06)
    assert eng.recovery_attempt == 1
    assert eng.recovery_episode_active is True

    # Stale hook from closed stream #0 must be ignored
    out_hooks[0]()
    await orig_sleep(0.02)
    assert eng.recovery_attempt == 1

    # Drop #2 before stability window expires -> attempt MUST advance (not reset to 0)
    now[0] += 0.05
    out_hooks[-1]()
    await orig_sleep(0.06)
    assert eng.recovery_attempt == 2

    # Drop #3 before stability window expires
    now[0] += 0.05
    out_hooks[-1]()
    await orig_sleep(0.06)
    assert eng.recovery_attempt == 3
    assert sleep_delays[:3] == [0.03, 0.06, 0.12]

    # Coalesced notifications: at most 1 recovering (False) and 1 restored (True) in this episode
    assert sum(1 for _m, ok in events if ok is False) == 1
    assert sum(1 for _m, ok in events if ok is True) == 1
    assert restarted_reasons == ["start", "recovery", "recovery", "recovery"]

    # Wait past stability_window_s (0.15s) -> attempt resets to 0 and episode clears
    now[0] += 0.22
    await orig_sleep(0.22)
    assert eng.recovery_attempt == 0
    assert eng.recovery_episode_active is False

    await eng.stop()


async def test_three_failures_in_15s_falls_back_to_healthy_hostapi_or_speaker_and_pins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_devices = [
        {
            "name": "Microphone Array (AMD Audio Device)",
            "hostapi": 2,
            "max_input_channels": 2,
            "max_output_channels": 0,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Headphones (pTron TWS)",
            "hostapi": 2,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Headphones (pTron TWS)",
            "hostapi": 1,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Speaker (Realtek(R) Audio)",
            "hostapi": 1,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
    ]
    fake_hostapis = [
        {"name": "MME"},
        {"name": "Windows DirectSound"},
        {"name": "Windows WASAPI"},
    ]
    monkeypatch.setattr(sd, "query_devices", lambda kind=None: fake_devices)
    monkeypatch.setattr(sd, "query_hostapis", lambda: fake_hostapis)
    monkeypatch.setattr(sd.default, "device", [0, 1], raising=False)

    # Headphones fail on WASAPI (idx 1) and DirectSound (idx 2); only Speaker (idx 3) works
    def _check_out(*, device: Any = None, channels: int = 1, samplerate: int = 24000) -> None:
        _ = (channels, samplerate)
        if device in {1, 2}:
            raise RuntimeError("BT endpoint stuck")

    out_devices_opened: list[Any] = []
    out_hooks: list[Any] = []
    now = [10.0]

    def _out_factory(**kw: Any) -> _FakeStream:
        out_devices_opened.append(kw.get("device"))
        st = _FakeStream(tag="out", **kw)
        if st.finished_callback is not None:
            out_hooks.append(st.finished_callback)
        return st

    eng = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda _f: None,
        config=DesktopAudioConfig(
            output_device="Headphones (pTron TWS)",
            stability_window_s=2.0,
            backoff_delays_s=(0.02, 0.02, 0.02),
            failure_window_s=15.0,
            fallback_failure_threshold=3,
        ),
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=_check_out,
        input_stream_factory=lambda **kw: _FakeStream(tag="in", **kw),
        output_stream_factory=_out_factory,
        clock=lambda: now[0],
    )

    # Start initially succeeds on Headphones if checker wasn't broken yet, so simulate initial pass
    # by toggling checker after start:
    broken = {"on": False}

    def _dynamic_check_out(
        *, device: Any = None, channels: int = 1, samplerate: int = 24000
    ) -> None:
        if broken["on"]:
            _check_out(device=device, channels=channels, samplerate=samplerate)

    eng._rate_checker_out = _dynamic_check_out
    await eng.start()
    assert eng.current_output_device_name == "Headphones (pTron TWS)"
    assert eng.current_output_hostapi == "Windows WASAPI"

    broken["on"] = True
    # Trigger 3 failures within 15s -> attempt 1 & 2 fail on probe, failure #3 triggers fallback
    now[0] += 0.5
    out_hooks[-1]()
    for _ in range(40):
        if eng.current_output_device_name == "Speaker (Realtek(R) Audio)" and eng.running:
            break
        now[0] += 0.5
        await asyncio.sleep(0.02)

    assert eng.current_output_device_name == "Speaker (Realtek(R) Audio)"
    assert eng.current_output_hostapi == "Windows DirectSound"
    assert out_devices_opened[-1] == 3
    assert eng.capture_telemetry["pinnedOutputDevice"] == "Speaker (Realtek(R) Audio)"

    await eng.stop()


async def test_pin_output_device_reconfigure_and_acoustic_reset_state() -> None:
    restarts: list[str] = []
    topo_events: list[TopologyEvent] = []
    eng = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda _f: None,
        on_stream_restarted=lambda reason: restarts.append(reason),
        on_topology_event=lambda ev: topo_events.append(ev),
        config=DesktopAudioConfig(
            output_device="Speaker (Realtek(R) Audio)",
            topology_poll_interval_s=0.05,
        ),
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=lambda **_kw: None,
        input_stream_factory=lambda **kw: _FakeStream(tag="in", **kw),
        output_stream_factory=lambda **kw: _FakeStream(tag="out", **kw),
    )
    await eng.start()
    assert eng.pin_output_device("Speaker (Realtek(R) Audio)") == "Speaker (Realtek(R) Audio)"
    assert eng.current_output_device_name == "Speaker (Realtek(R) Audio)"
    assert restarts == ["start"]

    await eng.reconfigure_devices(output_device="Headphones (pTron TWS)")
    assert restarts == ["start", "reconfigure"]
    assert eng.current_output_device_name == "Headphones (pTron TWS)"
    await eng.stop()

    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=lambda: DeviceProbeResult(
            audio_available=False, input_devices=[], output_devices=[]
        ),
    )
    frontend.process_frame(b"\x20\x03" * (INPUT_FRAME_BYTES // 2))
    assert frontend.last_telemetry.raw_rms > 0.0
    frontend.reset_state()
    assert frontend.last_telemetry.raw_rms == 0.0
    assert frontend.last_noise_floor_rms == 0.0


def test_hub_settings_headphone_and_bt_quality_defaults_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    defaults = HubSettings()
    assert defaults.bluetooth_protect_audio_quality is True
    assert defaults.headphone_confirmation_timeout_s == 20.0
    assert DesktopAudioConfig().backoff_delays_s == (0.5, 1.5, 3.0, 6.0, 12.0)

    monkeypatch.setenv("OMNI_BLUETOOTH_PROTECT_AUDIO_QUALITY", "false")
    monkeypatch.setenv("OMNI_HEADPHONE_CONFIRMATION_TIMEOUT_S", "35.5")
    loaded = HubSettings.from_env()
    assert loaded.bluetooth_protect_audio_quality is False
    assert loaded.headphone_confirmation_timeout_s == 35.5

    with pytest.raises(ValidationError):
        HubSettings(headphone_confirmation_timeout_s=0.0)
    with pytest.raises(ValidationError):
        HubSettings(headphone_confirmation_timeout_s=121.0)


async def test_same_hostapi_fallback_speaker_resolves_non_null_index_and_stability_clock_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fallback to speaker on the same HostAPI must resolve out_idx & clock-gate resets."""
    fake_devices = [
        {
            "name": "Mic Array",
            "hostapi": 0,
            "max_input_channels": 1,
            "max_output_channels": 0,
            "default_samplerate": 16000.0,
        },
        {
            "name": "Broken USB Headphones",
            "hostapi": 0,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Speaker (Realtek(R) Audio)",
            "hostapi": 0,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
    ]
    fake_hostapis = [{"name": "Windows WASAPI"}]
    monkeypatch.setattr(sd, "query_devices", lambda kind=None: fake_devices)
    monkeypatch.setattr(sd, "query_hostapis", lambda: fake_hostapis)
    monkeypatch.setattr(sd.default, "device", [0, 1], raising=False)

    opened_out_devices: list[Any] = []
    out_hooks: list[Any] = []
    fail_usb = {"on": False}
    now = [200.0]

    def _out_factory(**kw: Any) -> _FakeStream:
        opened_out_devices.append(kw.get("device"))
        if fail_usb["on"] and kw.get("device") == 1:
            raise RuntimeError("USB device dead")
        st = _FakeStream(tag="out", **kw)
        if st.finished_callback is not None:
            out_hooks.append(st.finished_callback)
        return st

    eng = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda _f: None,
        config=DesktopAudioConfig(
            input_device="Mic Array",
            output_device="Broken USB Headphones",
            stability_window_s=5.0,
            backoff_delays_s=(0.01, 0.01, 0.01),
            failure_window_s=15.0,
            fallback_failure_threshold=3,
        ),
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=lambda **_kw: None,
        input_stream_factory=lambda **kw: _FakeStream(tag="in", **kw),
        output_stream_factory=_out_factory,
        clock=lambda: now[0],
    )
    await eng.start()
    assert eng.current_input_device_name == "Mic Array"
    assert eng.topology_monitor is None

    fail_usb["on"] = True
    now[0] += 0.5
    out_hooks[-1]()
    for _ in range(40):
        if eng.current_output_device_name == "Speaker (Realtek(R) Audio)" and eng.running:
            break
        now[0] += 0.5
        await asyncio.sleep(0.01)

    assert eng.running is True
    assert eng.current_output_device_name == "Speaker (Realtek(R) Audio)"
    assert opened_out_devices[-1] == 2
    assert eng._output_index == 2

    # Stability timer fired before injected clock reached stability_window_s must NOT reset!
    eng._recovery_attempt = 2
    eng._recovery_episode_active = True
    eng._last_stream_started_at = now[0]
    now[0] += 1.0  # < 5.0s stability window
    eng._on_stability_timer_fired()
    assert eng.recovery_attempt == 2
    assert eng.recovery_episode_active is True

    now[0] += 4.5  # total >= 5.0s
    eng._on_stability_timer_fired()
    assert eng.recovery_attempt == 0
    assert eng.recovery_episode_active is False
    await eng.stop()


async def test_topology_monitor_poll_loop_unplug_restores_without_self_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TopologyMonitor _poll_loop unplug callback must reconfigure without self-cancellation."""
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from core_hub.config import AudioProfile
    from core_hub.orchestrator import OmniOrchestrator

    speaker = AudioEndpointInfo(
        endpoint_id="out:spk",
        name="Speaker (Realtek(R) Audio)",
        kind=EndpointKind.SPEAKER,
        direction="output",
        is_default=True,
        is_built_in=True,
    )
    hp = AudioEndpointInfo(
        endpoint_id="out:sony",
        name="Headphones (Sony WH-1000XM5)",
        kind=EndpointKind.BLUETOOTH_A2DP,
        direction="output",
    )
    mic = AudioEndpointInfo(
        endpoint_id="in:array",
        name="Microphone Array (Realtek)",
        kind=EndpointKind.SPEAKER,
        direction="input",
        is_default=True,
        is_built_in=True,
    )
    fake_devs = [
        {
            "name": "Microphone Array (Realtek)",
            "hostapi": 0,
            "max_input_channels": 2,
            "max_output_channels": 0,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Speaker (Realtek(R) Audio)",
            "hostapi": 0,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
        {
            "name": "Headphones (Sony WH-1000XM5)",
            "hostapi": 0,
            "max_input_channels": 0,
            "max_output_channels": 2,
            "default_samplerate": 48000.0,
        },
    ]
    monkeypatch.setattr(sd, "query_devices", lambda kind=None: fake_devs)
    monkeypatch.setattr(sd, "query_hostapis", lambda: [{"name": "Windows WASAPI"}])
    monkeypatch.setattr(sd.default, "device", [0, 1], raising=False)

    eps: list[AudioEndpointInfo] = [speaker]
    mon = TopologyMonitor(
        enumerate_fn=lambda: list(eps),
        enumerate_inputs_fn=lambda: [mic],
        poll_interval_s=0.05,
        debounce_s=0.0,
    )
    with TemporaryDirectory() as td:
        p = Path(td)
        settings = HubSettings(
            sqlite_db_path=p / "m.db",
            audit_log_path=p / "a.jsonl",
            audio_profile=AudioProfile.LAPTOP_ECHO_SAFE,
            audio_auto_switch_policy=AudioAutoSwitchPolicy.ASK,
        )
        orch = OmniOrchestrator(settings=settings)
        await orch.start(connect_live=False)
        eng = DesktopAudioEngine(
            ring_buffer=orch.ring_buffer,
            on_capture_frame=lambda _f: None,
            on_topology_event=orch.handle_topology_event,
            topology_monitor=mon,
            config=DesktopAudioConfig(
                audio_profile="laptop_echo_safe",
                output_device="Speaker (Realtek(R) Audio)",
            ),
            rate_checker_in=lambda **_kw: None,
            rate_checker_out=lambda **_kw: None,
            input_stream_factory=lambda **kw: _FakeStream(tag="in", **kw),
            output_stream_factory=lambda **kw: _FakeStream(tag="out", **kw),
        )
        await eng.start()
        orch.set_desktop_audio_engine(eng)
        assert eng.current_input_device_name == "Microphone Array (Realtek)"

        # Also verify default DesktopAudioEngine creates TopologyMonitor with enumerate_inputs_fn
        default_eng = DesktopAudioEngine(
            ring_buffer=RingBufferPCM(),
            on_capture_frame=lambda _f: None,
            on_topology_event=lambda _ev: None,
        )
        assert default_eng.topology_monitor is not None
        assert default_eng.topology_monitor._enumerate_inputs_fn is not None

        await asyncio.sleep(0.08)
        eps.append(hp)
        for _ in range(30):
            if orch.pending_headphone_switch is not None:
                break
            await asyncio.sleep(0.03)
        assert orch.pending_headphone_switch is not None
        assert orch.pending_headphone_switch.recommended_input_name == "Microphone Array (Realtek)"

        res = await orch.handle_headphone_response(
            approved=True,
            request_id=orch.pending_headphone_switch.request_id,
        )
        assert res["ok"] is True
        assert orch.audio_profile == AudioProfile.HEADPHONES_FULL_DUPLEX
        assert mon.running is True

        await asyncio.sleep(0.08)
        eps.remove(hp)
        for _ in range(40):
            if orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE:
                break
            await asyncio.sleep(0.03)

        assert orch.audio_profile == AudioProfile.LAPTOP_ECHO_SAFE
        assert eng.running is True
        assert eng.current_output_device_name == "Speaker (Realtek(R) Audio)"
        assert mon.running is True
        assert mon._task is not None and not mon._task.done()

        await eng.stop()
        await orch.close()


async def test_desktop_audio_offload_initializes_com_thread_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real PortAudio offloaded threads must enter com_thread_scope (avoids WASAPI WdmSyncIoctl)."""
    import audio_pipeline.desktop_audio as desktop_audio_mod

    scope_calls: list[int] = []

    @contextlib.contextmanager
    def _fake_scope() -> Any:
        scope_calls.append(1)
        try:
            yield
        finally:
            scope_calls.append(-1)

    monkeypatch.setattr(desktop_audio_mod, "com_thread_scope", _fake_scope)

    eng = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda _f: None,
    )
    eng._uses_real_portaudio = True
    result = await eng._offload(lambda a, b: a + b, 40, 2)
    assert result == 42
    assert scope_calls == [1, -1]

