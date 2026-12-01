"""TDD regression tests for R4: laptop_echo_safe speaker/music bleed gating."""

from __future__ import annotations

import asyncio
import math
import time
from typing import Any

import numpy as np
import pytest
from audio_pipeline.acoustic_frontend import (
    AcousticConfig,
    AcousticFrontend,
    AcousticTelemetry,
    DeviceProbeResult,
)
from audio_pipeline.desktop_audio import DesktopAudioConfig, DesktopAudioEngine
from audio_pipeline.ring_buffer import RingBufferPCM
from audio_pipeline.vad import EnergyFallbackVadBackend, VadConfig, VadDetector
from audio_pipeline.wire_spec import (
    INPUT_FRAME_BYTES,
    INPUT_FRAME_SAMPLES,
    INPUT_SAMPLE_RATE,
    OUTPUT_FRAME_BYTES,
    pcm16_rms,
    silence_frame,
)


def _offline_probe() -> DeviceProbeResult:
    return DeviceProbeResult(
        audio_available=True,
        input_devices=["Mic"],
        output_devices=["Speaker"],
        default_input="Mic",
        default_output="Speaker",
    )


def _make_sine_frame(
    *,
    freq_hz: float = 350.0,
    amplitude: float = 500.0,
    phase_offset_samples: int = 0,
    dc_offset: float = 0.0,
) -> bytes:
    idx = np.arange(
        phase_offset_samples,
        phase_offset_samples + INPUT_FRAME_SAMPLES,
        dtype=np.float64,
    )
    samples = dc_offset + amplitude * np.sin(2.0 * math.pi * freq_hz * idx / INPUT_SAMPLE_RATE)
    return np.clip(np.rint(samples), -32768, 32767).astype("<i2").tobytes()


def _make_music_bleed_frame(
    frame_idx: int,
    *,
    target_rms: float = 380.0,
    modulate_rhythm: bool = True,
) -> bytes:
    """Synthesize realistic multi-harmonic, rhythmically modulated speaker bleed."""
    start = frame_idx * INPUT_FRAME_SAMPLES
    idx = np.arange(start, start + INPUT_FRAME_SAMPLES, dtype=np.float64)
    t = idx / INPUT_SAMPLE_RATE
    # Mix bass, vocal fundamental, and upper harmonics
    wave = (
        0.45 * np.sin(2.0 * math.pi * 135.0 * t)
        + 0.35 * np.sin(2.0 * math.pi * 420.0 * t + 0.4)
        + 0.20 * np.sin(2.0 * math.pi * 1180.0 * t + 1.1)
    )
    if modulate_rhythm:
        # 120 BPM-like envelope modulation between ~0.72x and ~1.28x
        env = 1.0 + 0.28 * np.sin(2.0 * math.pi * 2.0 * t)
        wave = wave * env
    cur_rms = math.sqrt(float(np.mean(wave * wave)))
    scaled = wave * (target_rms / max(cur_rms, 1e-6))
    return np.clip(np.rint(scaled), -32768, 32767).astype("<i2").tobytes()


def _make_speech_burst_frame(
    frame_idx: int,
    *,
    target_rms: float = 2400.0,
) -> bytes:
    """Synthesize close-range multi-formant speech-like burst with syllabic envelope."""
    start = frame_idx * INPUT_FRAME_SAMPLES
    idx = np.arange(start, start + INPUT_FRAME_SAMPLES, dtype=np.float64)
    t = idx / INPUT_SAMPLE_RATE
    wave = (
        0.50 * np.sin(2.0 * math.pi * 240.0 * t)
        + 0.35 * np.sin(2.0 * math.pi * 760.0 * t + 0.7)
        + 0.15 * np.sin(2.0 * math.pi * 2150.0 * t + 1.3)
    )
    cur_rms = math.sqrt(float(np.mean(wave * wave)))
    scaled = wave * (target_rms / max(cur_rms, 1e-6))
    return np.clip(np.rint(scaled), -32768, 32767).astype("<i2").tobytes()


def _mix_pcm16(frame_a: bytes, frame_b: bytes) -> bytes:
    a = np.frombuffer(frame_a, dtype="<i2").astype(np.float64)
    b = np.frombuffer(frame_b, dtype="<i2").astype(np.float64)
    return np.clip(np.rint(a + b), -32768, 32767).astype("<i2").tobytes()


def test_laptop_echo_safe_gates_continuous_music_bleed_without_playback_ref() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    vad = VadDetector(config=VadConfig(threshold=0.5), backend=EnergyFallbackVadBackend())

    conditioned_rms_tail: list[float] = []
    vad_active_tail: list[bool] = []

    for f_idx in range(60):
        bleed = _make_music_bleed_frame(f_idx, target_rms=380.0, modulate_rhythm=True)
        out = frontend.process_frame(bleed, playback_ref=None)
        assert len(out) == INPUT_FRAME_BYTES
        ev = vad.process_frame(out)
        if f_idx >= 25:
            conditioned_rms_tail.append(pcm16_rms(out))
            vad_active_tail.append(ev.speech_active)

    assert max(conditioned_rms_tail) < 120.0
    assert not any(vad_active_tail)
    assert frontend.last_bleed_suppressed is True
    assert frontend.last_speech_likely is False
    assert frontend.last_telemetry.agc_gain <= 1.0


def test_laptop_echo_safe_adaptive_noise_floor_and_agc_cap() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )

    # 1. Sustained 320 RMS bleed raises adaptive floor without AGC runaway
    for f_idx in range(40):
        bleed = _make_music_bleed_frame(f_idx, target_rms=320.0, modulate_rhythm=False)
        out = frontend.process_frame(bleed)
        assert pcm16_rms(out) < 500.0

    elevated_floor = frontend.last_noise_floor_rms
    assert elevated_floor >= 180.0
    assert frontend.last_telemetry.agc_gain <= 1.0

    # 2. When bleed stops, noise floor decays rapidly within ~25 frames (500 ms)
    for _ in range(25):
        frontend.process_frame(silence_frame(INPUT_FRAME_BYTES))
    assert frontend.last_noise_floor_rms < elevated_floor * 0.4

    # 3. Genuine speech gets at most laptop_agc_max_gain (2.5x), never 8.0x
    frontend.reset()
    gains: list[float] = []
    for f_idx in range(10):
        speech = _make_speech_burst_frame(f_idx, target_rms=1100.0)
        frontend.process_frame(speech)
        gains.append(frontend.last_telemetry.agc_gain)
    assert max(gains) <= frontend.config.laptop_agc_max_gain + 1e-6
    assert max(gains) <= 2.5 + 1e-6


def test_laptop_echo_safe_close_range_speech_triggers_and_sustained_speech_not_swallowed() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    vad = VadDetector(
        config=VadConfig(threshold=0.5, endpointing_ms=500, min_endpointing_ms=500),
        backend=EnergyFallbackVadBackend(),
    )

    # Prime with 35 frames (700 ms) of continuous 300 RMS speaker bleed
    for f_idx in range(35):
        bleed = _make_music_bleed_frame(f_idx, target_rms=300.0, modulate_rhythm=True)
        conditioned = frontend.process_frame(bleed)
        ev = vad.process_frame(conditioned)
        if f_idx >= 25:
            assert ev.speech_active is False

    # Now speak for ~3.2 seconds (160 frames) with natural 160 ms pauses every 30 frames
    # superimposed over the continuous 300 RMS music bleed
    early_speech_flags: list[bool] = []
    late_speech_flags: list[bool] = []
    late_conditioned_rms: list[float] = []
    vad_triggered = False

    for s_idx in range(160):
        bleed = _make_music_bleed_frame(35 + s_idx, target_rms=300.0, modulate_rhythm=True)
        in_pause = (s_idx % 38) >= 30  # 30 speech frames (600 ms), 8 pause frames (160 ms)
        if in_pause:
            mic = bleed
        else:
            speech = _make_speech_burst_frame(s_idx, target_rms=2200.0)
            mic = _mix_pcm16(bleed, speech)

        conditioned = frontend.process_frame(mic)
        ev = vad.process_frame(conditioned)
        if ev.just_started or ev.speech_active:
            vad_triggered = True

        if not in_pause:
            if s_idx < 25:
                early_speech_flags.append(frontend.last_speech_likely)
            elif s_idx >= 120:
                late_speech_flags.append(frontend.last_speech_likely)
                late_conditioned_rms.append(pcm16_rms(conditioned))

    assert vad_triggered is True
    assert any(early_speech_flags)
    # Late syllables after 2.4s–3.2s MUST NOT be swallowed into the noise floor
    assert all(late_speech_flags)
    assert min(late_conditioned_rms) >= 1200.0
    assert frontend.last_bleed_suppressed is False


async def test_laptop_echo_safe_telemetry_hints_and_desktop_engine_integration() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )

    for f_idx in range(160):  # 3.2 seconds of continuous 360 RMS speaker bleed
        bleed = _make_music_bleed_frame(f_idx, target_rms=360.0, modulate_rhythm=True)
        frontend.process_frame(bleed)

    tel = frontend.last_telemetry
    assert isinstance(tel, AcousticTelemetry)
    assert tel.audio_profile == "laptop_echo_safe"
    assert tel.bleed_suppressed is True
    assert frontend.sustained_bleed_detected is True
    assert tel.sustained_bleed_frames >= 150
    assert tel.suggest_headphone_or_wakeword is True
    assert tel.profile_hint is not None

    snap = frontend.telemetry_snapshot()
    assert snap["audioProfile"] == "laptop_echo_safe"
    assert snap["bleedSuppressed"] is True
    assert snap["suggestHeadphoneOrWakeword"] is True
    assert snap["profileHint"] == tel.profile_hint

    # Switching back to headphones_full_duplex clears bleed state cleanly
    assert frontend.set_audio_profile("headphones_full_duplex") == "headphones_full_duplex"
    assert frontend.echo_safe_mode is False
    assert frontend.last_telemetry.sustained_bleed_frames == 0
    assert frontend.last_telemetry.suggest_headphone_or_wakeword is False
    assert frontend.last_telemetry.profile_hint is None

    # DesktopAudioEngine profile propagation, playback ref helper, and zero double-processing
    captured_frames: list[bytes] = []
    playback_refs: list[bytes] = []
    telemetry_events: list[dict[str, Any]] = []

    class _FakeStream:
        def start(self) -> None:
            return None

        def stop(self) -> None:
            return None

        def close(self) -> None:
            return None

    ring = RingBufferPCM()
    engine = DesktopAudioEngine(
        ring_buffer=ring,
        on_capture_frame=lambda f: captured_frames.append(f),
        on_playback_ref=lambda r: playback_refs.append(r),
        on_telemetry=lambda t: telemetry_events.append(t),
        acoustic_frontend=frontend,
        config=DesktopAudioConfig(audio_profile="laptop_echo_safe"),
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=lambda **_kw: None,
        input_stream_factory=lambda **_kw: _FakeStream(),
        output_stream_factory=lambda **_kw: _FakeStream(),
    )
    assert engine.audio_profile == "laptop_echo_safe"
    assert frontend.audio_profile == "laptop_echo_safe"

    await engine.start()
    try:
        raw_bleed = _make_music_bleed_frame(0, target_rms=360.0)
        in_arr = np.frombuffer(raw_bleed, dtype="<i2").reshape(-1, 1)
        engine._on_input_callback(in_arr, INPUT_FRAME_SAMPLES, None, None)
        await asyncio.sleep(0.05)

        assert len(captured_frames) == 1
        # Zero double-processing: engine passes raw 16kHz frame untouched to orchestrator
        assert captured_frames[0] == raw_bleed

        ref_24k = b"\x10\x00" * (OUTPUT_FRAME_BYTES // 2)
        engine.update_playback_reference(ref_24k)
        assert playback_refs == [ref_24k]

        cap_tel = engine.capture_telemetry
        assert cap_tel["audioProfile"] == "laptop_echo_safe"
        assert cap_tel["rawCaptureRms"] > 300.0
        assert isinstance(cap_tel["frontend"], dict)
        assert len(telemetry_events) >= 1

        assert engine.set_audio_profile("headphones_full_duplex") == "headphones_full_duplex"
        assert frontend.audio_profile == "headphones_full_duplex"
    finally:
        await engine.stop()


def test_headphones_full_duplex_non_regression_and_dc_hpf_preservation() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(
            enable_aec=False,
            enable_ns=True,
            enable_agc=True,
            noise_gate_rms=100.0,
            agc_target_rms=4000.0,
            agc_max_gain=6.0,
        ),
        device_probe=_offline_probe,
    )
    assert frontend.audio_profile == "headphones_full_duplex"
    assert frontend.echo_safe_mode is False

    # Existing quiet speech boost (> 2000 RMS on single frame)
    quiet_speech = _make_sine_frame(freq_hz=440.0, amplitude=800.0)
    boosted = frontend.process_frame(quiet_speech)
    assert pcm16_rms(boosted) > 2000.0

    # DC + 45 Hz sub-bass rumble is strongly attenuated by Stage-1 HPF without hurting 350 Hz sine
    frontend.reset()
    dc_plus_rumble = _make_sine_frame(freq_hz=45.0, amplitude=400.0, dc_offset=1800.0)
    cleaned_rumble = frontend.process_frame(dc_plus_rumble)
    for f_idx in range(1, 6):
        dc_plus_rumble = _make_sine_frame(
            freq_hz=45.0,
            amplitude=400.0,
            phase_offset_samples=f_idx * INPUT_FRAME_SAMPLES,
            dc_offset=1800.0,
        )
        cleaned_rumble = frontend.process_frame(dc_plus_rumble)
    assert pcm16_rms(cleaned_rumble) < 120.0


def test_laptop_echo_safe_per_frame_latency_budget() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    vad = VadDetector(config=VadConfig(), backend=EnergyFallbackVadBackend())

    frames = [
        _make_music_bleed_frame(i, target_rms=360.0)
        if i % 4 != 0
        else _make_speech_burst_frame(i, target_rms=2500.0)
        for i in range(250)
    ]

    # Warmup
    for f in frames[:20]:
        vad.process_frame(frontend.process_frame(f))

    latencies_ms: list[float] = []
    for f in frames:
        t0 = time.perf_counter()
        out = frontend.process_frame(f)
        vad.process_frame(out)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    p95 = float(np.percentile(latencies_ms, 95))
    assert p95 < 20.0
    assert p95 < 5.0


def test_laptop_echo_safe_loud_bleed_and_continuous_speech_separation() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    vad = VadDetector(config=VadConfig(threshold=0.5), backend=EnergyFallbackVadBackend())

    # Louder ~560 RMS stationary speaker bleed adapts upward and suppresses cleanly
    loud_bleed_tail_rms: list[float] = []
    loud_bleed_vad: list[bool] = []
    for f_idx in range(55):
        bleed = _make_music_bleed_frame(f_idx, target_rms=560.0, modulate_rhythm=False)
        out = frontend.process_frame(bleed, playback_ref=None)
        ev = vad.process_frame(out)
        if f_idx >= 30:
            loud_bleed_tail_rms.append(pcm16_rms(out))
            loud_bleed_vad.append(ev.speech_active)

    assert max(loud_bleed_tail_rms) < 120.0
    assert not any(loud_bleed_vad)
    assert frontend.last_bleed_suppressed is True

    # Continuous 3.0s close-range speech (150 frames) is never swallowed into noise floor
    frontend.reset()
    speech_tail_rms: list[float] = []
    speech_tail_flags: list[bool] = []
    for s_idx in range(150):
        speech = _make_speech_burst_frame(s_idx, target_rms=1300.0)
        out = frontend.process_frame(speech)
        if s_idx >= 120:
            speech_tail_rms.append(pcm16_rms(out))
            speech_tail_flags.append(frontend.last_speech_likely)

    assert all(speech_tail_flags)
    assert min(speech_tail_rms) >= 1200.0
    assert frontend.last_bleed_suppressed is False


def test_audio_profile_validation_mute_reset_and_desktop_engine_defaults() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    with pytest.raises(ValueError, match="Unsupported audio_profile"):
        frontend.set_audio_profile("invalid_profile")

    for f_idx in range(20):
        frontend.process_frame(_make_music_bleed_frame(f_idx, target_rms=350.0))
    assert frontend.last_bleed_suppressed is True

    frontend.set_muted(True)
    muted_out = frontend.process_frame(_make_speech_burst_frame(0, target_rms=2500.0))
    assert muted_out == silence_frame(INPUT_FRAME_BYTES)
    assert frontend.last_telemetry.bleed_suppressed is False
    assert frontend.last_telemetry.speech_likely is False
    assert frontend.last_telemetry.sustained_bleed_frames == 0

    ring = RingBufferPCM()
    engine = DesktopAudioEngine(
        ring_buffer=ring,
        on_capture_frame=lambda _f: None,
    )
    assert engine.audio_profile == "headphones_full_duplex"
    assert engine.capture_telemetry["frontend"] is None
    engine.update_playback_reference(b"")
    with pytest.raises(ValueError, match="Unsupported audio_profile"):
        engine.set_audio_profile("unknown_mode")


def test_laptop_echo_safe_quiet_room_no_false_bleed_and_dynamic_bleed_suppressed() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        AcousticConfig(agc_target_rms=float("inf"))

    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    vad = VadDetector(config=VadConfig(threshold=0.5), backend=EnergyFallbackVadBackend())

    # Quiet room 35 RMS noise must be gated quietly without tripping sustained bleed hints
    for f_idx in range(160):
        quiet = _make_sine_frame(freq_hz=180.0, amplitude=49.5, phase_offset_samples=f_idx * 320)
        out = frontend.process_frame(quiet)
        assert pcm16_rms(out) < 20.0
    assert frontend.last_bleed_suppressed is False
    assert frontend.last_telemetry.sustained_bleed_frames == 0
    assert frontend.last_telemetry.suggest_headphone_or_wakeword is False

    # Beat-modulated 220 <-> 680 RMS rhythm bleed must not trigger sustained VAD or 2.5x AGC
    frontend.reset()
    tail_vad: list[bool] = []
    tail_rms: list[float] = []
    for f_idx in range(220):
        target = 680.0 if (f_idx % 20) < 10 else 220.0
        bleed = _make_music_bleed_frame(f_idx, target_rms=target, modulate_rhythm=False)
        out = frontend.process_frame(bleed)
        ev = vad.process_frame(out)
        if f_idx >= 50:
            tail_vad.append(ev.speech_active)
            tail_rms.append(pcm16_rms(out))
    assert not any(tail_vad)
    assert max(tail_rms) < 220.0
    assert frontend.last_telemetry.suggest_headphone_or_wakeword is True


async def test_laptop_echo_safe_post_mute_and_900rms_speech_preserved_and_telemetry_fresh() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    # Prime with 450 RMS bleed then speak at 900 RMS — speech must NOT be swallowed
    for f_idx in range(40):
        frontend.process_frame(
            _make_music_bleed_frame(f_idx, target_rms=450.0, modulate_rhythm=False)
        )
    speech_flags: list[bool] = []
    for s_idx in range(60):
        frontend.process_frame(_make_speech_burst_frame(s_idx, target_rms=900.0))
        speech_flags.append(frontend.last_speech_likely)
    assert all(speech_flags[2:])

    # Mute reset must prevent 500 RMS pre-mute floor from swallowing 800 RMS speech
    frontend.reset()
    for f_idx in range(50):
        frontend.process_frame(
            _make_music_bleed_frame(f_idx, target_rms=500.0, modulate_rhythm=False)
        )
    frontend.set_muted(True)
    frontend.process_frame(silence_frame(INPUT_FRAME_BYTES))
    frontend.set_muted(False)
    unmuted_flags: list[bool] = []
    for s_idx in range(150):
        frontend.process_frame(_make_speech_burst_frame(s_idx, target_rms=800.0))
        unmuted_flags.append(frontend.last_speech_likely)
    assert all(unmuted_flags)

    # DesktopAudioEngine default config must preserve passed frontend profile and fresh telemetry
    frontend_fresh = AcousticFrontend(
        config=AcousticConfig(audio_profile="laptop_echo_safe"),
        device_probe=_offline_probe,
    )
    seen_telemetry: list[dict[str, Any]] = []

    class _FakeStream:
        def start(self) -> None:
            return None

        def stop(self) -> None:
            return None

        def close(self) -> None:
            return None

    engine = DesktopAudioEngine(
        ring_buffer=RingBufferPCM(),
        on_capture_frame=lambda f: frontend_fresh.process_frame(f),
        on_telemetry=lambda t: seen_telemetry.append(t),
        acoustic_frontend=frontend_fresh,
        config=DesktopAudioConfig(),
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=lambda **_kw: None,
        input_stream_factory=lambda **_kw: _FakeStream(),
        output_stream_factory=lambda **_kw: _FakeStream(),
    )
    assert engine.audio_profile == "laptop_echo_safe"
    await engine.start()
    try:
        speech = _make_speech_burst_frame(0, target_rms=2000.0)
        in_arr = np.frombuffer(speech, dtype="<i2").reshape(-1, 1)
        engine._on_input_callback(in_arr, INPUT_FRAME_SAMPLES, None, None)
        await asyncio.sleep(0.05)
        assert len(seen_telemetry) >= 1
        assert seen_telemetry[-1]["frontend"]["rawRms"] > 1500.0
    finally:
        await engine.stop()

