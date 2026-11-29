"""Latency and real-time SLA benchmarks for OMNI-VOICE audio pipeline and barge-in FSM."""

from __future__ import annotations

import math
import threading
import time

import numpy as np
from audio_pipeline.acoustic_frontend import (
    AcousticConfig,
    AcousticFrontend,
    DeviceProbeResult,
)
from audio_pipeline.fsm import BargeInFsm, VoiceState
from audio_pipeline.ring_buffer import RingBufferPCM
from audio_pipeline.vad import EnergyFallbackVadBackend, VadConfig, VadDetector
from audio_pipeline.wake_word import EnergyFeatureWakeBackend, WakeWordEngine
from audio_pipeline.wire_spec import INPUT_FRAME_SAMPLES, OUTPUT_SAMPLE_RATE


def _make_frame(freq_hz: float = 440.0, amplitude: int = 9000) -> bytes:
    idx = np.arange(INPUT_FRAME_SAMPLES, dtype=np.float64)
    samples = np.round(amplitude * np.sin(2.0 * math.pi * freq_hz * idx / 16000.0))
    return np.clip(samples, -32768, 32767).astype("<i2").tobytes()


def test_ring_buffer_flush_under_50ms_under_contention() -> None:
    ring = RingBufferPCM(capacity_bytes=OUTPUT_SAMPLE_RATE * 2 * 4)
    chunk_24k = b"\x22\x11" * 2400  # 100ms @ 24kHz
    stop = threading.Event()
    flush_times_ms: list[float] = []

    def producer() -> None:
        while not stop.is_set():
            ring.write(chunk_24k)

    def consumer() -> None:
        while not stop.is_set():
            ring.read(960)

    p = threading.Thread(target=producer)
    c = threading.Thread(target=consumer)
    p.start()
    c.start()

    try:
        for _ in range(100):
            res = ring.flush()
            flush_times_ms.append(res.elapsed_ms)
            time.sleep(0.0005)
    finally:
        stop.set()
        p.join(timeout=2.0)
        c.join(timeout=2.0)

    assert len(flush_times_ms) == 100
    assert max(flush_times_ms) < 50.0


def test_barge_in_fsm_total_halt_under_100ms_budget() -> None:
    ring = RingBufferPCM(capacity_bytes=OUTPUT_SAMPLE_RATE * 2 * 4)
    payload_2s = b"\x01\x00" * (OUTPUT_SAMPLE_RATE * 2)  # 96,000 bytes (2s playback)
    halted = False

    def halt_cb() -> None:
        nonlocal halted
        halted = True

    fsm = BargeInFsm(
        followup_window_s=10.0,
        ring_buffer=ring,
        on_halt_playback=halt_cb,
    )

    flush_latencies: list[float] = []
    halt_latencies: list[float] = []

    for _ in range(100):
        halted = False
        ring.write(payload_2s)
        fsm.transition(VoiceState.LISTENING)
        fsm.transition(VoiceState.STREAMING_AUDIO)
        fsm.transition(VoiceState.MODEL_SPEAKING)

        metrics = fsm.trigger_barge_in()
        assert halted is True
        assert metrics.within_budget is True
        assert fsm.state == VoiceState.STREAMING_AUDIO
        flush_latencies.append(metrics.flush_ms)
        halt_latencies.append(metrics.total_halt_ms)

        fsm.transition(VoiceState.FOLLOWUP_WINDOW)
        fsm.handle_sleep_phrase()
        assert fsm.state.value == VoiceState.IDLE_WAKEWORD.value

    assert max(flush_latencies) < 50.0
    assert max(halt_latencies) < 100.0


def test_audio_frontend_vad_wake_per_frame_under_20ms_budget() -> None:
    frontend = AcousticFrontend(
        config=AcousticConfig(enable_aec=True, enable_ns=True, enable_agc=True),
        device_probe=lambda: DeviceProbeResult(
            audio_available=False, input_devices=[], output_devices=[]
        ),
    )
    vad = VadDetector(config=VadConfig(), backend=EnergyFallbackVadBackend())
    wake = WakeWordEngine(backend=EnergyFeatureWakeBackend())

    mic_frame = _make_frame(amplitude=8500)
    ref_24k = b"\x05\x00" * 480

    frame_times_ms: list[float] = []
    for _ in range(250):
        t0 = time.perf_counter()
        processed = frontend.process_frame(mic_frame, playback_ref=ref_24k)
        _vad_ev = vad.process_frame(processed)
        _wake_ev = wake.process_frame(processed)
        frame_times_ms.append((time.perf_counter() - t0) * 1000.0)

    p95 = float(np.percentile(frame_times_ms, 95))
    assert p95 < 20.0
