"""Unit tests for the OMNI-VOICE 16kHz/24kHz audio pipeline, VAD, wake engine, and FSM."""

from __future__ import annotations

import math
import struct
import threading
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from audio_pipeline.acoustic_frontend import (
    AcousticConfig,
    AcousticFrontend,
    DeviceProbeResult,
    probe_audio_devices,
)
from audio_pipeline.fsm import (
    VALID_TRANSITIONS,
    BargeInFsm,
    InvalidStateTransitionError,
    VoiceState,
)
from audio_pipeline.ring_buffer import FlushResult, RingBufferPCM
from audio_pipeline.vad import (
    EnergyFallbackVadBackend,
    SileroOnnxVadBackend,
    VadConfig,
    VadDetector,
)
from audio_pipeline.wake_word import (
    EnergyFeatureWakeBackend,
    OpenWakeWordOnnxBackend,
    WakeWordConfig,
    WakeWordEngine,
)
from audio_pipeline.wire_spec import (
    INPUT_CHANNELS,
    INPUT_FRAME_BYTES,
    INPUT_FRAME_MS,
    INPUT_FRAME_SAMPLES,
    INPUT_MIME_TYPE,
    INPUT_SAMPLE_RATE,
    INPUT_SAMPLE_WIDTH_BYTES,
    OUTPUT_CHANNELS,
    OUTPUT_MIME_TYPE,
    OUTPUT_SAMPLE_RATE,
    OUTPUT_SAMPLE_WIDTH_BYTES,
    PcmValidationError,
    slice_pcm_frames,
    validate_input_frame,
    validate_output_pcm,
    validate_pcm_bytes,
)


def _make_sine_pcm16(
    *,
    sample_rate: int = INPUT_SAMPLE_RATE,
    freq_hz: float = 440.0,
    amplitude: int = 12000,
    num_samples: int = INPUT_FRAME_SAMPLES,
) -> bytes:
    """Generate deterministic signed 16-bit little-endian mono PCM sine wave."""
    indices = np.arange(num_samples, dtype=np.float64)
    samples = np.round(amplitude * np.sin(2.0 * math.pi * freq_hz * indices / sample_rate))
    clipped = np.clip(samples, -32768, 32767).astype("<i2")
    return clipped.tobytes()


def _silence_frame(nbytes: int = INPUT_FRAME_BYTES) -> bytes:
    return b"\x00" * nbytes


class TestWireSpec:
    def test_wire_constants_match_gemini_live_spec(self) -> None:
        assert INPUT_SAMPLE_RATE == 16000
        assert INPUT_CHANNELS == 1
        assert INPUT_SAMPLE_WIDTH_BYTES == 2
        assert INPUT_FRAME_MS == 20
        assert INPUT_FRAME_SAMPLES == 320
        assert INPUT_FRAME_BYTES == 640
        assert INPUT_MIME_TYPE == "audio/pcm;rate=16000"

        assert OUTPUT_SAMPLE_RATE == 24000
        assert OUTPUT_CHANNELS == 1
        assert OUTPUT_SAMPLE_WIDTH_BYTES == 2
        assert OUTPUT_MIME_TYPE == "audio/pcm;rate=24000"

    def test_slice_pcm_frames_exact_and_remainder(self) -> None:
        chunk = bytes(range(256)) * 6  # 1536 bytes = 2 * 640 + 256
        frames, remainder = slice_pcm_frames(chunk)
        assert len(frames) == 2
        assert all(len(frame) == INPUT_FRAME_BYTES for frame in frames)
        assert frames[0] == chunk[:640]
        assert frames[1] == chunk[640:1280]
        assert remainder == chunk[1280:]

        exact_frames, exact_rem = slice_pcm_frames(chunk[:1280])
        assert len(exact_frames) == 2
        assert exact_rem == b""

        empty_frames, empty_rem = slice_pcm_frames(b"")
        assert empty_frames == []
        assert empty_rem == b""

    def test_slice_pcm_frames_rejects_invalid_frame_bytes(self) -> None:
        with pytest.raises(ValueError):
            slice_pcm_frames(b"\x00" * 640, frame_bytes=0)
        with pytest.raises(ValueError):
            slice_pcm_frames(b"\x00" * 640, frame_bytes=641)

    def test_pcm_validation_helpers(self) -> None:
        valid_in = _make_sine_pcm16(num_samples=INPUT_FRAME_SAMPLES)
        validate_input_frame(valid_in)
        validate_pcm_bytes(valid_in, expected_bytes=INPUT_FRAME_BYTES)
        validate_output_pcm(b"\x01\x00\x02\x00")

        with pytest.raises(PcmValidationError):
            validate_input_frame(b"\x00" * 638)
        with pytest.raises(PcmValidationError):
            validate_pcm_bytes(b"\x00\x01\x02")
        with pytest.raises(PcmValidationError):
            validate_pcm_bytes(b"", allow_empty=False)
        validate_pcm_bytes(b"", allow_empty=True)


class TestRingBufferPCM:
    def test_default_capacity_and_sample_rate(self) -> None:
        ring = RingBufferPCM()
        assert ring.capacity_bytes == 24000 * 2 * 4
        assert ring.sample_rate == OUTPUT_SAMPLE_RATE
        assert ring.available_bytes() == 0

    def test_invalid_capacity_rejected(self) -> None:
        with pytest.raises(ValueError):
            RingBufferPCM(capacity_bytes=0)
        with pytest.raises(ValueError):
            RingBufferPCM(capacity_bytes=-64)

    def test_wrap_around_and_bounded_write_integrity(self) -> None:
        ring = RingBufferPCM(capacity_bytes=100, sample_rate=OUTPUT_SAMPLE_RATE)
        first = bytes(range(70))
        assert ring.write(first) == 70
        assert ring.available_bytes() == 70
        assert ring.read(50) == first[:50]
        assert ring.available_bytes() == 20

        # Next write of 60 bytes wraps across end (100) back to index 0
        second = bytes((i + 100) % 256 for i in range(60))
        assert ring.write(second) == 60
        assert ring.available_bytes() == 80

        # Attempting to write 50 more bytes only accepts remaining 20 bytes
        overflow = b"\xaa" * 50
        assert ring.write(overflow) == 20
        assert ring.available_bytes() == 100

        expected = first[50:] + second + overflow[:20]
        assert ring.read(100) == expected
        assert ring.available_bytes() == 0
        assert ring.read(16) == b""

    def test_flush_and_clear_resets_buffer_fast(self) -> None:
        ring = RingBufferPCM(capacity_bytes=4096)
        ring.write(b"\x11\x22" * 512)
        assert ring.available_bytes() == 1024

        res = ring.flush()
        assert isinstance(res, FlushResult)
        assert res.flushed_bytes == 1024
        assert 0.0 <= res.elapsed_ms < 50.0
        assert ring.available_bytes() == 0
        assert ring.read(64) == b""

        ring.write(b"\x33\x44" * 100)
        clear_res = ring.clear()
        assert clear_res.flushed_bytes == 200
        assert ring.available_bytes() == 0

    def test_concurrent_producer_consumer_and_flush_thread_safety(self) -> None:
        ring = RingBufferPCM(capacity_bytes=48000)
        errors: list[BaseException] = []
        stop_event = threading.Event()
        chunk = _make_sine_pcm16(sample_rate=OUTPUT_SAMPLE_RATE, num_samples=480)

        def producer() -> None:
            try:
                for _ in range(400):
                    if stop_event.is_set():
                        break
                    ring.write(chunk)
                    assert 0 <= ring.available_bytes() <= ring.capacity_bytes
            except BaseException as exc:  # pragma: no cover - failure capture
                errors.append(exc)

        def consumer() -> None:
            try:
                for _ in range(400):
                    if stop_event.is_set():
                        break
                    data = ring.read(960)
                    assert len(data) <= 960
                    assert 0 <= ring.available_bytes() <= ring.capacity_bytes
            except BaseException as exc:  # pragma: no cover - failure capture
                errors.append(exc)

        t_prod = threading.Thread(target=producer)
        t_cons = threading.Thread(target=consumer)
        t_prod.start()
        t_cons.start()

        for _ in range(10):
            res = ring.flush()
            assert res.elapsed_ms < 50.0

        t_prod.join(timeout=5.0)
        t_cons.join(timeout=5.0)
        stop_event.set()
        assert not errors


class TestVad:
    def test_vad_config_bounds_validation(self) -> None:
        cfg = VadConfig()
        assert cfg.threshold == 0.5
        assert cfg.sample_rate == 16000
        assert cfg.endpointing_ms == 600
        assert cfg.hangover_frames == 3

        assert VadConfig(endpointing_ms=500).endpointing_ms == 500
        assert VadConfig(endpointing_ms=750).endpointing_ms == 750

        with pytest.raises(ValueError):
            VadConfig(endpointing_ms=499)
        with pytest.raises(ValueError):
            VadConfig(endpointing_ms=751)
        with pytest.raises(ValueError):
            VadConfig(endpointing_ms=150, min_endpointing_ms=100)
        with pytest.raises(ValueError):
            VadConfig(sample_rate=44100)
        with pytest.raises(ValueError):
            VadConfig.model_validate({"unknown_key": True})

        custom = VadConfig(endpointing_ms=250, min_endpointing_ms=200)
        assert custom.endpointing_ms == 250

    def test_energy_fallback_vad_scores_silence_vs_speech(self) -> None:
        backend = EnergyFallbackVadBackend()
        silence_score = backend.score(_silence_frame())
        speech_score = backend.score(_make_sine_pcm16(freq_hz=500.0, amplitude=10000))
        low_noise = backend.score(_make_sine_pcm16(freq_hz=500.0, amplitude=30))

        assert 0.0 <= silence_score < 0.1
        assert 0.0 <= low_noise < 0.2
        assert 0.65 < speech_score <= 1.0

    def test_silero_onnx_backend_graceful_handling_and_session_execution(
        self, tmp_path: Path
    ) -> None:
        no_model = SileroOnnxVadBackend(model_path=None)
        assert no_model.onnx_loaded is False
        assert no_model.using_fallback is True
        assert 0.0 <= no_model.score(_silence_frame()) < 0.1

        missing_model = SileroOnnxVadBackend(model_path=tmp_path / "does_not_exist.onnx")
        assert missing_model.onnx_loaded is False
        assert missing_model.last_error is not None
        assert missing_model.score(_make_sine_pcm16(amplitude=9000)) > 0.6

        corrupt_path = tmp_path / "corrupt.onnx"
        corrupt_path.write_bytes(b"not a valid onnx protobuf")
        corrupt_model = SileroOnnxVadBackend(model_path=corrupt_path)
        assert corrupt_model.onnx_loaded is False
        assert corrupt_model.last_error is not None
        assert 0.0 <= corrupt_model.score(_silence_frame()) <= 1.0

        # Valid ONNX path exercised via injected InferenceSession factory
        valid_path = tmp_path / "silero_stub.onnx"
        valid_path.write_bytes(b"placeholder-onnx-model")

        class _FakeNode:
            def __init__(self, name: str, shape: list[int | str]) -> None:
                self.name = name
                self.shape = shape

        class _FakeSession:
            def __init__(self, path: str, providers: list[str] | None = None) -> None:
                self.path = path
                self.providers = providers
                self.calls = 0
                self.should_fail = False

            def get_inputs(self) -> list[_FakeNode]:
                return [
                    _FakeNode("input", [1, 320]),
                    _FakeNode("state", [2, 1, 128]),
                    _FakeNode("sr", []),
                ]

            def run(self, _outputs: Any, feeds: dict[str, Any]) -> list[np.ndarray]:
                if self.should_fail:
                    raise RuntimeError("ONNX runtime failure")
                self.calls += 1
                assert "input" in feeds
                assert "state" in feeds
                next_state = np.ones((2, 1, 128), dtype=np.float32) * float(self.calls)
                prob = np.array([[0.87]], dtype=np.float32)
                return [prob, next_state]

        created: list[_FakeSession] = []

        def _factory(path: str, providers: list[str] | None = None) -> _FakeSession:
            sess = _FakeSession(path, providers)
            created.append(sess)
            return sess

        silero = SileroOnnxVadBackend(model_path=valid_path, session_factory=_factory)
        assert silero.onnx_loaded is True
        assert silero.using_fallback is False
        p1 = silero.score(_make_sine_pcm16(amplitude=8000))
        p2 = silero.score(_silence_frame())
        assert p1 == pytest.approx(0.87, abs=1e-4)
        assert p2 == pytest.approx(0.87, abs=1e-4)
        assert created[0].calls == 2

        # Mid-stream runtime error gracefully falls back to energy scorer without crashing
        created[0].should_fail = True
        fallback_prob = silero.score(_silence_frame())
        assert 0.0 <= fallback_prob < 0.1
        assert silero.using_fallback is True

    def test_vad_detector_onset_hangover_and_endpointing(self) -> None:
        scores = iter([0.1, 0.85, 0.80, 0.2, 0.2, 0.9] + [0.1] * 30 + [0.1])

        class _SeqBackend:
            def score(self, pcm_frame: bytes) -> float:
                assert len(pcm_frame) == INPUT_FRAME_BYTES
                return next(scores)

        detector = VadDetector(
            config=VadConfig(threshold=0.5, endpointing_ms=600, hangover_frames=3),
            backend=_SeqBackend(),
        )
        speech = _make_sine_pcm16(amplitude=9000)
        silence = _silence_frame()

        ev0 = detector.process_frame(silence)
        assert (ev0.speech_active, ev0.just_started, ev0.just_ended) == (False, False, False)

        ev1 = detector.process_frame(speech)
        assert (ev1.speech_active, ev1.just_started, ev1.just_ended) == (True, True, False)

        ev2 = detector.process_frame(speech)
        assert (ev2.speech_active, ev2.just_started, ev2.just_ended) == (True, False, False)

        # Two silent frames inside hangover/endpointing window keep speech active
        for _ in range(2):
            ev_dip = detector.process_frame(silence)
            assert ev_dip.speech_active is True
            assert ev_dip.just_ended is False

        # Resuming speech resets silence counter
        ev_resume = detector.process_frame(speech)
        assert ev_resume.speech_active is True
        assert ev_resume.silence_ms == 0.0

        # 29 silent frames remain active (580 ms < 600 ms)
        for _ in range(29):
            ev_wait = detector.process_frame(silence)
            assert ev_wait.speech_active is True
            assert ev_wait.just_ended is False

        # 30th silent frame reaches 600 ms -> EOS
        ev_end = detector.process_frame(silence)
        assert ev_end.speech_active is False
        assert ev_end.just_started is False
        assert ev_end.just_ended is True

        ev_after = detector.process_frame(silence)
        assert (ev_after.speech_active, ev_after.just_started, ev_after.just_ended) == (
            False,
            False,
            False,
        )


class TestWakeWordEngine:
    def test_wake_config_and_sleep_phrase_matching(self) -> None:
        cfg = WakeWordConfig()
        assert cfg.wake_phrases == ("hey omni", "omni")
        assert cfg.sleep_phrases == ("go to sleep", "standby")
        assert cfg.threshold == 0.5
        assert cfg.cooldown_ms == 1500

        engine = WakeWordEngine(config=cfg)
        assert engine.matches_sleep_phrase("go to sleep") is True
        assert engine.matches_sleep_phrase("Hey Omni, please go to sleep!") is True
        assert engine.matches_sleep_phrase("Enter STANDBY mode.") is True
        assert engine.matches_sleep_phrase("sleeping bag") is False
        assert engine.matches_sleep_phrase("standbyers") is False
        assert engine.matches_sleep_phrase("") is False
        assert engine.matches_wake_phrase("Hey Omni, open terminal") is True
        assert engine.matches_wake_phrase("omnibus") is False

    def test_wake_engine_silence_and_openwakeword_graceful_probe(self, tmp_path: Path) -> None:
        oww = OpenWakeWordOnnxBackend(model_paths=[tmp_path / "missing.onnx"])
        assert oww.available is False

        engine = WakeWordEngine(backend=EnergyFeatureWakeBackend())
        det = engine.process_frame(_silence_frame())
        assert det.detected is False
        assert det.confidence == 0.0

    def test_wake_engine_trigger_and_cooldown_enforcement(self) -> None:
        now = 10.0

        def clock() -> float:
            return now

        class _HotBackend:
            def score(self, pcm_window: bytes) -> dict[str, float]:
                assert len(pcm_window) >= INPUT_FRAME_BYTES
                return {"hey omni": 0.92, "omni": 0.40}

        engine = WakeWordEngine(
            config=WakeWordConfig(threshold=0.5, cooldown_ms=1500),
            backend=_HotBackend(),
            clock=clock,
        )
        frame = _make_sine_pcm16(amplitude=8000)

        first = engine.process_frame(frame)
        assert first.detected is True
        assert first.phrase == "hey omni"
        assert first.confidence == pytest.approx(0.92)
        assert first.in_cooldown is False

        now += 0.5  # 500 ms < 1500 ms cooldown
        during = engine.process_frame(frame)
        assert during.detected is False
        assert during.in_cooldown is True

        now += 1.0  # total 1500 ms elapsed -> cooldown expired
        after = engine.process_frame(frame)
        assert after.detected is True
        assert after.in_cooldown is False

        engine.reset()
        multi = engine.process_audio(frame * 2)
        assert multi.detected is True


class TestAcousticFrontend:
    def test_mute_gate_returns_zeroed_640_byte_frame(self) -> None:
        frontend = AcousticFrontend(
            config=AcousticConfig(muted=True),
            device_probe=lambda: DeviceProbeResult(
                audio_available=False, input_devices=[], output_devices=[]
            ),
        )
        assert frontend.audio_available is False
        loud = _make_sine_pcm16(amplitude=15000)
        out = frontend.process_frame(loud)
        assert len(out) == INPUT_FRAME_BYTES
        assert out == b"\x00" * INPUT_FRAME_BYTES

        assert frontend.toggle_mute() is False
        unmuted_out = frontend.process_frame(loud)
        assert unmuted_out != b"\x00" * INPUT_FRAME_BYTES

    def test_aec_attenuates_playback_echo_and_ns_gates_quiet_noise(self) -> None:
        frontend = AcousticFrontend(
            config=AcousticConfig(
                enable_aec=True,
                enable_ns=True,
                enable_agc=False,
                muted=False,
                noise_gate_rms=150.0,
            ),
            device_probe=lambda: DeviceProbeResult(
                audio_available=True, input_devices=["Mic"], output_devices=["Speaker"]
            ),
        )
        ref_16k = _make_sine_pcm16(
            sample_rate=16000, freq_hz=440.0, amplitude=10000, num_samples=320
        )
        # Simulate mic capturing 0.8x playback echo
        ref_arr = np.frombuffer(ref_16k, dtype="<i2").astype(np.float32)
        echo_only = np.round(ref_arr * 0.8).astype("<i2").tobytes()

        cleaned = frontend.process_frame(echo_only, playback_ref=ref_16k)
        cleaned_rms = float(
            np.sqrt(np.mean(np.frombuffer(cleaned, dtype="<i2").astype(np.float64) ** 2))
        )
        echo_rms = float(np.sqrt(np.mean(ref_arr.astype(np.float64) ** 2)) * 0.8)
        assert cleaned_rms < echo_rms * 0.25

        # Also test 24kHz (960-byte) playback reference resampling path
        ref_24k = _make_sine_pcm16(
            sample_rate=24000, freq_hz=440.0, amplitude=10000, num_samples=480
        )
        cleaned_24k = frontend.process_frame(echo_only, playback_ref=ref_24k)
        cleaned_24k_rms = float(
            np.sqrt(np.mean(np.frombuffer(cleaned_24k, dtype="<i2").astype(np.float64) ** 2))
        )
        assert cleaned_24k_rms < echo_rms * 0.35

        # Noise gate attenuates very faint ambient noise
        quiet_noise = _make_sine_pcm16(amplitude=40)
        gated = frontend.process_frame(quiet_noise)
        gated_rms = float(
            np.sqrt(np.mean(np.frombuffer(gated, dtype="<i2").astype(np.float64) ** 2))
        )
        assert gated_rms < 20.0

    def test_agc_normalizes_quiet_speech_without_clipping(self) -> None:
        frontend = AcousticFrontend(
            config=AcousticConfig(
                enable_aec=False,
                enable_ns=True,
                enable_agc=True,
                noise_gate_rms=100.0,
                agc_target_rms=4000.0,
                agc_max_gain=6.0,
            ),
            device_probe=lambda: DeviceProbeResult(
                audio_available=False, input_devices=[], output_devices=[]
            ),
        )
        quiet_speech = _make_sine_pcm16(amplitude=800)  # RMS ~ 565
        boosted = frontend.process_frame(quiet_speech)
        assert len(boosted) == INPUT_FRAME_BYTES
        samples = np.frombuffer(boosted, dtype="<i2").astype(np.float64)
        rms_after = float(np.sqrt(np.mean(samples**2)))
        assert rms_after > 2000.0
        assert int(np.max(np.abs(samples))) <= 32767

    def test_probe_audio_devices_handles_headless_failure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sounddevice as sd

        def _boom(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("No PortAudio host API")

        monkeypatch.setattr(sd, "query_devices", _boom)
        probe = probe_audio_devices()
        assert probe.audio_available is False
        assert probe.error is not None


class TestBargeInFsm:
    def test_all_voice_states_and_transition_table(self) -> None:
        expected = {
            "IDLE_WAKEWORD",
            "LISTENING",
            "STREAMING_AUDIO",
            "MODEL_SPEAKING",
            "BARGE_IN_FLUSH",
            "ASYNC_TOOL_RUNNING",
            "FOLLOWUP_WINDOW",
        }
        assert {s.value for s in VoiceState} == expected
        for state in VoiceState:
            assert state in VALID_TRANSITIONS

    def test_valid_transitions_and_invalid_transition_rejection(self) -> None:
        fsm = BargeInFsm(followup_window_s=10.0)
        assert fsm.state == VoiceState.IDLE_WAKEWORD

        with pytest.raises(InvalidStateTransitionError):
            fsm.transition(VoiceState.MODEL_SPEAKING)
        with pytest.raises(InvalidStateTransitionError):
            fsm.trigger_barge_in()

        t1 = fsm.transition(VoiceState.LISTENING, reason="wake_word")
        assert (t1.previous_state, t1.next_state) == (
            VoiceState.IDLE_WAKEWORD,
            VoiceState.LISTENING,
        )
        fsm.transition(VoiceState.STREAMING_AUDIO, reason="vad_onset")
        fsm.transition(VoiceState.MODEL_SPEAKING, reason="server_audio")
        fsm.transition(VoiceState.FOLLOWUP_WINDOW, reason="turn_complete")
        fsm.transition(VoiceState.STREAMING_AUDIO, reason="followup_speech")
        fsm.transition(VoiceState.ASYNC_TOOL_RUNNING, reason="tool_call")
        fsm.transition(VoiceState.FOLLOWUP_WINDOW, reason="silent_tool_done")

    def test_trigger_barge_in_flushes_ring_and_halts_playback(self) -> None:
        ring = RingBufferPCM(capacity_bytes=96000)
        ring.write(b"\x55\x66" * 12000)  # 24,000 bytes buffered
        halt_calls = 0

        def on_halt() -> None:
            nonlocal halt_calls
            halt_calls += 1

        fsm = BargeInFsm(
            followup_window_s=10.0,
            ring_buffer=ring,
            on_halt_playback=on_halt,
        )
        fsm.transition(VoiceState.LISTENING)
        fsm.transition(VoiceState.STREAMING_AUDIO)
        fsm.transition(VoiceState.MODEL_SPEAKING)

        gen_before = fsm.generation_id
        metrics = fsm.trigger_barge_in()
        assert fsm.state == VoiceState.STREAMING_AUDIO
        assert fsm.generation_id == gen_before + 1
        assert halt_calls == 1
        assert ring.available_bytes() == 0
        assert metrics.flushed_bytes == 24000
        assert metrics.flush_ms < 50.0
        assert metrics.total_halt_ms < 100.0
        assert metrics.within_budget is True

    def test_followup_window_bounds_and_timeout_and_sleep_phrase(self) -> None:
        with pytest.raises(ValueError):
            BargeInFsm(followup_window_s=7.5)
        with pytest.raises(ValueError):
            BargeInFsm(followup_window_s=12.5)

        now = 100.0

        def clock() -> float:
            return now

        ring = RingBufferPCM(capacity_bytes=4096)
        ring.write(b"\x01\x02" * 200)
        halted = 0

        def on_halt() -> None:
            nonlocal halted
            halted += 1

        fsm = BargeInFsm(
            followup_window_s=10.0,
            ring_buffer=ring,
            on_halt_playback=on_halt,
            clock=clock,
        )
        fsm.transition(VoiceState.LISTENING)
        fsm.transition(VoiceState.STREAMING_AUDIO)
        fsm.transition(VoiceState.FOLLOWUP_WINDOW)

        now += 9.5
        assert fsm.check_followup_timeout() is None
        assert fsm.state == VoiceState.FOLLOWUP_WINDOW

        now += 0.6  # total 10.1s >= 10.0s
        expired = fsm.check_followup_timeout()
        assert expired is not None
        assert expired.next_state == VoiceState.IDLE_WAKEWORD
        assert fsm.state.value == VoiceState.IDLE_WAKEWORD.value

        # Sleep phrase during MODEL_SPEAKING stops playback and returns to IDLE_WAKEWORD
        fsm.transition(VoiceState.LISTENING)
        fsm.transition(VoiceState.STREAMING_AUDIO)
        fsm.transition(VoiceState.MODEL_SPEAKING)
        sleep_tx = fsm.handle_sleep_phrase()
        assert sleep_tx is not None
        assert sleep_tx.next_state == VoiceState.IDLE_WAKEWORD
        assert fsm.state.value == VoiceState.IDLE_WAKEWORD.value
        assert ring.available_bytes() == 0
        assert halted == 1

        # Pre-speech timeout expires LISTENING -> IDLE_WAKEWORD after 5s
        fsm.transition(VoiceState.LISTENING)
        now += 4.5
        assert fsm.check_prespeech_timeout() is None
        now += 1.0
        pre_expired = fsm.check_prespeech_timeout()
        assert pre_expired is not None
        assert pre_expired.next_state == VoiceState.IDLE_WAKEWORD

    def test_struct_packing_helper_sanity(self) -> None:
        # Ensure wire frames decode cleanly as little-endian int16 PCM
        frame = _make_sine_pcm16(amplitude=5000)
        unpacked = struct.unpack("<320h", frame)
        assert len(unpacked) == INPUT_FRAME_SAMPLES
