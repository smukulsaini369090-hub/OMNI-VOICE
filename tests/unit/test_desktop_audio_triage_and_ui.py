"""TDD suite for DesktopAudioEngine, real AEC, auto-failover, triage, and /ws/ui."""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any

import numpy as np
from audio_pipeline import (
    INPUT_FRAME_BYTES,
    OUTPUT_FRAME_BYTES,
    AcousticConfig,
    AcousticFrontend,
    RingBufferPCM,
    VadBackend,
    VadConfig,
    VadDetector,
    VoiceState,
    pcm16_rms,
    silence_frame,
)
from audio_pipeline.desktop_audio import (
    DesktopAudioConfig,
    DesktopAudioEngine,
    probe_openable_sample_rate,
)
from core_hub.app import create_app
from core_hub.config import AudioProfile, HubSettings, ListeningMode, detect_host_platform
from core_hub.mcp_router import LocalInProcessTransport, McpRouter
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.offline_fallback import (
    FasterWhisperSttBackend,
    OfflineCircuitBreaker,
    OllamaLlmBackend,
    PiperTtsBackend,
)
from core_hub.orchestrator import OmniOrchestrator
from fastapi.testclient import TestClient
from shared_contracts import (
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolResultEnvelope,
)
from workers.focus_guard import FocusGuard
from workers.notification_triage import NotificationTriageWorker, RawNotification


def _sine_pcm16(*, sr: int, freq_hz: float, amplitude: int, num_samples: int) -> bytes:
    idx = np.arange(num_samples, dtype=np.float64)
    arr = np.round(amplitude * np.sin(2.0 * math.pi * freq_hz * idx / sr))
    return np.clip(arr, -32768, 32767).astype("<i2").tobytes()


def test_probe_openable_sample_rate_falls_back_from_16k_to_48k_on_wasapi_rejection() -> None:
    calls: list[int] = []

    def fake_check_input(*, device: Any = None, channels: int = 1, samplerate: int = 16000) -> None:
        calls.append(int(samplerate))
        if samplerate == 16000:
            raise RuntimeError("PortAudioError: Invalid sample rate")

    selected = probe_openable_sample_rate(
        device=None,
        kind="input",
        preferred_rate=16000,
        device_default_rate=48000,
        check_input_fn=fake_check_input,
    )
    assert selected == 48000
    assert calls[0] == 16000


async def test_desktop_audio_engine_resamples_48k_io_and_tracks_playback_reference() -> None:
    ring = RingBufferPCM()
    captured_16k: list[bytes] = []
    playback_refs_seen: list[bytes] = []
    device_state: dict[str, Any] = {"played": bytearray()}

    class _FakeInputStream:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.active = False

        def start(self) -> None:
            self.active = True

        def stop(self) -> None:
            self.active = False

        def close(self) -> None:
            self.active = False

    class _FakeOutputStream:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.active = False

        def start(self) -> None:
            self.active = True

        def stop(self) -> None:
            self.active = False

        def close(self) -> None:
            self.active = False

    created_in: list[_FakeInputStream] = []
    created_out: list[_FakeOutputStream] = []

    def in_factory(**kwargs: Any) -> _FakeInputStream:
        st = _FakeInputStream(**kwargs)
        created_in.append(st)
        return st

    def out_factory(**kwargs: Any) -> _FakeOutputStream:
        st = _FakeOutputStream(**kwargs)
        created_out.append(st)
        return st

    def check_in(*, device: Any = None, channels: int = 1, samplerate: int = 16000) -> None:
        if samplerate != 48000:
            raise RuntimeError("only 48k")

    def check_out(*, device: Any = None, channels: int = 1, samplerate: int = 24000) -> None:
        if samplerate != 48000:
            raise RuntimeError("only 48k")

    engine = DesktopAudioEngine(
        ring_buffer=ring,
        on_capture_frame=lambda frame: captured_16k.append(frame),
        on_playback_ref=lambda ref: playback_refs_seen.append(ref),
        config=DesktopAudioConfig(),
        rate_checker_in=check_in,
        rate_checker_out=check_out,
        input_stream_factory=in_factory,
        output_stream_factory=out_factory,
    )
    await engine.start()
    assert engine.capture_sample_rate == 48000
    assert engine.playback_sample_rate == 48000

    # Push 20ms @ 48kHz (960 samples) into input callback -> should emit exact 640B 16kHz frame
    tone_48k = _sine_pcm16(sr=48000, freq_hz=440.0, amplitude=9000, num_samples=960)
    in_arr = np.frombuffer(tone_48k, dtype="<i2").reshape(-1, 1)
    created_in[0].kwargs["callback"](in_arr, 960, None, None)
    await asyncio.sleep(0.05)
    assert len(captured_16k) >= 1
    assert all(len(f) == INPUT_FRAME_BYTES for f in captured_16k)

    # Write 24kHz audio into ring buffer, pull from output callback -> emits 48kHz out & 960B ref
    ring.write(_sine_pcm16(sr=24000, freq_hz=330.0, amplitude=10000, num_samples=480))
    out_arr = np.zeros((960, 1), dtype=np.int16)
    created_out[0].kwargs["callback"](out_arr, 960, None, None)
    device_state["played"].extend(out_arr.tobytes())
    assert pcm16_rms(bytes(device_state["played"])) > 100.0
    assert len(playback_refs_seen) >= 1
    assert len(playback_refs_seen[0]) == OUTPUT_FRAME_BYTES

    await engine.stop()


async def test_orchestrator_uses_real_playback_ref_and_echo_safe_bargein_profile(
    tmp_path: Path,
) -> None:
    class _FixedVad(VadBackend):
        def __init__(self) -> None:
            self.prob = 0.85

        def score(self, pcm_frame: bytes) -> float:
            return self.prob

    settings = HubSettings(
        sqlite_db_path=tmp_path / "aec.db",
        audit_log_path=tmp_path / "aec.jsonl",
        audio_profile=AudioProfile.LAPTOP_ECHO_SAFE,
        auto_register_host_spoke=False,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    await store.initialize()

    vad_backend = _FixedVad()
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        vad=VadDetector(VadConfig(threshold=0.5, endpointing_ms=500), backend=vad_backend),
        acoustic_frontend=AcousticFrontend(
            config=AcousticConfig(enable_aec=True, enable_ns=False, enable_agc=False),
            device_probe=lambda: type(
                "Probe",
                (),
                {
                    "audio_available": True,
                    "input_devices": ["Mic"],
                    "output_devices": ["Spk"],
                    "default_input": "Mic",
                    "default_output": "Spk",
                    "error": None,
                },
            )(),
        ),
    )

    ref_24k = _sine_pcm16(sr=24000, freq_hz=440.0, amplitude=12000, num_samples=480)
    mic_echo_16k = _sine_pcm16(sr=16000, freq_hz=440.0, amplitude=9600, num_samples=320)
    raw_rms = pcm16_rms(mic_echo_16k)

    orch.push_playback_reference(ref_24k)
    orch.fsm.transition(VoiceState.LISTENING, reason="test")
    orch.fsm.transition(VoiceState.STREAMING_AUDIO, reason="test")
    orch.fsm.transition(VoiceState.MODEL_SPEAKING, reason="test")

    # 1st echo frame in laptop_echo_safe profile: AEC attenuates without immediate barge-in
    conditioned = await orch.handle_user_audio_frame(mic_echo_16k)
    assert pcm16_rms(conditioned) < raw_rms * 0.45
    assert orch.fsm.state == VoiceState.MODEL_SPEAKING

    # Switching to headphones_full_duplex permits instant 1-frame VAD barge-in
    orch.set_audio_profile(AudioProfile.HEADPHONES_FULL_DUPLEX)
    await orch.handle_user_audio_frame(
        _sine_pcm16(sr=16000, freq_hz=300.0, amplitude=9000, num_samples=320)
    )
    assert orch.fsm.state == VoiceState.STREAMING_AUDIO

    await orch.close()


async def test_orchestrator_offline_audio_endpoint_auto_triggers_stt_ollama_tts(
    tmp_path: Path,
) -> None:
    import httpx

    def _ollama(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": "Battery check complete.",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "system.power",
                                "arguments": {"action": "status"},
                            }
                        }
                    ],
                }
            },
        )

    settings = HubSettings(
        sqlite_db_path=tmp_path / "off_auto.db",
        audit_log_path=tmp_path / "off_auto.jsonl",
        local_only_mode=True,
        listening_mode=ListeningMode.DIRECT_TALK,
        auto_register_host_spoke=False,
    )
    ollama_client = httpx.AsyncClient(transport=httpx.MockTransport(_ollama))
    breaker = OfflineCircuitBreaker(
        settings=settings,
        stt_backend=FasterWhisperSttBackend(transcribe_fn=lambda pcm: "check battery status"),
        llm_backend=OllamaLlmBackend(base_url="http://127.0.0.1:11434", http_client=ollama_client),
        tts_backend=PiperTtsBackend(synthesize_fn=lambda txt: b"\x04\x00" * 960),
    )

    router = McpRouter()
    dispatched: list[str] = []
    t = LocalInProcessTransport(OsPlatform.WINDOWS)

    async def _power(args: dict[str, Any]) -> ToolResultEnvelope:
        dispatched.append(args["action"])
        return ToolResultEnvelope(
            ok=True,
            toolName="system.power",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=False,
            data={"executed": True, "action": "status", "batteryPercent": 88, "onAcPower": True},
        )

    t.register_tool("system.power", _power)
    router.register_spoke(OsPlatform.WINDOWS, t)
    router.register_spoke(detect_host_platform(), t)

    class _SeqVad(VadBackend):
        def __init__(self) -> None:
            self.p = 0.9

        def score(self, pcm_frame: bytes) -> float:
            return self.p

    vad_backend = _SeqVad()
    vad_cfg = VadConfig(
        threshold=0.5,
        endpointing_ms=200,
        min_endpointing_ms=200,
        hangover_frames=0,
    )
    orch = OmniOrchestrator(
        settings=settings,
        mcp_router=router,
        circuit_breaker=breaker,
        vad=VadDetector(vad_cfg, backend=vad_backend),
    )
    await orch.start(connect_live=False)

    speech = _sine_pcm16(sr=16000, freq_hz=300.0, amplitude=9000, num_samples=320)
    # 12 speech frames (240ms) -> then 12 silent frames (240ms >= 200ms EOS)
    for _ in range(12):
        await orch.handle_user_audio_frame(speech)
    vad_backend.p = 0.0
    for _ in range(12):
        await orch.handle_user_audio_frame(silence_frame(INPUT_FRAME_BYTES))

    # Give background offline turn task a moment to complete
    for _ in range(25):
        if dispatched and orch.ring_buffer.available_bytes() > 0:
            break
        await asyncio.sleep(0.02)

    assert dispatched == ["status"]
    assert orch.ring_buffer.available_bytes() > 0

    await orch.close()
    await ollama_client.aclose()


async def test_background_notification_triage_pushes_critical_to_live_and_ui(
    tmp_path: Path,
) -> None:
    events: list[dict[str, Any]] = []
    settings = HubSettings(
        sqlite_db_path=tmp_path / "notif.db",
        audit_log_path=tmp_path / "notif.jsonl",
        auto_register_host_spoke=False,
        enable_background_triage=True,
    )
    focus = FocusGuard(
        override="auto",
        foreground_probe=lambda: ("notepad.exe", "notes.txt", False),
        mic_active_probe=lambda: False,
    )
    triage = NotificationTriageWorker(focus_guard=focus)
    raw_batch = [
        RawNotification(
            app_name="SecurityCenter",
            sender="Alert",
            title="CRITICAL intrusion attempt detected",
            body="Login blocked on unknown device",
            notification_id="crit_1",
        )
    ]

    orch = OmniOrchestrator(
        settings=settings,
        notification_triage_worker=triage,
        notification_poll_fn=lambda: raw_batch,
    )
    orch.subscribe_ui_events(lambda ev: events.append(ev))
    await orch.run_notification_triage_tick()

    assert any(
        ev.get("type") == "notification" and ev.get("urgency") == "CRITICAL"
        for ev in events
    )
    await orch.close()


def test_ws_ui_live_console_connects_executes_text_command_and_handles_tier2(
    tmp_path: Path,
) -> None:
    settings = HubSettings(
        sqlite_db_path=tmp_path / "ui.db",
        audit_log_path=tmp_path / "ui.jsonl",
        streamable_http_bearer_token="ui-test-bearer-token-999",
        local_only_mode=True,
        auto_register_host_spoke=False,
    )
    router = McpRouter()
    t = LocalInProcessTransport(OsPlatform.WINDOWS)
    t.register_tool(
        "system.power",
        lambda args: ToolResultEnvelope(
            ok=True,
            toolName="system.power",
            platform=OsPlatform.WINDOWS,
            securityTier=(
                SecurityTier.TIER_2 if args.get("action") == "restart" else SecurityTier.TIER_1
            ),
            scheduling=SchedulingPolicy.INTERRUPT,
            latencyMs=1.0,
            quarantined=False,
            data={
                "executed": True,
                "action": args["action"],
                "batteryPercent": 91,
                "onAcPower": True,
            },
        ),
    )
    router.register_spoke(OsPlatform.WINDOWS, t)
    router.register_spoke(detect_host_platform(), t)

    import httpx

    def _ollama(req: httpx.Request) -> httpx.Response:
        msg = json.loads(req.content.decode("utf-8"))["messages"][-1]["content"].lower()
        if "restart" in msg:
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "system.power",
                                    "arguments": {"action": "restart"},
                                }
                            }
                        ],
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": "Battery is 91%.",
                    "tool_calls": [
                        {"function": {"name": "system.power", "arguments": {"action": "status"}}}
                    ],
                }
            },
        )

    ollama_client = httpx.AsyncClient(transport=httpx.MockTransport(_ollama))
    breaker = OfflineCircuitBreaker(
        settings=settings,
        llm_backend=OllamaLlmBackend(base_url="http://127.0.0.1:11434", http_client=ollama_client),
        tts_backend=PiperTtsBackend(synthesize_fn=lambda _t: b"\x01\x00" * 480),
    )
    orch = OmniOrchestrator(settings=settings, mcp_router=router, circuit_breaker=breaker)
    app = create_app(settings=settings, orchestrator=orch)

    with TestClient(app) as client:
        html_resp = client.get("/", headers={"Accept": "text/html"})
        assert html_resp.status_code == 200
        assert "/ws/ui" in html_resp.text
        assert "toggle-listen-btn" in html_resp.text
        assert "quick-command-input" in html_resp.text
        assert "tier2-banner" in html_resp.text
        assert "linear-gradient" not in html_resp.text.lower()
        assert "animate-pulse" not in html_resp.text.lower()
        assert "innerHTML" not in html_resp.text

        with client.websocket_connect("/ws/ui") as ws:
            snap = json.loads(ws.receive_text())
            assert snap["type"] == "state_snapshot"

            # Mode toggles work cleanly
            ws.send_text(
                json.dumps(
                    {"type": "set_audio_profile", "profile": "headphones_full_duplex"}
                )
            )
            ws.send_text(
                json.dumps({"type": "text_command", "text": "what's my battery status?"})
            )

            seen_types: list[str] = []
            for _ in range(10):
                ev = json.loads(ws.receive_text())
                seen_types.append(ev["type"])
                if ev["type"] == "transcript" and ev.get("role") == "assistant":
                    break
            assert "tool_event" in seen_types
            assert "transcript" in seen_types

            # Interactive Tier-2 challenge & Confirm click over /ws/ui
            ws.send_text(json.dumps({"type": "text_command", "text": "restart my computer"}))
            challenge_seen = False
            for _ in range(10):
                ev = json.loads(ws.receive_text())
                if ev["type"] == "tier2_challenge":
                    challenge_seen = True
                    assert "restart" in ev["summary"].lower()
                    break
            assert challenge_seen is True

            ws.send_text(json.dumps({"type": "tier2_response", "approved": True}))
            resolved_seen = False
            for _ in range(10):
                ev = json.loads(ws.receive_text())
                if ev["type"] == "tier2_resolved":
                    resolved_seen = True
                    assert ev["approved"] is True
                    break
            assert resolved_seen is True

    ollama_client_close = ollama_client.aclose()
    asyncio.run(ollama_client_close)


async def test_desktop_hotkey_manager_binds_and_degrades_gracefully() -> None:
    from audio_pipeline.hotkeys import DesktopHotkeyManager

    mute_hits = 0
    listen_hits = 0
    callbacks: dict[str, Any] = {}

    class _FakeBinder:
        def start(self, *, on_mute_toggle: Any, on_listen_toggle: Any) -> bool:
            callbacks["mute"] = on_mute_toggle
            callbacks["listen"] = on_listen_toggle
            return True

        def stop(self) -> None:
            callbacks.clear()

    async def _on_mute() -> None:
        nonlocal mute_hits
        mute_hits += 1

    async def _on_listen() -> None:
        nonlocal listen_hits
        listen_hits += 1

    mgr = DesktopHotkeyManager(
        on_mute_toggle=_on_mute,
        on_listen_toggle=_on_listen,
        binder=_FakeBinder(),
    )
    assert mgr.start(asyncio.get_running_loop()) is True
    callbacks["mute"]()
    callbacks["listen"]()
    await asyncio.sleep(0.02)
    assert mute_hits == 1
    assert listen_hits == 1
    mgr.stop()

    class _FailingBinder:
        def start(self, *, on_mute_toggle: Any, on_listen_toggle: Any) -> bool:
            raise OSError("Hotkey hook denied")

        def stop(self) -> None:
            return None

    mgr_fail = DesktopHotkeyManager(
        on_mute_toggle=_on_mute,
        on_listen_toggle=_on_listen,
        binder=_FailingBinder(),
    )
    assert mgr_fail.start(asyncio.get_running_loop()) is False
    mgr_fail.stop()
