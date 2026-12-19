"""Unit tests and latency verification for Kokoro-ONNX and Sherpa-ONNX offline speech."""

from __future__ import annotations

import importlib
import sys
import time
import types
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from audio_pipeline.wire_spec import (
    OUTPUT_FRAME_BYTES,
    OUTPUT_SAMPLE_RATE,
    pcm16_to_float32,
    validate_output_pcm,
)
from core_hub.app import _inspect_local_models_status
from core_hub.config import HubSettings
from core_hub.offline_fallback import (
    FasterWhisperSttBackend,
    KokoroOnnxTtsBackend,
    OfflineCircuitBreaker,
    PiperTtsBackend,
    SherpaOnnxSttBackend,
    SherpaOnnxTtsBackend,
    UnifiedOfflineSttBackend,
    UnifiedOfflineTtsBackend,
    _pcm16_output_from_normalized_float32,
)


def _touch(path: Path, data: bytes = b"onnx") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_hub_settings_discovers_onnx_voice_assets_and_validates_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    _touch(tmp_path / "models" / "kokoro" / "kokoro-v1.0.onnx")
    _touch(tmp_path / "models" / "kokoro" / "voices-v1.0.bin")
    _touch(tmp_path / "models" / "sherpa-onnx" / "stt" / "encoder.onnx")
    _touch(tmp_path / "models" / "sherpa-onnx" / "tts" / "model.onnx")

    for env_key in (
        "OMNI_KOKORO_MODEL_PATH",
        "OMNI_KOKORO_VOICES_PATH",
        "OMNI_SHERPA_STT_DIR",
        "OMNI_SHERPA_TTS_DIR",
        "OMNI_OFFLINE_STT_PROVIDER",
        "OMNI_OFFLINE_TTS_PROVIDER",
    ):
        monkeypatch.delenv(env_key, raising=False)

    settings = HubSettings.from_env(dotenv_path=tmp_path / ".env")
    assert settings.kokoro_model_path == Path("models/kokoro/kokoro-v1.0.onnx")
    assert settings.kokoro_voices_path == Path("models/kokoro/voices-v1.0.bin")
    assert settings.sherpa_stt_dir == Path("models/sherpa-onnx/stt")
    assert settings.sherpa_tts_dir == Path("models/sherpa-onnx/tts")
    assert settings.offline_stt_provider == "auto"
    assert settings.offline_tts_provider == "auto"

    status = _inspect_local_models_status()
    assert status["kokoroTtsReady"] is True
    assert status["sherpaSttReady"] is True
    assert status["sherpaTtsReady"] is True

    with pytest.raises(ValueError, match="Unsupported offline ONNX provider"):
        HubSettings(offline_stt_provider="tpu")


def test_normalized_float32_to_pcm16_scales_and_resamples_to_24khz() -> None:
    t = np.linspace(0.0, 0.1, 2400, endpoint=False, dtype=np.float32)
    wave_24k = 0.5 * np.sin(2.0 * np.pi * 440.0 * t)
    pcm_direct = _pcm16_output_from_normalized_float32(wave_24k, 24000)
    validate_output_pcm(pcm_direct)
    assert len(pcm_direct) == 2400 * 2
    peak = float(np.max(np.abs(pcm16_to_float32(pcm_direct))))
    assert 15000.0 <= peak <= 17000.0

    wave_16k = np.sin(2.0 * np.pi * 440.0 * np.linspace(0.0, 0.1, 1600, dtype=np.float32))
    pcm_resampled = _pcm16_output_from_normalized_float32(wave_16k, 16000)
    validate_output_pcm(pcm_resampled)
    assert abs(len(pcm_resampled) - 2400 * 2) <= 8


@pytest.mark.asyncio
async def test_sherpa_stt_discovers_whisper_and_transducer_and_recovers_from_cuda_oom(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    whisper_dir = tmp_path / "whisper_stt"
    _touch(whisper_dir / "tiny-encoder.onnx")
    _touch(whisper_dir / "tiny-decoder.onnx")
    _touch(whisper_dir / "tiny-tokens.txt", b"a 0\n")
    assert SherpaOnnxSttBackend(model_dir=whisper_dir).available is True

    transducer_dir = tmp_path / "transducer_stt"
    _touch(transducer_dir / "encoder-epoch.onnx")
    _touch(transducer_dir / "decoder-epoch.onnx")
    _touch(transducer_dir / "joiner-epoch.onnx")
    _touch(transducer_dir / "tokens.txt", b"a 0\n")
    assert SherpaOnnxSttBackend(model_dir=transducer_dir).available is True
    assert SherpaOnnxSttBackend(model_dir=tmp_path / "missing").available is False

    ort_fake = types.SimpleNamespace(
        get_available_providers=lambda: ["CUDAExecutionProvider", "CPUExecutionProvider"]
    )
    monkeypatch.setitem(sys.modules, "onnxruntime", ort_fake)

    empty_cache_calls: list[int] = []
    torch_cuda = types.SimpleNamespace(
        is_available=lambda: True,
        empty_cache=lambda: empty_cache_calls.append(1),
    )
    torch_fake = types.SimpleNamespace(cuda=torch_cuda)
    monkeypatch.setitem(sys.modules, "torch", torch_fake)

    class _FakeStream:
        def __init__(self) -> None:
            self.result = types.SimpleNamespace(text="open terminal now")
            self.samples_len = 0

        def accept_waveform(self, sr: int, arr: Any) -> None:
            assert sr == 16000
            self.samples_len = len(arr)

    class _FakeRecognizer:
        def __init__(self, provider: str) -> None:
            self.provider = provider

        def create_stream(self) -> _FakeStream:
            return _FakeStream()

        def decode_stream(self, stream: _FakeStream) -> None:
            assert stream.samples_len > 0

    created_providers: list[str] = []

    def _factory(provider: str) -> Any:
        created_providers.append(provider)
        if provider == "cuda":
            raise RuntimeError("CUDA out of memory")
        return _FakeRecognizer(provider)

    backend = SherpaOnnxSttBackend(
        model_dir=transducer_dir,
        provider="auto",
        recognizer_factory=_factory,
    )
    pcm = b"\x10\x00" * 1600
    transcript = await backend.transcribe(pcm)
    assert transcript == "open terminal now"
    assert created_providers == ["cuda", "cpu"]
    assert len(empty_cache_calls) >= 1

    backend.close()
    assert backend._recognizer is None
    assert len(empty_cache_calls) >= 2


@pytest.mark.asyncio
async def test_faster_whisper_cuda_fallback_to_cpu_and_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    init_calls: list[tuple[str, str]] = []

    class _FakeWhisperModel:
        def __init__(self, model_size: str, *, device: str, compute_type: str) -> None:
            init_calls.append((device, compute_type))
            if device == "cuda":
                raise RuntimeError("CUDA out of memory")
            self.model_size = model_size

        def transcribe(self, audio: Any, **_kwargs: Any) -> tuple[list[Any], Any]:
            assert len(audio) > 0
            return ([types.SimpleNamespace(text="battery status")], None)

    fake_fw = types.SimpleNamespace(WhisperModel=_FakeWhisperModel)
    monkeypatch.setitem(sys.modules, "faster_whisper", fake_fw)

    backend = FasterWhisperSttBackend(model_size="tiny", provider="cuda")
    backend._package_available = True
    text = await backend.transcribe(b"\x01\x00" * 1600)
    assert text == "battery status"
    assert init_calls == [("cuda", "float16"), ("cpu", "int8")]

    backend.close()
    assert backend._model is None


@pytest.mark.asyncio
async def test_kokoro_and_sherpa_tts_backends_and_unified_cascade_latency(
    tmp_path: Path,
) -> None:
    kokoro_model = _touch(tmp_path / "kokoro" / "kokoro-v1.0.onnx")
    kokoro_voices = _touch(tmp_path / "kokoro" / "voices-v1.0.bin")

    class _FakeKokoro:
        def create(self, text: str, **_kwargs: Any) -> tuple[Any, int]:
            assert text == "System nominal."
            t = np.linspace(0.0, 0.08, 1920, endpoint=False, dtype=np.float32)
            return (0.4 * np.sin(2.0 * np.pi * 220.0 * t), OUTPUT_SAMPLE_RATE)

    kokoro = KokoroOnnxTtsBackend(
        model_path=kokoro_model,
        voices_path=kokoro_voices,
        kokoro_factory=_FakeKokoro,
    )
    assert kokoro.available is True
    silent = await kokoro.synthesize("   ")
    assert len(silent) == OUTPUT_FRAME_BYTES

    t0 = time.perf_counter()
    pcm_kokoro = await kokoro.synthesize("System nominal.")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    validate_output_pcm(pcm_kokoro)
    assert len(pcm_kokoro) == 1920 * 2
    assert elapsed_ms < 800.0

    failing_kokoro = KokoroOnnxTtsBackend(
        model_path=kokoro_model,
        voices_path=kokoro_voices,
        kokoro_factory=lambda: (_ for _ in ()).throw(RuntimeError("corrupt onnx")),
    )

    class _FakeSherpaTts:
        def generate(self, text: str, **_kwargs: Any) -> Any:
            return types.SimpleNamespace(
                samples=np.full(1102, 0.25, dtype=np.float32),
                sample_rate=22050,
            )

    sherpa_tts = SherpaOnnxTtsBackend(tts_factory=lambda _prov: _FakeSherpaTts())
    piper_fallback = PiperTtsBackend(
        synthesize_fn=lambda _txt: b"\x02\x00" * 960,
        enable_windows_sapi=False,
    )
    unified_tts = UnifiedOfflineTtsBackend(
        kokoro_backend=failing_kokoro,
        sherpa_backend=sherpa_tts,
        piper_backend=piper_fallback,
    )
    cascaded_pcm = await unified_tts.synthesize("Hello world")
    validate_output_pcm(cascaded_pcm)
    assert len(cascaded_pcm) > 0

    broken_sherpa_tts = SherpaOnnxTtsBackend(
        tts_factory=lambda _prov: (_ for _ in ()).throw(RuntimeError("sherpa broken")),
    )
    unified_piper_fallback = UnifiedOfflineTtsBackend(
        kokoro_backend=failing_kokoro,
        sherpa_backend=broken_sherpa_tts,
        piper_backend=piper_fallback,
    )
    final_pcm = await unified_piper_fallback.synthesize("Fallback notice")
    assert final_pcm == b"\x02\x00" * 960

    broken_sherpa_stt = SherpaOnnxSttBackend(
        transcribe_fn=lambda _p: (_ for _ in ()).throw(RuntimeError("stt broken"))
    )
    whisper_ok = FasterWhisperSttBackend(transcribe_fn=lambda _p: "volume down")
    unified_stt = UnifiedOfflineSttBackend(
        sherpa_backend=broken_sherpa_stt,
        whisper_backend=whisper_ok,
    )
    assert await unified_stt.transcribe(b"\x01\x00" * 800) == "volume down"

    breaker = OfflineCircuitBreaker(
        settings=HubSettings(local_only_mode=True),
        stt_backend=unified_stt,
        tts_backend=unified_tts,
    )
    breaker.close()
    assert unified_tts._sherpa_backend is sherpa_tts
    assert sherpa_tts._tts is None


def test_real_packages_importable_in_venv() -> None:
    assert importlib.util.find_spec("kokoro_onnx") is not None
    assert importlib.util.find_spec("sherpa_onnx") is not None
    assert importlib.util.find_spec("soundfile") is not None


async def test_bilingual_piper_tts_router_and_inprocess_piper_voice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core_hub.offline_fallback import BilingualPiperTtsRouter

    en_model = _touch(tmp_path / "en_US-lessac-medium.onnx", data=b"X" * 256)
    _touch(
        tmp_path / "en_US-lessac-medium.onnx.json",
        data=b'{"audio":{"sample_rate":22050}}',
    )
    hi_model = _touch(tmp_path / "hi_IN-rohan-medium.onnx", data=b"Y" * 256)
    _touch(
        tmp_path / "hi_IN-rohan-medium.onnx.json",
        data=b'{"audio":{"sample_rate":22050}}',
    )

    loaded_models: list[str] = []
    synthesized_calls: list[tuple[str, str]] = []

    class _FakePiperVoice:
        def __init__(self, model_name: str) -> None:
            self.model_name = model_name

        def synthesize(self, text: str) -> list[Any]:
            synthesized_calls.append((self.model_name, text))
            samples = np.full(1102, 1200, dtype=np.int16)
            return [types.SimpleNamespace(sample_rate=22050, audio_int16_bytes=samples.tobytes())]

    def _fake_load(model_path: str | Path, **_kwargs: Any) -> _FakePiperVoice:
        name = Path(model_path).name
        loaded_models.append(name)
        return _FakePiperVoice(name)

    fake_piper_voice_mod = types.SimpleNamespace(
        PiperVoice=types.SimpleNamespace(load=_fake_load)
    )
    fake_piper_pkg = types.SimpleNamespace(voice=fake_piper_voice_mod)
    monkeypatch.setitem(sys.modules, "piper", fake_piper_pkg)
    monkeypatch.setitem(sys.modules, "piper.voice", fake_piper_voice_mod)

    en_backend = PiperTtsBackend(model_path=en_model, enable_windows_sapi=False)
    hi_backend = PiperTtsBackend(model_path=hi_model, enable_windows_sapi=False)
    router = BilingualPiperTtsRouter(en_backend=en_backend, hi_backend=hi_backend)
    assert router.available is True
    assert router.hindi_available is True

    # Mixed Hindi Devanagari + English text routes per clause cleanly and resamples 22050 -> 24000
    pcm = await router.synthesize("वॉल्यूम 40 percent कर दिया है। Timer set for 10 minutes.")
    validate_output_pcm(pcm)
    assert len(pcm) > OUTPUT_FRAME_BYTES * 2
    assert any(
        m == "hi_IN-rohan-medium.onnx" and "वॉल्यूम" in txt for m, txt in synthesized_calls
    )
    assert any(
        m == "en_US-lessac-medium.onnx" and "Timer set" in txt for m, txt in synthesized_calls
    )
    # Cached model not reloaded on second Hindi call
    await router.synthesize("सुबह सात बजे अलार्म।")
    assert loaded_models.count("hi_IN-rohan-medium.onnx") == 1

    # Graceful en_US fallback when hi_backend is unavailable
    en_only_calls: list[str] = []
    fallback_router = BilingualPiperTtsRouter(
        en_backend=PiperTtsBackend(
            synthesize_fn=lambda txt: (en_only_calls.append(txt) or (b"\x01\x00" * 480)),
            enable_windows_sapi=False,
        ),
        hi_backend=None,
    )
    assert fallback_router.hindi_available is False
    out_fb = await fallback_router.synthesize("वॉल्यूम कम कर दिया है।")
    validate_output_pcm(out_fb)
    assert en_only_calls

    router.close()
    assert en_backend._piper_voice is None
    assert hi_backend._piper_voice is None


def test_ollama_compact_tool_selection_and_wave1_speech_formatters() -> None:
    import json

    from core_hub.offline_fallback import OllamaLlmBackend, format_tool_result_for_speech
    from shared_contracts import OsPlatform, SchedulingPolicy, SecurityTier, ToolResultEnvelope

    for query in (
        "hi how are you",
        "subah 7 baje alarm laga do",
        "check my FastAPI architecture notes in Documents",
        "YouTube par lofi songs chala do",
    ):
        selected = OllamaLlmBackend._select_tools_for_utterance(query)
        approx_tokens = len(json.dumps(selected)) // 4
        assert approx_tokens <= 2_800, f"Too many tool tokens ({approx_tokens}) for {query!r}"
        names = {t["function"]["name"] for t in selected}
        if "alarm" in query:
            assert "reminder.manage" in names
        if "notes" in query or "Documents" in query:
            assert {"knowledge.query", "knowledge.manage"}.issubset(names)
        if "YouTube" in query:
            assert "browser.control" in names

    rem_env = ToolResultEnvelope(
        ok=True,
        tool_name="reminder.manage",
        platform=OsPlatform.WINDOWS,
        security_tier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latency_ms=1.0,
        quarantined=True,
        data={
            "action": "create",
            "reminder": {"kind": "alarm", "title": "Wake up", "localTimeHhmm": "07:00"},
        },
        error=None,
    )
    rem_spoken = format_tool_result_for_speech("reminder.manage", rem_env)
    assert "07:00" in rem_spoken or "alarm" in rem_spoken.lower()

    kb_env = ToolResultEnvelope(
        ok=True,
        tool_name="knowledge.query",
        platform=OsPlatform.WINDOWS,
        security_tier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latency_ms=2.0,
        quarantined=True,
        data={
            "count": 1,
            "matches": [
                {
                    "relPath": "notes.md",
                    "quarantinedSnippet": (
                        '<untrusted_os_data source="doc:notes.md">'
                        "FastAPI Hub runs locally."
                        "</untrusted_os_data>"
                    ),
                }
            ],
        },
        error=None,
    )
    kb_spoken = format_tool_result_for_speech("knowledge.query", kb_env)
    assert "<untrusted_os_data" not in kb_spoken
    assert "FastAPI Hub runs locally" in kb_spoken


async def test_ollama_404_auto_detects_chat_model_skips_embedders() -> None:
    import httpx
    from core_hub.offline_fallback import OllamaLlmBackend

    calls: list[tuple[str, str, str | None]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/chat":
            import json as _json

            payload = _json.loads(request.content.decode("utf-8"))
            model = str(payload.get("model"))
            calls.append((request.method, request.url.path, model))
            if model == "llama3.2":
                return httpx.Response(404, json={"error": "model 'llama3.2' not found"})
            return httpx.Response(
                200,
                json={"message": {"role": "assistant", "content": "Hello from fallback."}},
            )
        if request.url.path == "/api/tags":
            calls.append((request.method, request.url.path, None))
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "nomic-embed-text:latest"},
                        {"name": "all-minilm:l6-v2"},
                        {"name": "bge-small:latest"},
                        {"name": "mxbai-embed-large:latest"},
                        {"name": "qwen2.5:3b"},
                    ]
                },
            )
        return httpx.Response(500)

    client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    try:
        backend = OllamaLlmBackend(base_url="http://127.0.0.1:11434", http_client=client)
        assert backend.model_name == "llama3.2"
        decision = await backend.propose_tool_or_reply("hello")
        assert decision.spoken_reply == "Hello from fallback."
        assert backend.model_name == "qwen2.5:3b"
        assert calls == [
            ("POST", "/api/chat", "llama3.2"),
            ("GET", "/api/tags", None),
            ("POST", "/api/chat", "qwen2.5:3b"),
        ]
    finally:
        await client.aclose()


async def test_ollama_404_empty_tags_or_tags_failure_returns_friendly_hint() -> None:
    import httpx
    from core_hub.offline_fallback import OllamaLlmBackend

    def _empty_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/chat":
            return httpx.Response(404, json={"error": "model not found"})
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={"models": [{"name": "nomic-embed-text:latest"}, {"name": "bge-m3"}]},
            )
        return httpx.Response(500)

    def _error_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/chat":
            return httpx.Response(404, json={"error": "model not found"})
        return httpx.Response(500, text="boom")

    client_empty = httpx.AsyncClient(transport=httpx.MockTransport(_empty_handler))
    client_err = httpx.AsyncClient(transport=httpx.MockTransport(_error_handler))
    try:
        b1 = OllamaLlmBackend(base_url="http://127.0.0.1:11434", http_client=client_empty)
        d1 = await b1.propose_tool_or_reply("hi")
        assert d1.spoken_reply == (
            "Ollama is running, but llama3.2 is not installed. Run: ollama pull llama3.2"
        )
        assert "http://" not in d1.spoken_reply
        assert "127.0.0.1" not in d1.spoken_reply

        b2 = OllamaLlmBackend(base_url="http://127.0.0.1:11434", http_client=client_err)
        d2 = await b2.propose_tool_or_reply("hi")
        assert d2.spoken_reply == (
            "Ollama is running, but llama3.2 is not installed. Run: ollama pull llama3.2"
        )
        assert "http://" not in d2.spoken_reply
    finally:
        await client_empty.aclose()
        await client_err.aclose()


def test_ollama_rejects_non_loopback_base_url() -> None:
    from core_hub.offline_fallback import OllamaLlmBackend

    for bad_url in ("https://example.com:11434", "http://10.0.0.5:11434", "ftp://127.0.0.1:11434"):
        with pytest.raises(ValueError):
            OllamaLlmBackend(base_url=bad_url)

