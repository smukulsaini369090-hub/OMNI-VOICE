"""TDD suite for Workstreams 1 & 3: neural models, Piper resampling, and Hub MCP spoke wiring."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import pytest
from audio_pipeline import (
    INPUT_FRAME_BYTES,
    INPUT_SAMPLE_RATE,
    OUTPUT_FRAME_BYTES,
    OpenWakeWordOnnxBackend,
    SileroOnnxVadBackend,
    WakeWordConfig,
    WakeWordEngine,
    pcm16_rms,
    silence_frame,
)
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.offline_fallback import PiperTtsBackend
from shared_contracts import MCP_PROTOCOL_VERSION, OsPlatform

REPO_ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = REPO_ROOT / "models"


def _make_speech_like_pcm(num_samples: int = 320, freq_hz: float = 240.0) -> bytes:
    idx = np.arange(num_samples, dtype=np.float64)
    wave = (
        9000.0 * np.sin(2.0 * math.pi * freq_hz * idx / INPUT_SAMPLE_RATE)
        + 4000.0 * np.sin(2.0 * math.pi * (freq_hz * 2.0) * idx / INPUT_SAMPLE_RATE)
    )
    return np.clip(np.round(wave), -32768, 32767).astype("<i2").tobytes()


def test_silero_vad_onnx_real_model_scores_cleanly_without_fallback() -> None:
    silero_path = MODELS_DIR / "silero_vad.onnx"
    if not silero_path.is_file():
        pytest.skip("models/silero_vad.onnx not present")

    vad = SileroOnnxVadBackend(model_path=silero_path)
    assert vad.onnx_loaded is True
    assert vad.using_fallback is False
    assert vad.last_error is None

    silence_scores = [vad.score(silence_frame(INPUT_FRAME_BYTES)) for _ in range(10)]
    tone = _make_speech_like_pcm(320)
    tone_scores = [vad.score(tone) for _ in range(10)]

    assert vad.using_fallback is False
    assert max(silence_scores) < 0.25
    assert max(tone_scores) > max(silence_scores)


def test_openwakeword_onnx_loads_local_preprocessor_models() -> None:
    oww_dir = MODELS_DIR / "openwakeword"
    wake_model = oww_dir / "hey_jarvis_v0.1.onnx"
    if not wake_model.is_file():
        pytest.skip("models/openwakeword/hey_jarvis_v0.1.onnx not present")

    backend = OpenWakeWordOnnxBackend(model_paths=[wake_model])
    assert backend.available is True, (
        f"Expected local ONNX openWakeWord load, err={backend.last_error}"
    )
    assert backend.last_error is None

    engine = WakeWordEngine(
        config=WakeWordConfig(wake_phrases=("hey_jarvis_v0.1", "hey omni"), threshold=0.5),
        backend=backend,
    )
    for _ in range(8):
        det = engine.process_frame(silence_frame(INPUT_FRAME_BYTES))
        assert det.detected is False
        assert 0.0 <= det.confidence <= 1.0


async def test_piper_tts_reads_json_sample_rate_and_resamples_to_24khz() -> None:
    piper_model = MODELS_DIR / "en_US-lessac-medium.onnx"
    if not piper_model.is_file():
        pytest.skip("models/en_US-lessac-medium.onnx not present")

    backend = PiperTtsBackend(model_path=piper_model, enable_windows_sapi=False)
    assert backend.available is True
    assert backend.source_sample_rate == 22050

    pcm_24k = await backend.synthesize("System online.")
    assert len(pcm_24k) > OUTPUT_FRAME_BYTES * 5
    assert len(pcm_24k) % 2 == 0
    assert pcm16_rms(pcm_24k) > 50.0


async def test_create_app_auto_registers_host_os_spoke_and_executes_mcp_call(
    tmp_path: Path,
) -> None:
    token = "test-auto-spoke-bearer-token-2026"
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub_spoke.db",
        audit_log_path=tmp_path / "actions_spoke.jsonl",
        streamable_http_bearer_token=token,
        local_only_mode=True,
        auto_register_host_spoke=True,
    )
    app = create_app(settings=settings, probe_keys_on_start=False)
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    }

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8765",
        ) as client:
            health = await client.get("/health")
            assert health.status_code == 200
            body = health.json()
            assert body.get("registeredSpokes") == [OsPlatform.WINDOWS.value]

            init_resp = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert init_resp.status_code == 200
            sid = init_resp.headers["Mcp-Session-Id"]

            call_resp = await client.post(
                "/mcp",
                headers={**headers, "Mcp-Session-Id": sid},
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "system.power", "arguments": {"action": "status"}},
                },
            )
            assert call_resp.status_code == 200
            structured: dict[str, Any] = call_resp.json()["result"]["structuredContent"]
            assert structured["ok"] is True, json.dumps(structured)
            assert structured["platform"] == OsPlatform.WINDOWS.value
            assert structured["data"]["action"] == "status"
