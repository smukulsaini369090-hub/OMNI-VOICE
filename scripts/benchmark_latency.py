"""Async latency & SLA benchmark runner for OMNI-VOICE audio, security, MCP, and E2E hot path."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import math
import os
import statistics
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

import numpy as np
import structlog

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[1]


def _ensure_workspace_paths() -> None:
    """Add workspace member roots to sys.path when invoked directly via python."""
    member_dirs = (
        REPO_ROOT / "shared-contracts",
        REPO_ROOT / "security-policy",
        REPO_ROOT / "audio-pipeline",
        REPO_ROOT / "core-hub",
        REPO_ROOT / "workers",
        REPO_ROOT / "mcp-adapters" / "windows",
    )
    for member in member_dirs:
        resolved = str(member.resolve())
        if resolved not in sys.path:
            sys.path.insert(0, resolved)


_ensure_workspace_paths()

from audio_pipeline import (  # noqa: E402
    INPUT_FRAME_SAMPLES,
    OUTPUT_FRAME_BYTES,
    OUTPUT_SAMPLE_RATE,
    AcousticConfig,
    AcousticFrontend,
    BargeInFsm,
    DeviceProbeResult,
    EnergyFallbackVadBackend,
    EnergyFeatureWakeBackend,
    OpenWakeWordOnnxBackend,
    RingBufferPCM,
    SileroOnnxVadBackend,
    VadConfig,
    VadDetector,
    VoiceState,
    WakeWordConfig,
    WakeWordEngine,
)
from core_hub.config import HubSettings  # noqa: E402
from core_hub.live_client import LiveAsyncSessionProtocol, LiveSessionClient  # noqa: E402
from core_hub.mcp_router import LocalInProcessTransport, McpRouter  # noqa: E402
from core_hub.memory_store import AsyncSQLiteMemoryStore  # noqa: E402
from core_hub.orchestrator import OmniOrchestrator  # noqa: E402
from core_hub.session_manager import SessionResilienceManager  # noqa: E402
from google.genai import types  # noqa: E402
from omni_mcp_windows.server import WindowsMcpServer  # noqa: E402
from omni_mcp_windows.system_control import WindowsSystemController  # noqa: E402
from security_policy import HashChainedAuditLogger, PolicyEngine, verify_chain  # noqa: E402
from shared_contracts import (  # noqa: E402
    MCP_PROTOCOL_VERSION,
    OsPlatform,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    ToolResultEnvelope,
)

# Baseline stage budgets from ARCHITECTURE.md Section 4.2 (milliseconds)
BASELINE_MIC_FRAME_CAPTURE_MS: Final[float] = 20.0
BASELINE_WSS_UPLINK_MS: Final[float] = 45.0
BASELINE_GEMINI_LIVE_TTFB_MS: Final[float] = 380.0
BASELINE_WSS_DOWNLINK_MS: Final[float] = 45.0
BASELINE_OUTPUT_PRE_ROLL_MS: Final[float] = 40.0
BASELINE_OUTPUT_DAC_HAL_MS: Final[float] = 18.0
E2E_SLA_MAX_MS: Final[float] = 800.0
E2E_TARGET_BASELINE_MS: Final[float] = 560.0


@dataclass(frozen=True, slots=True)
class BenchmarkStageReport:
    """Percentile latency metrics and SLA pass/fail outcome for a benchmarked stage."""

    stage: str
    iterations: int
    budget_ms: float
    sla_gate: str
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    passed: bool
    notes: str = ""


class _BenchmarkLiveSession:
    """In-memory LiveAsyncSessionProtocol implementation for hot-path async timing."""

    def __init__(self) -> None:
        self.audio_frames_sent = 0
        self.context_updates_sent = 0
        self.tool_responses_sent = 0
        self.barge_in_signals = 0
        self.closed = False

    async def send_context_update(
        self,
        *,
        system_instruction: Any = None,
        tools: Any = None,
    ) -> None:
        self.context_updates_sent += 1

    async def send_tool_response(self, *, function_responses: Any) -> None:
        self.tool_responses_sent += 1

    async def send_realtime_input(
        self,
        *,
        audio: Any = None,
        video: Any = None,
        text: Any = None,
        activity_start: Any = None,
        activity_end: Any = None,
        audio_stream_end: Any = None,
    ) -> None:
        if audio is not None:
            self.audio_frames_sent += 1
        if activity_start is not None:
            self.barge_in_signals += 1

    async def send_client_content(self, *, turns: Any = None, turn_complete: bool = True) -> None:
        self.context_updates_sent += 1

    async def receive(self) -> AsyncIterator[types.LiveServerMessage]:
        if self.closed:
            return
        for _ in ():
            yield types.LiveServerMessage()

    async def close(self) -> None:
        self.closed = True


def _make_pcm16_frame(freq_hz: float = 440.0, amplitude: int = 8500) -> bytes:
    idx = np.arange(INPUT_FRAME_SAMPLES, dtype=np.float64)
    samples = np.round(amplitude * np.sin(2.0 * math.pi * freq_hz * idx / 16000.0))
    return np.clip(samples, -32768, 32767).astype("<i2").tobytes()


def _summarize_stage(
    *,
    stage: str,
    samples_ms: list[float],
    budget_ms: float,
    sla_gate: str = "p99",
    notes: str = "",
) -> BenchmarkStageReport:
    if not samples_ms:
        raise ValueError(f"No samples recorded for benchmark stage {stage!r}")

    arr = np.array(samples_ms, dtype=np.float64)
    min_ms = float(np.min(arr))
    mean_ms = float(statistics.fmean(samples_ms))
    p50_ms = float(np.percentile(arr, 50))
    p95_ms = float(np.percentile(arr, 95))
    p99_ms = float(np.percentile(arr, 99))
    max_ms = float(np.max(arr))

    gate_map = {
        "p50": p50_ms,
        "p95": p95_ms,
        "p99": p99_ms,
        "max": max_ms,
        "mean": mean_ms,
    }
    if sla_gate not in gate_map:
        raise ValueError(f"Unsupported sla_gate {sla_gate!r}")
    passed = gate_map[sla_gate] < budget_ms

    return BenchmarkStageReport(
        stage=stage,
        iterations=len(samples_ms),
        budget_ms=round(budget_ms, 3),
        sla_gate=sla_gate,
        min_ms=round(min_ms, 4),
        mean_ms=round(mean_ms, 4),
        p50_ms=round(p50_ms, 4),
        p95_ms=round(p95_ms, 4),
        p99_ms=round(p99_ms, 4),
        max_ms=round(max_ms, 4),
        passed=passed,
        notes=notes,
    )


def _measure_sync_stage(
    *,
    stage: str,
    iterations: int,
    warmup: int,
    budget_ms: float,
    sla_gate: str,
    fn: Callable[[], object],
    notes: str = "",
) -> BenchmarkStageReport:
    for _ in range(warmup):
        fn()
    samples: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return _summarize_stage(
        stage=stage,
        samples_ms=samples,
        budget_ms=budget_ms,
        sla_gate=sla_gate,
        notes=notes,
    )


def _subprocess_env() -> dict[str, str]:
    entries = [
        str((REPO_ROOT / "shared-contracts").resolve()),
        str((REPO_ROOT / "security-policy").resolve()),
        str((REPO_ROOT / "workers").resolve()),
        str((REPO_ROOT / "mcp-adapters" / "windows").resolve()),
    ]
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        entries.append(existing)
    return {**os.environ, "PYTHONPATH": os.pathsep.join(entries)}


async def _benchmark_windows_mcp_stdio(iterations: int) -> BenchmarkStageReport:
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "omni_mcp_windows.server",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(REPO_ROOT),
        env=_subprocess_env(),
    )
    if proc.stdin is None or proc.stdout is None:
        raise RuntimeError("Windows MCP stdio pipes unavailable")

    async def _rpc(
        req_id: int, method: str, params: dict[str, Any]
    ) -> tuple[dict[str, Any], float]:
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        t0 = time.perf_counter()
        proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))  # type: ignore[union-attr]
        await proc.stdin.drain()  # type: ignore[union-attr]
        line = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)  # type: ignore[union-attr]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not line:
            raise RuntimeError("Windows MCP stdio child exited unexpectedly")
        parsed: dict[str, Any] = json.loads(line.decode("utf-8"))
        return parsed, elapsed_ms

    try:
        init_resp, _ = await _rpc(
            1,
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "omni-benchmark", "version": "1.0"},
            },
        )
        if "result" not in init_resp:
            raise RuntimeError(f"Windows MCP stdio initialize failed: {init_resp}")

        tool_name = "system.volume_brightness"
        tool_args: dict[str, Any] = {"target": "volume", "mode": "get"}
        probe_resp, _ = await _rpc(2, "tools/call", {"name": tool_name, "arguments": tool_args})
        probe_sc = probe_resp.get("result", {}).get("structuredContent", {})
        if probe_resp.get("result", {}).get("isError"):
            tool_name = "system.power"
            tool_args = {"action": "status"}
            probe_resp, _ = await _rpc(
                3, "tools/call", {"name": tool_name, "arguments": tool_args}
            )
            probe_sc = probe_resp.get("result", {}).get("structuredContent", {})
            if probe_resp.get("result", {}).get("isError"):
                raise RuntimeError(f"Windows MCP stdio probe failed: {probe_sc}")

        # Warm-up calls before measuring steady-state IPC latency.
        for idx in range(5):
            await _rpc(10 + idx, "tools/call", {"name": tool_name, "arguments": tool_args})

        samples: list[float] = []
        for idx in range(iterations):
            resp, dt_ms = await _rpc(
                100 + idx,
                "tools/call",
                {"name": tool_name, "arguments": tool_args},
            )
            if resp.get("result", {}).get("isError"):
                raise RuntimeError(f"Windows MCP stdio tool call failed: {resp}")
            samples.append(dt_ms)

        return _summarize_stage(
            stage="windows_mcp_stdio_roundtrip",
            samples_ms=samples,
            budget_ms=150.0,
            sla_gate="p95",
            notes=f"Persistent child stdio JSON-RPC 2.0 round-trip calling {tool_name}",
        )
    finally:
        if proc.stdin is not None and not proc.stdin.is_closing():
            proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except TimeoutError:
            proc.kill()
            await proc.wait()


async def _benchmark_in_process_mcp_dispatch(
    *,
    iterations: int,
    tmp_dir: Path,
) -> tuple[BenchmarkStageReport, BenchmarkStageReport]:
    vol_state = {"volume": 45, "muted": False, "brightness": 70}
    media_calls = 0

    def fake_media(command: str, _target: str | None) -> tuple[bool, str | None]:
        nonlocal media_calls
        media_calls += 1
        return True, f"Track ({command})"

    def fake_vol_get() -> tuple[int, bool]:
        return int(vol_state["volume"]), bool(vol_state["muted"])

    def fake_vol_set(percent: int | None, muted: bool | None) -> tuple[int, bool]:
        if percent is not None:
            vol_state["volume"] = max(0, min(100, percent))
        if muted is not None:
            vol_state["muted"] = muted
        return int(vol_state["volume"]), bool(vol_state["muted"])

    def fake_bright_get(_display: int) -> int:
        return int(vol_state["brightness"])

    def fake_bright_set(percent: int, _display: int) -> int:
        vol_state["brightness"] = max(0, min(100, percent))
        return int(vol_state["brightness"])

    sys_ctrl = WindowsSystemController(
        media_handler=fake_media,
        volume_getter=fake_vol_get,
        volume_setter=fake_vol_set,
        brightness_getter=fake_bright_get,
        brightness_setter=fake_bright_set,
    )
    server = WindowsMcpServer(system_controller=sys_ctrl)

    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)
    transport.register_tool(
        "system.volume_brightness",
        lambda a: server.call_tool("system.volume_brightness", a),
    )
    transport.register_tool("system.media", lambda a: server.call_tool("system.media", a))

    router = McpRouter()
    router.register_spoke(OsPlatform.WINDOWS, transport)

    audit_logger = HashChainedAuditLogger(tmp_dir / "mcp_dispatch_actions.jsonl")
    policy = PolicyEngine(audit_logger=audit_logger)

    async def _dispatch_once(tool_name: str, args: dict[str, Any], idx: int) -> ToolResultEnvelope:
        decision = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name=tool_name,
                args=args,
                platform=OsPlatform.WINDOWS,
                session_id="bench_sess",
                actor="gemini-3.8-live",
                foreground_process="notepad.exe",
                foreground_window_title="notes.txt - Notepad",
            )
        )
        if not decision.allowed:
            raise RuntimeError(
                f"Policy denied Tier-1 benchmark call {tool_name}: {decision.reason}"
            )
        env = await router.dispatch(
            call_id=f"bench_{tool_name}_{idx}",
            platform=OsPlatform.WINDOWS,
            tool_name=tool_name,
            arguments=args,
            scheduling=SchedulingPolicy.SILENT,
        )
        if not env.ok:
            raise RuntimeError(f"Dispatch failed for {tool_name}: {env.error}")
        return env

    try:
        for i in range(15):
            await _dispatch_once(
                "system.volume_brightness",
                {"target": "volume", "mode": "set", "value": 50},
                i,
            )
            await _dispatch_once("system.media", {"command": "toggle"}, i)

        vol_samples: list[float] = []
        media_samples: list[float] = []
        for i in range(iterations):
            t0 = time.perf_counter()
            await _dispatch_once(
                "system.volume_brightness",
                {"target": "volume", "mode": "set", "value": (i % 100)},
                100 + i,
            )
            vol_samples.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            await _dispatch_once("system.media", {"command": "next"}, 1000 + i)
            media_samples.append((time.perf_counter() - t1) * 1000.0)

        if not verify_chain(audit_logger.path):
            raise RuntimeError("Audit hash chain verification failed during benchmark")

        return (
            _summarize_stage(
                stage="inprocess_mcp_system_volume_brightness",
                samples_ms=vol_samples,
                budget_ms=150.0,
                sla_gate="p99",
                notes="PolicyEngine + HashChainedAuditLogger + McpRouter + WindowsMcpServer",
            ),
            _summarize_stage(
                stage="inprocess_mcp_system_media",
                samples_ms=media_samples,
                budget_ms=150.0,
                sla_gate="p99",
                notes=(
                    "PolicyEngine + HashChainedAuditLogger + McpRouter + "
                    f"WindowsMcpServer ({media_calls} calls)"
                ),
            ),
        )
    finally:
        await router.close()


async def _benchmark_full_pipeline_hot_path(
    *,
    iterations: int,
    tmp_dir: Path,
    frame_640b: bytes,
    ref_24k: bytes,
) -> tuple[BenchmarkStageReport, dict[str, Any]]:
    settings = HubSettings(
        sqlite_db_path=tmp_dir / "bench_hub.db",
        audit_log_path=tmp_dir / "bench_hub_actions.jsonl",
        local_only_mode=False,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    mgr = SessionResilienceManager(settings, memory_store=store)
    session = _BenchmarkLiveSession()

    @contextlib.asynccontextmanager
    async def _connector(
        _model: str, _cfg: types.LiveConnectConfig
    ) -> AsyncIterator[LiveAsyncSessionProtocol]:
        yield session

    live_client = LiveSessionClient(settings, session_manager=mgr, connector_factory=_connector)
    ring_buffer = RingBufferPCM(capacity_bytes=OUTPUT_SAMPLE_RATE * 2 * 2)
    fsm = BargeInFsm(followup_window_s=10.0, ring_buffer=ring_buffer)
    vad = VadDetector(config=VadConfig(threshold=0.5), backend=EnergyFallbackVadBackend())
    wake = WakeWordEngine(config=WakeWordConfig(), backend=EnergyFeatureWakeBackend())
    frontend = AcousticFrontend(
        config=AcousticConfig(enable_aec=True, enable_ns=True, enable_agc=True),
        device_probe=lambda: DeviceProbeResult(
            audio_available=True,
            input_devices=["BenchmarkMic"],
            output_devices=["BenchmarkSpeaker"],
            default_input="BenchmarkMic",
            default_output="BenchmarkSpeaker",
        ),
    )

    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)

    async def _fast_vol(_args: dict[str, Any]) -> ToolResultEnvelope:
        return ToolResultEnvelope(
            ok=True,
            tool_name="system.volume_brightness",
            platform=OsPlatform.WINDOWS,
            security_tier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.SILENT,
            latency_ms=0.2,
            quarantined=False,
            data={"volumePercent": 55, "muted": False, "brightnessPercent": 70},
        )

    transport.register_tool("system.volume_brightness", _fast_vol)
    router = McpRouter()
    router.register_spoke(OsPlatform.WINDOWS, transport)

    orchestrator = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        session_manager=mgr,
        live_client=live_client,
        mcp_router=router,
        policy_engine=PolicyEngine(audit_logger=HashChainedAuditLogger(settings.audit_log_path)),
        ring_buffer=ring_buffer,
        fsm=fsm,
        vad=vad,
        wake_word=wake,
        acoustic_frontend=frontend,
        session_id="bench_e2e",
    )

    await orchestrator.start(connect_live=False)
    await live_client.connect(session_id="bench_e2e")
    pcm_24k_chunk = b"\x10\x00" * (OUTPUT_FRAME_BYTES // 2)

    async def _run_local_turn() -> None:
        vad.reset()
        ring_buffer.flush()
        if fsm.state != VoiceState.IDLE_WAKEWORD:
            fsm.handle_sleep_phrase()
        fsm.transition(VoiceState.LISTENING, reason="bench_wake")

        await orchestrator.handle_user_audio_frame(frame_640b)
        live_msg = types.LiveServerMessage(
            server_content=types.LiveServerContent(
                model_turn=types.Content(
                    role="model",
                    parts=[
                        types.Part(
                            inline_data=types.Blob(
                                data=pcm_24k_chunk * 2,
                                mime_type="audio/pcm;rate=24000",
                            )
                        )
                    ],
                ),
                turn_complete=True,
            )
        )
        await orchestrator.handle_live_message(live_msg)
        env = await orchestrator.evaluate_and_dispatch(
            tool_name="system.volume_brightness",
            args={"target": "volume", "mode": "set", "value": 55},
            foreground_process="notepad.exe",
            foreground_window_title="notes.txt - Notepad",
        )
        if not env.ok:
            raise RuntimeError(f"E2E hot-path tool dispatch failed: {env.error}")
        _out = ring_buffer.read(OUTPUT_FRAME_BYTES)

    try:
        for _ in range(10):
            await _run_local_turn()

        local_samples_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            await _run_local_turn()
            local_samples_ms.append((time.perf_counter() - t0) * 1000.0)

        local_report = _summarize_stage(
            stage="orchestrator_local_hot_path",
            samples_ms=local_samples_ms,
            budget_ms=50.0,
            sla_gate="p99",
            notes=(
                "Measured async local hot path: frame ingest -> Live uplink -> "
                "downlink ring -> Policy+MCP"
            ),
        )

        # Compose simulated full pipeline E2E turnaround combining measured local CPU/async
        # overhead with ARCHITECTURE.md Section 4.2 network/Gemini-3.8-Live/HAL baselines.
        simulated_cloud_and_hal_ms = (
            BASELINE_MIC_FRAME_CAPTURE_MS
            + BASELINE_WSS_UPLINK_MS
            + BASELINE_GEMINI_LIVE_TTFB_MS
            + BASELINE_WSS_DOWNLINK_MS
            + BASELINE_OUTPUT_PRE_ROLL_MS
            + BASELINE_OUTPUT_DAC_HAL_MS
        )
        e2e_samples_ms = [local_ms + simulated_cloud_and_hal_ms for local_ms in local_samples_ms]
        e2e_report = _summarize_stage(
            stage="simulated_full_e2e_active_turn",
            samples_ms=e2e_samples_ms,
            budget_ms=E2E_SLA_MAX_MS,
            sla_gate="p99",
            notes=(
                "Measured local hot-path + ARCHITECTURE.md 4.2 baseline "
                f"network/Gemini-3.8-Live/HAL ({simulated_cloud_and_hal_ms:.1f} ms); "
                f"target baseline <= {E2E_TARGET_BASELINE_MS:.1f} ms"
            ),
        )
        e2e_meta: dict[str, Any] = {
            "report": asdict(e2e_report),
            "targetBaselineMs": E2E_TARGET_BASELINE_MS,
            "slaMaxMs": E2E_SLA_MAX_MS,
            "withinTargetBaseline": e2e_report.p50_ms <= E2E_TARGET_BASELINE_MS,
            "withinSlaMax": e2e_report.p99_ms < E2E_SLA_MAX_MS,
            "stageBreakdownBaselineMs": {
                "micFrameCapture": BASELINE_MIC_FRAME_CAPTURE_MS,
                "measuredLocalOrchestratorP50": local_report.p50_ms,
                "wssUplinkTransit": BASELINE_WSS_UPLINK_MS,
                "gemini38LiveTtfb": BASELINE_GEMINI_LIVE_TTFB_MS,
                "wssDownlinkTransit": BASELINE_WSS_DOWNLINK_MS,
                "outputRingPreRoll": BASELINE_OUTPUT_PRE_ROLL_MS,
                "outputDacHal": BASELINE_OUTPUT_DAC_HAL_MS,
            },
        }
        return local_report, e2e_meta
    finally:
        await orchestrator.close()


async def run_benchmarks(*, iterations: int = 200, stdio_iterations: int = 40) -> dict[str, Any]:
    """Execute all OMNI-VOICE latency micro-benchmarks and verify every SLA budget."""
    frame_640b = _make_pcm16_frame(freq_hz=440.0, amplitude=8500)
    ref_24k = b"\x05\x00" * (OUTPUT_FRAME_BYTES // 2)
    payload_2s = b"\x11\x22" * OUTPUT_SAMPLE_RATE

    stages: list[BenchmarkStageReport] = []

    # 1. Wake-word detection (640B frame pass: OpenWakeWord ONNX if present, else energy fallback)
    oww_model = REPO_ROOT / "models" / "openwakeword" / "hey_jarvis_v0.1.onnx"
    oww_paths = [oww_model] if oww_model.is_file() else []
    wake_backend = OpenWakeWordOnnxBackend(
        model_paths=oww_paths,
        fallback_backend=EnergyFeatureWakeBackend(),
    )
    wake = WakeWordEngine(config=WakeWordConfig(), backend=wake_backend)
    stages.append(
        _measure_sync_stage(
            stage="wake_word_frame_640b",
            iterations=iterations,
            warmup=25,
            budget_ms=20.0,
            sla_gate="p99",
            fn=lambda: wake.process_frame(frame_640b),
            notes=(
                "80ms sliding window OpenWakeWordOnnxBackend (active ONNX model) on 640B frame"
                if wake_backend.available
                else "80ms sliding window EnergyFeatureWakeBackend fallback on 640B 16kHz PCM frame"
            ),
        )
    )

    # 2. Silero/Energy VAD + AcousticFrontend frame processing
    silero_model = REPO_ROOT / "models" / "silero_vad.onnx"
    silero_wrapper = SileroOnnxVadBackend(
        model_path=silero_model if silero_model.is_file() else None,
        fallback_backend=EnergyFallbackVadBackend(),
    )
    vad = VadDetector(config=VadConfig(), backend=silero_wrapper)
    frontend = AcousticFrontend(
        config=AcousticConfig(enable_aec=True, enable_ns=True, enable_agc=True),
        device_probe=lambda: DeviceProbeResult(
            audio_available=False, input_devices=[], output_devices=[]
        ),
    )

    def _run_stage2_frame() -> None:
        conditioned = frontend.process_frame(frame_640b, playback_ref=ref_24k)
        vad.process_frame(conditioned)

    stages.append(
        _measure_sync_stage(
            stage="acoustic_frontend_plus_vad_frame_640b",
            iterations=iterations,
            warmup=25,
            budget_ms=20.0,
            sla_gate="p99",
            fn=_run_stage2_frame,
            notes=(
                "AEC + NS + AGC + SileroOnnxVadBackend (silero_vad.onnx) on 640B frame"
                if silero_wrapper.onnx_loaded
                else "AEC + NS + AGC + EnergyFallbackVadBackend on 640B frame"
            ),
        )
    )

    # 3. RingBufferPCM write + barge-in flush (< 50 ms budget)
    ring = RingBufferPCM(capacity_bytes=OUTPUT_SAMPLE_RATE * 2 * 4)

    def _ring_write_and_flush() -> None:
        ring.write(payload_2s)
        res = ring.flush()
        if res.flushed_bytes != len(payload_2s):
            raise RuntimeError(f"Expected {len(payload_2s)} flushed bytes, got {res.flushed_bytes}")

    stages.append(
        _measure_sync_stage(
            stage="ring_buffer_write_and_flush_2s",
            iterations=iterations,
            warmup=20,
            budget_ms=50.0,
            sla_gate="max",
            fn=_ring_write_and_flush,
            notes="Write 96,000B (2s @ 24kHz) + atomic zero-fill flush()",
        )
    )

    # 4. BargeInFsm total playback halt (< 100 ms budget)
    halted_count = 0

    def _on_halt() -> None:
        nonlocal halted_count
        halted_count += 1

    fsm = BargeInFsm(followup_window_s=10.0, ring_buffer=ring, on_halt_playback=_on_halt)
    fsm_samples_ms: list[float] = []
    for _ in range(iterations):
        ring.write(payload_2s)
        fsm.transition(VoiceState.LISTENING, reason="bench")
        fsm.transition(VoiceState.STREAMING_AUDIO, reason="bench")
        fsm.transition(VoiceState.MODEL_SPEAKING, reason="bench")
        metrics = fsm.trigger_barge_in(reason="bench_barge_in")
        if not metrics.within_budget:
            raise RuntimeError(f"BargeInFsm exceeded SLA budget: {metrics}")
        fsm_samples_ms.append(metrics.total_halt_ms)
        fsm.transition(VoiceState.FOLLOWUP_WINDOW, reason="bench")
        fsm.handle_sleep_phrase()

    stages.append(
        _summarize_stage(
            stage="barge_in_fsm_total_halt",
            samples_ms=fsm_samples_ms,
            budget_ms=100.0,
            sla_gate="max",
            notes=f"Full trigger_barge_in() ring flush + DAC halt callback ({halted_count} halts)",
        )
    )

    with tempfile.TemporaryDirectory(prefix="omni_bench_") as td:
        tmp_dir = Path(td)

        # 5. PolicyEngine + HashChainedAuditLogger evaluation overhead
        audit_logger = HashChainedAuditLogger(tmp_dir / "policy_actions.jsonl")
        policy_engine = PolicyEngine(audit_logger=audit_logger)
        policy_req = PolicyEvaluationRequest(
            tool_name="system.volume_brightness",
            args={"target": "volume", "mode": "set", "value": 55},
            platform=OsPlatform.WINDOWS,
            session_id="bench_policy",
            actor="gemini-3.8-live",
            foreground_process="notepad.exe",
            foreground_window_title="notes.txt - Notepad",
        )
        stages.append(
            _measure_sync_stage(
                stage="policy_engine_plus_hash_audit",
                iterations=iterations,
                warmup=20,
                budget_ms=25.0,
                sla_gate="p99",
                fn=lambda: policy_engine.evaluate(policy_req),
                notes="Synchronous PolicyEngine.evaluate() + SHA-256 hash-chained JSONL append",
            )
        )
        if not verify_chain(audit_logger.path):
            raise RuntimeError("Audit log hash chain verification failed after policy benchmark")

        # 6. Local Windows MCP stdio & in-process dispatch (< 150 ms budget)
        vol_report, media_report = await _benchmark_in_process_mcp_dispatch(
            iterations=iterations,
            tmp_dir=tmp_dir,
        )
        stages.extend([vol_report, media_report])

        if sys.platform == "win32":
            stages.append(await _benchmark_windows_mcp_stdio(stdio_iterations))

        # 7. Simulated full pipeline hot path (< 800 ms E2E, <= 560 ms baseline)
        local_e2e_report, e2e_summary = await _benchmark_full_pipeline_hot_path(
            iterations=min(iterations, 100),
            tmp_dir=tmp_dir,
            frame_640b=frame_640b,
            ref_24k=ref_24k,
        )
        stages.append(local_e2e_report)

    e2e_passed = bool(e2e_summary["withinSlaMax"]) and bool(e2e_summary["withinTargetBaseline"])
    all_passed = all(s.passed for s in stages) and e2e_passed

    return {
        "passed": all_passed,
        "platform": sys.platform,
        "stages": [asdict(s) for s in stages],
        "e2ePipelineVerification": e2e_summary,
    }


def _configure_stderr_logging() -> None:
    """Keep stdout strictly reserved for the structured JSON benchmark report."""
    logging.basicConfig(format="%(message)s", stream=sys.stderr, level=logging.WARNING, force=True)
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=False,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint printing structured JSON latency report and asserting all SLAs."""
    _configure_stderr_logging()
    parser = argparse.ArgumentParser(description="OMNI-VOICE async latency & SLA benchmark.")
    parser.add_argument("--iterations", type=int, default=200, help="Micro-benchmark iterations.")
    parser.add_argument(
        "--stdio-iterations",
        type=int,
        default=40,
        help="Windows MCP stdio subprocess RPC iterations.",
    )
    args = parser.parse_args(argv)

    report = asyncio.run(
        run_benchmarks(iterations=args.iterations, stdio_iterations=args.stdio_iterations)
    )
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0 if bool(report["passed"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
