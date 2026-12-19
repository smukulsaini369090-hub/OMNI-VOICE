"""Real-time Windows/desktop WASAPI/PortAudio duplex engine with resampling & AEC reference."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import inspect
import math
import threading
import time as _stdlib_time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Literal, TypeVar

import numpy as np
import structlog
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field, field_validator

from audio_pipeline.acoustic_frontend import (
    AcousticFrontend,
    AudioProfileName,
    normalize_audio_profile,
)
from audio_pipeline.device_topology import (
    AudioEndpointInfo,
    EndpointKind,
    TopologyEvent,
    TopologyMonitor,
    classify_endpoint,
    com_thread_scope,
    enumerate_active_endpoints,
)
from audio_pipeline.ring_buffer import RingBufferPCM
from audio_pipeline.wire_spec import (
    INPUT_FRAME_BYTES,
    INPUT_SAMPLE_RATE,
    OUTPUT_FRAME_BYTES,
    OUTPUT_SAMPLE_RATE,
    PORTAUDIO_LOCK,
    StatefulPolyphaseResampler,
    float32_to_pcm16,
    hostapi_priority,
    names_match_or_truncated,
    pcm16_to_float32,
    silence_frame,
    slice_pcm_frames,
    validate_output_pcm,
)

try:
    import sounddevice as _sd

    _SD_IMPORT_ERROR: str | None = None
except Exception as exc:
    _sd = None
    _SD_IMPORT_ERROR = str(exc)

sd: Any = _sd
_ORIG_SD: Any = _sd

_LOGGER = structlog.get_logger(__name__)
_T = TypeVar("_T")


class _DesktopTimeProxy:
    """Per-module time proxy so monkeypatching desktop_audio.time preserves asyncio loop time."""

    def __init__(self) -> None:
        self.monotonic: Callable[[], float] = _stdlib_time.monotonic
        self.time: Callable[[], float] = _stdlib_time.time
        self.sleep: Callable[[float], None] = _stdlib_time.sleep
        self.perf_counter: Callable[[], float] = _stdlib_time.perf_counter


time = _DesktopTimeProxy()

RateCheckerFn = Callable[..., Any]
StreamFactoryFn = Callable[..., Any]
InputFrameCallback = Callable[[bytes], Awaitable[Any] | Any]
PlaybackRefCallback = Callable[[bytes], Any]
RecoveryEventCallback = Callable[[str, bool], Awaitable[Any] | Any]
TelemetryCallback = Callable[[dict[str, Any]], Awaitable[Any] | Any]
StreamRestartedCallback = Callable[[str], Awaitable[Any] | Any]
TopologyEventCallback = Callable[[TopologyEvent], Awaitable[Any] | Any]


class DesktopAudioConfig(BaseModel):
    """Configuration for DesktopAudioEngine capture and playback streams."""

    model_config = ConfigDict(strict=True, extra="forbid")

    input_device: str | int | None = Field(default=None)
    output_device: str | int | None = Field(default=None)
    preferred_input_rate: int = Field(default=INPUT_SAMPLE_RATE, gt=0)
    preferred_output_rate: int = Field(default=OUTPUT_SAMPLE_RATE, gt=0)
    block_ms: int = Field(default=20, ge=10, le=50)
    max_queue_frames: int = Field(default=128, ge=16, le=2048)
    audio_profile: AudioProfileName = Field(default="headphones_full_duplex")
    stability_window_s: float = Field(default=5.0, gt=0.0, le=60.0, allow_inf_nan=False)
    backoff_delays_s: tuple[float, ...] = Field(
        default=(0.5, 1.5, 3.0, 6.0, 12.0),
        min_length=1,
    )
    failure_window_s: float = Field(default=15.0, gt=0.0, le=300.0, allow_inf_nan=False)
    fallback_failure_threshold: int = Field(default=3, ge=1, le=1000)
    mic_settling_ms: int = Field(default=400, ge=0, le=5000)
    auto_pin_speaker_on_default: bool = Field(default=True)
    topology_poll_interval_s: float = Field(default=0.4, ge=0.05, le=10.0, allow_inf_nan=False)
    topology_debounce_s: float = Field(default=1.2, ge=0.0, le=10.0, allow_inf_nan=False)
    bluetooth_protect_audio_quality: bool = Field(default=True)

    @field_validator("backoff_delays_s")
    @classmethod
    def _validate_backoff_delays(cls, value: tuple[float, ...]) -> tuple[float, ...]:
        if not value:
            raise ValueError("backoff_delays_s must contain at least one positive delay")
        for delay in value:
            if not math.isfinite(delay) or delay <= 0.0:
                raise ValueError(f"Each backoff delay must be finite and > 0, got {delay!r}")
        return value


def _entry_rank(dev: dict[str, Any], hostapis: list[Any]) -> int:
    idx = dev.get("hostapi")
    if isinstance(idx, int) and 0 <= idx < len(hostapis) and isinstance(hostapis[idx], dict):
        return hostapi_priority(str(hostapis[idx].get("name", "")))
    return 1 if hostapis else 2


def _entry_hostapi_name(dev: dict[str, Any], hostapis: list[Any]) -> str | None:
    idx = dev.get("hostapi")
    if isinstance(idx, int) and 0 <= idx < len(hostapis) and isinstance(hostapis[idx], dict):
        return str(hostapis[idx].get("name", ""))
    return None


def resolve_device_descriptor(
    device: str | int | None,
    *,
    kind: Literal["input", "output"],
    preferred_hostapi: str | None = None,
    excluded_hostapis: frozenset[str] | None = None,
) -> tuple[int | None, int | None, str | None, str | None]:
    """Resolve explicit/default device returning (index, sample_rate, canonical_name, hostapi)."""
    if sd is None:
        return None, None, None, None
    try:
        with PORTAUDIO_LOCK:
            devices = list(sd.query_devices())
            hostapis: list[Any] = []
            with contextlib.suppress(Exception):
                raw_apis = sd.query_hostapis()
                hostapis = list(raw_apis) if raw_apis is not None else []
            default_pair = getattr(getattr(sd, "default", None), "device", None)
            kind_dev: Any = None
            with contextlib.suppress(Exception):
                kind_dev = sd.query_devices(kind=kind)
    except Exception:
        return None, None, None, None

    channel_key = "max_input_channels" if kind == "input" else "max_output_channels"
    excluded = frozenset(ex.strip().lower() for ex in (excluded_hostapis or ()) if ex.strip())
    pref_api = preferred_hostapi.strip().lower() if preferred_hostapi else ""

    def _is_excluded(dev: dict[str, Any]) -> bool:
        if not excluded:
            return False
        api = (_entry_hostapi_name(dev, hostapis) or "").strip().lower()
        if not api:
            return False
        return any(ex == api or ex in api for ex in excluded)

    def _pref_rank(dev: dict[str, Any]) -> int:
        if not pref_api:
            return 0
        api = (_entry_hostapi_name(dev, hostapis) or "").strip().lower()
        return 0 if api and (pref_api == api or pref_api in api) else 1

    def _pack(idx: int, dev: dict[str, Any]) -> tuple[int, int, str, str | None]:
        sr = int(round(float(dev.get("default_samplerate", 48000.0))))
        return idx, sr, str(dev.get("name", "")), _entry_hostapi_name(dev, hostapis)

    def _prefer_higher_hostapi(
        base_idx: int, base_dev: dict[str, Any]
    ) -> tuple[int, int, str, str | None]:
        base_name = str(base_dev.get("name", ""))
        candidates: list[tuple[int, int, int, dict[str, Any]]] = []
        for cand_idx, cand in enumerate(devices):
            if not isinstance(cand, dict) or int(cand.get(channel_key, 0)) <= 0:
                continue
            if _is_excluded(cand):
                continue
            cand_name = str(cand.get("name", ""))
            if names_match_or_truncated(cand_name, base_name):
                candidates.append(
                    (_pref_rank(cand), _entry_rank(cand, hostapis), cand_idx, cand)
                )
        if candidates:
            candidates.sort(key=lambda item: (item[0], item[1], item[2]))
            return _pack(candidates[0][2], candidates[0][3])
        return _pack(base_idx, base_dev)

    if isinstance(device, int):
        if (
            0 <= device < len(devices)
            and isinstance(devices[device], dict)
            and int(devices[device].get(channel_key, 0)) > 0
        ):
            return _prefer_higher_hostapi(device, devices[device])
    elif isinstance(device, str) and device.strip():
        needle = device.strip().lower()
        scored: list[tuple[int, int, int, int, dict[str, Any]]] = []
        for idx, dev in enumerate(devices):
            if not isinstance(dev, dict) or int(dev.get(channel_key, 0)) <= 0:
                continue
            if _is_excluded(dev):
                continue
            dev_name = str(dev.get("name", "")).strip().lower()
            if names_match_or_truncated(dev_name, needle):
                scored.append((0, _pref_rank(dev), _entry_rank(dev, hostapis), idx, dev))
            elif needle in dev_name:
                scored.append((1, _pref_rank(dev), _entry_rank(dev, hostapis), idx, dev))
        if scored:
            scored.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
            _, _, _, idx, dev = scored[0]
            return _pack(idx, dev)

    slot = 0 if kind == "input" else 1
    if default_pair is not None:
        with contextlib.suppress(Exception):
            default_idx = int(default_pair[slot])
            if (
                0 <= default_idx < len(devices)
                and isinstance(devices[default_idx], dict)
                and int(devices[default_idx].get(channel_key, 0)) > 0
            ):
                resolved = _prefer_higher_hostapi(default_idx, devices[default_idx])
                if not excluded or (
                    resolved[3] and not any(ex in resolved[3].lower() for ex in excluded)
                ):
                    return resolved

    if isinstance(kind_dev, dict):
        idx_val = kind_dev.get("index")
        if (
            isinstance(idx_val, int)
            and 0 <= idx_val < len(devices)
            and isinstance(devices[idx_val], dict)
        ):
            resolved = _prefer_higher_hostapi(idx_val, devices[idx_val])
            if not excluded or (
                resolved[3] and not any(ex in resolved[3].lower() for ex in excluded)
            ):
                return resolved
        if not excluded or not _is_excluded(kind_dev):
            sr_val = int(round(float(kind_dev.get("default_samplerate", 48000.0))))
            return (
                (int(idx_val) if idx_val is not None else None),
                sr_val,
                str(kind_dev.get("name", "")) or None,
                _entry_hostapi_name(kind_dev, hostapis),
            )

    if excluded:
        alt: list[tuple[int, int, int, dict[str, Any]]] = []
        for idx, dev in enumerate(devices):
            if not isinstance(dev, dict) or int(dev.get(channel_key, 0)) <= 0:
                continue
            if _is_excluded(dev):
                continue
            alt.append((_pref_rank(dev), _entry_rank(dev, hostapis), idx, dev))
        if alt:
            alt.sort(key=lambda item: (item[0], item[1], item[2]))
            return _pack(alt[0][2], alt[0][3])

    return None, None, None, None


def resolve_device_index(
    device: str | int | None,
    *,
    kind: Literal["input", "output"],
) -> tuple[int | None, int | None]:
    """Resolve explicit name/index or system default device index + default sample rate."""
    idx, sr, _name, _api = resolve_device_descriptor(device, kind=kind)
    return idx, sr


def probe_openable_stream_settings(
    *,
    device: str | int | None,
    kind: Literal["input", "output"],
    preferred_rate: int,
    device_default_rate: int | None = None,
    check_input_fn: RateCheckerFn | None = None,
    check_output_fn: RateCheckerFn | None = None,
) -> tuple[int, int]:
    """Return first openable (sample_rate, channels) trying mono then stereo fallback."""
    candidates: list[int] = [preferred_rate]
    if device_default_rate and device_default_rate not in candidates:
        candidates.append(device_default_rate)
    for fallback in (48000, 44100, 16000, 24000):
        if fallback not in candidates:
            candidates.append(fallback)

    checker: RateCheckerFn | None = (
        (check_input_fn or getattr(sd, "check_input_settings", None))
        if kind == "input"
        else (check_output_fn or getattr(sd, "check_output_settings", None))
    )
    if checker is None:
        return (device_default_rate or preferred_rate), 1
    use_lock = (check_input_fn is None and kind == "input") or (
        check_output_fn is None and kind == "output"
    )
    last_exc: Exception | None = None

    for channels in (1, 2):
        for rate in candidates:
            try:
                if use_lock:
                    with PORTAUDIO_LOCK:
                        checker(device=device, channels=channels, samplerate=rate)
                else:
                    checker(device=device, channels=channels, samplerate=rate)
                return rate, channels
            except Exception as exc:
                last_exc = exc
                _LOGGER.debug(
                    "desktop_audio.rate_probe_skipped",
                    rate=rate,
                    channels=channels,
                    error=str(exc),
                )

    raise RuntimeError(
        f"No openable {kind} stream settings for device {device!r}: {last_exc}"
    ) from last_exc


def probe_openable_sample_rate(
    *,
    device: str | int | None,
    kind: Literal["input", "output"],
    preferred_rate: int,
    device_default_rate: int | None = None,
    check_input_fn: RateCheckerFn | None = None,
    check_output_fn: RateCheckerFn | None = None,
) -> int:
    """Return the first openable hardware sample rate to avoid PortAudio Invalid sample rate."""
    rate, _ch = probe_openable_stream_settings(
        device=device,
        kind=kind,
        preferred_rate=preferred_rate,
        device_default_rate=device_default_rate,
        check_input_fn=check_input_fn,
        check_output_fn=check_output_fn,
    )
    return rate


def _unavailable_stream_factory(**_kwargs: Any) -> Any:
    raise RuntimeError(_SD_IMPORT_ERROR or "PortAudio audio backend unavailable on this host")


class DesktopAudioEngine:
    """Full-duplex PortAudio/WASAPI capture & playback engine with live AEC reference tracking."""

    def __init__(
        self,
        *,
        ring_buffer: RingBufferPCM,
        on_capture_frame: InputFrameCallback,
        on_playback_ref: PlaybackRefCallback | None = None,
        on_rms: Callable[[float], Any] | None = None,
        on_recovery_event: RecoveryEventCallback | None = None,
        on_telemetry: TelemetryCallback | None = None,
        on_stream_restarted: StreamRestartedCallback | None = None,
        on_topology_event: TopologyEventCallback | None = None,
        topology_monitor: TopologyMonitor | None = None,
        acoustic_frontend: AcousticFrontend | None = None,
        config: DesktopAudioConfig | None = None,
        rate_checker_in: RateCheckerFn | None = None,
        rate_checker_out: RateCheckerFn | None = None,
        input_stream_factory: StreamFactoryFn | None = None,
        output_stream_factory: StreamFactoryFn | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._ring_buffer = ring_buffer
        self._on_capture_frame = on_capture_frame
        self._on_playback_ref = on_playback_ref
        self._on_rms = on_rms
        self._on_recovery_event = on_recovery_event
        self._on_telemetry = on_telemetry
        self._on_stream_restarted = on_stream_restarted
        self._on_topology_event = on_topology_event
        self._acoustic_frontend = acoustic_frontend
        if config is None:
            self._config = DesktopAudioConfig(
                audio_profile=(
                    acoustic_frontend.audio_profile
                    if acoustic_frontend is not None
                    else "headphones_full_duplex"
                )
            )
        else:
            self._config = config
            if (
                self._acoustic_frontend is not None
                and self._acoustic_frontend.audio_profile != self._config.audio_profile
            ):
                if "audio_profile" in self._config.model_fields_set:
                    self._acoustic_frontend.set_audio_profile(self._config.audio_profile)
                else:
                    self._config = self._config.model_copy(
                        update={"audio_profile": self._acoustic_frontend.audio_profile}
                    )
        self._rate_checker_in = rate_checker_in
        self._rate_checker_out = rate_checker_out
        self._input_factory = (
            input_stream_factory or getattr(sd, "InputStream", None) or _unavailable_stream_factory
        )
        self._output_factory = (
            output_stream_factory
            or getattr(sd, "OutputStream", None)
            or _unavailable_stream_factory
        )
        self._uses_real_portaudio = (
            sd is not None
            and input_stream_factory is None
            and output_stream_factory is None
            and self._input_factory is getattr(sd, "InputStream", None)
            and self._output_factory is getattr(sd, "OutputStream", None)
        )
        self._clock_override: Callable[[], float] | None = clock

        self._topology_monitor: TopologyMonitor | None = topology_monitor
        if self._topology_monitor is None and (
            on_topology_event is not None or self._uses_real_portaudio
        ):
            self._topology_monitor = TopologyMonitor(
                enumerate_inputs_fn=lambda: enumerate_active_endpoints(direction="input"),
                on_event=self._handle_topology_monitor_event,
                poll_interval_s=self._config.topology_poll_interval_s,
                debounce_s=self._config.topology_debounce_s,
                protect_audio_quality=self._config.bluetooth_protect_audio_quality,
            )
        elif self._topology_monitor is not None and on_topology_event is not None:
            self._topology_monitor.set_on_event(self._handle_topology_monitor_event)

        self._running = False
        self._want_running = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lifecycle_lock = asyncio.Lock()
        self._in_stream: Any | None = None
        self._out_stream: Any | None = None
        self._capture_rate: int = INPUT_SAMPLE_RATE
        self._playback_rate: int = OUTPUT_SAMPLE_RATE
        self._in_channels: int = 1
        self._out_channels: int = 1
        self._input_index: int | None = None
        self._output_index: int | None = None
        self._capture_queue: deque[bytes] = deque(maxlen=self._config.max_queue_frames)
        self._capture_lock = threading.Lock()
        self._capture_wakeup: asyncio.Event | None = None
        self._consumer_task: asyncio.Task[None] | None = None
        self._recovery_task: asyncio.Task[None] | None = None
        self._stability_task: asyncio.Task[None] | None = None
        self._stability_timer: asyncio.TimerHandle | None = None
        self._capture_remainder: bytes = b""
        self._last_error: str | None = None
        self._recovering = False
        self._closing_streams = False
        self._stream_generation: int = 0
        self._recovery_attempt: int = 0
        self._recovery_episode_active: bool = False
        self._episode_recovering_emitted: bool = False
        self._episode_restored_emitted: bool = False
        self._last_stream_started_at: float | None = None
        self._failure_timestamps: deque[float] = deque()
        self._active_input_hostapi: str | None = None
        self._active_output_hostapi: str | None = None
        self._current_input_device_name: str | None = (
            self._config.input_device
            if isinstance(self._config.input_device, str) and self._config.input_device.strip()
            else None
        )
        self._current_output_device_name: str | None = (
            self._config.output_device
            if isinstance(self._config.output_device, str) and self._config.output_device.strip()
            else None
        )
        self._pinned_output_device: str | None = self._current_output_device_name
        self._pinned_output_hostapi: str | None = None
        self._excluded_output_hostapis: set[str] = set()
        self._input_xrun_count: int = 0
        self._output_xrun_count: int = 0
        self._last_raw_capture_rms: float = 0.0
        self._last_dc_offset: float = 0.0
        self._silence_output_frame: bytes = silence_frame(OUTPUT_FRAME_BYTES)
        self._capture_resampler = StatefulPolyphaseResampler(
            INPUT_SAMPLE_RATE, INPUT_SAMPLE_RATE
        )
        self._playback_resampler = StatefulPolyphaseResampler(
            OUTPUT_SAMPLE_RATE, OUTPUT_SAMPLE_RATE
        )

    @property
    def running(self) -> bool:
        """Return True when desktop audio streams are open and running."""
        return self._running

    @property
    def capture_sample_rate(self) -> int:
        """Negotiated hardware sample rate for capture stream."""
        return self._capture_rate

    @property
    def playback_sample_rate(self) -> int:
        """Negotiated hardware sample rate for playback stream."""
        return self._playback_rate

    @property
    def input_xrun_count(self) -> int:
        """Count of PortAudio capture overflow/underflow xrun events."""
        return self._input_xrun_count

    @property
    def output_xrun_count(self) -> int:
        """Count of PortAudio playback overflow/underflow xrun events."""
        return self._output_xrun_count

    @property
    def last_error(self) -> str | None:
        """Return most recent hardware initialization error, if any."""
        return self._last_error

    @property
    def config(self) -> DesktopAudioConfig:
        """Return active DesktopAudioConfig."""
        return self._config

    @property
    def audio_profile(self) -> AudioProfileName:
        """Return active speaker/headphone duplex profile."""
        return self._config.audio_profile

    @property
    def recovery_attempt(self) -> int:
        """Return current consecutive recovery attempt counter in the active outage episode."""
        return self._recovery_attempt

    @property
    def recovery_episode_active(self) -> bool:
        """Return True until streams survive stability_window_s continuously after recovery."""
        return self._recovery_episode_active

    @property
    def current_input_device_name(self) -> str | None:
        """Return currently active canonical input device name."""
        return self._current_input_device_name

    @property
    def current_output_device_name(self) -> str | None:
        """Return pinned or currently active canonical output device name."""
        return self._pinned_output_device or self._current_output_device_name

    @property
    def current_output_hostapi(self) -> str | None:
        """Return active or pinned PortAudio output HostAPI name."""
        return self._pinned_output_hostapi or self._active_output_hostapi

    @property
    def active_endpoints(self) -> tuple[AudioEndpointInfo, ...]:
        """Return most recent endpoints observed by the attached TopologyMonitor."""
        if self._topology_monitor is not None:
            return self._topology_monitor.active_endpoints
        return ()

    @property
    def topology_monitor(self) -> TopologyMonitor | None:
        """Return attached TopologyMonitor instance, if any."""
        return self._topology_monitor

    def _clock(self) -> float:
        return self._clock_override() if self._clock_override is not None else time.monotonic()

    @property
    def clock(self) -> Callable[[], float]:
        """Return monotonic clock callable used for stability & failure window tracking."""
        return self._clock_override or time.monotonic

    def pin_output_device(
        self,
        device_name: str | None,
        *,
        hostapi: str | None = None,
    ) -> str | None:
        """Pin output device selection without restarting streams if already active."""
        cleaned = device_name.strip() if isinstance(device_name, str) else None
        if cleaned == "":
            cleaned = None
        self._pinned_output_device = cleaned
        self._pinned_output_hostapi = hostapi
        self._config = self._config.model_copy(update={"output_device": cleaned})
        return self._pinned_output_device

    @property
    def capture_telemetry(self) -> dict[str, Any]:
        """Return live capture RMS, DC offset, xrun counts, and attached frontend snapshot."""
        return {
            "audioProfile": self._config.audio_profile,
            "running": self._running,
            "rawCaptureRms": round(self._last_raw_capture_rms, 2),
            "dcOffset": round(self._last_dc_offset, 2),
            "captureSampleRate": self._capture_rate,
            "playbackSampleRate": self._playback_rate,
            "inputXruns": self._input_xrun_count,
            "outputXruns": self._output_xrun_count,
            "currentOutputDevice": self.current_output_device_name,
            "pinnedOutputDevice": self._pinned_output_device,
            "frontend": (
                self._acoustic_frontend.telemetry_snapshot()
                if self._acoustic_frontend is not None
                else None
            ),
        }

    def set_audio_profile(self, profile: str) -> AudioProfileName:
        """Update active audio profile and propagate to attached AcousticFrontend if present."""
        normalized = normalize_audio_profile(profile)
        self._config = self._config.model_copy(update={"audio_profile": normalized})
        if self._acoustic_frontend is not None:
            self._acoustic_frontend.set_audio_profile(normalized)
        return normalized

    def update_playback_reference(self, ref_pcm_24khz: bytes) -> None:
        """Forward a 24 kHz PCM playback reference chunk to the registered callback."""
        validate_output_pcm(ref_pcm_24khz, allow_empty=True)
        if ref_pcm_24khz and self._on_playback_ref is not None:
            self._on_playback_ref(ref_pcm_24khz)

    def halt_playback_immediate(self) -> int:
        """Flush buffered playback audio and reset resampler filter state immediately."""
        res = self._ring_buffer.flush()
        self._playback_resampler.reset()
        return res.flushed_bytes

    def _enqueue_captured_bytes(self, raw_pcm: bytes) -> None:
        if not raw_pcm or not self._running:
            return
        with self._capture_lock:
            self._capture_queue.append(raw_pcm)
        loop = self._loop
        ev = self._capture_wakeup
        if loop is not None and ev is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(ev.set)

    def _on_input_callback(
        self,
        indata: NDArray[np.int16],
        frames: int,
        _time_info: Any,
        status: Any,
    ) -> None:
        if status:
            if getattr(status, "input_overflow", False) or getattr(
                status, "input_underflow", False
            ):
                self._input_xrun_count += 1
            _LOGGER.debug("desktop_audio.input_status", status=str(status))
        if frames <= 0 or not self._running:
            return
        arr = np.asarray(indata)
        if arr.ndim > 1:
            if arr.shape[1] >= 2:
                mono = (
                    arr[:, 0].astype(np.int32) + arr[:, 1].astype(np.int32)
                ) // 2
                arr = mono.astype("<i2")
            else:
                arr = arr[:, 0]
        raw = np.asarray(arr, dtype="<i2").tobytes()
        self._enqueue_captured_bytes(raw)

    def _on_output_callback(
        self,
        outdata: NDArray[np.int16],
        frames: int,
        _time_info: Any,
        status: Any,
    ) -> None:
        if status:
            if getattr(status, "output_underflow", False) or getattr(
                status, "output_overflow", False
            ):
                self._output_xrun_count += 1
            _LOGGER.debug("desktop_audio.output_status", status=str(status))
        if frames <= 0:
            return
        avail = self._ring_buffer.available_bytes()
        if avail <= 0:
            outdata.fill(0)
            return

        need_24k_samples = max(1, int(round(frames * (OUTPUT_SAMPLE_RATE / self._playback_rate))))
        need_24k_bytes = need_24k_samples * 2
        chunk_24k = self._ring_buffer.read(min(avail, need_24k_bytes))
        if not chunk_24k:
            outdata.fill(0)
            return

        if len(chunk_24k) < need_24k_bytes:
            chunk_24k = chunk_24k + (b"\x00" * (need_24k_bytes - len(chunk_24k)))

        # Emit actual played 24 kHz 960-byte AEC reference frame
        if self._on_playback_ref is not None:
            ref = chunk_24k[:OUTPUT_FRAME_BYTES]
            if len(ref) < OUTPUT_FRAME_BYTES:
                ref = ref + self._silence_output_frame[len(ref) :]
            self._on_playback_ref(ref)

        samples_24k = pcm16_to_float32(chunk_24k)
        if self._playback_rate != OUTPUT_SAMPLE_RATE:
            samples_out = self._playback_resampler.process(samples_24k)
        else:
            samples_out = samples_24k

        clean_out = np.nan_to_num(
            samples_out, nan=0.0, posinf=32767.0, neginf=-32768.0
        )
        pcm_out = np.clip(np.rint(clean_out), -32768.0, 32767.0).astype(np.int16)
        copy_len = min(frames, pcm_out.size)
        outdata.fill(0)
        if copy_len > 0:
            if outdata.ndim > 1:
                outdata[:copy_len, :] = pcm_out[:copy_len, np.newaxis]
            else:
                outdata[:copy_len] = pcm_out[:copy_len]

    async def _capture_consumer_loop(self) -> None:
        ev = self._capture_wakeup
        if ev is None:
            return
        while self._running:
            await ev.wait()
            ev.clear()
            batch: list[bytes] = []
            with self._capture_lock:
                while self._capture_queue:
                    batch.append(self._capture_queue.popleft())
            if not batch:
                continue

            raw_chunk = b"".join(batch)
            if self._capture_rate != INPUT_SAMPLE_RATE:
                resampled = self._capture_resampler.process(pcm16_to_float32(raw_chunk))
                pcm_16k = float32_to_pcm16(resampled)
            else:
                pcm_16k = raw_chunk

            combined = self._capture_remainder + pcm_16k
            frames, self._capture_remainder = slice_pcm_frames(combined, INPUT_FRAME_BYTES)
            if frames:
                last_samples = pcm16_to_float32(frames[-1])
                if last_samples.size > 0:
                    self._last_dc_offset = float(np.mean(last_samples))
                    self._last_raw_capture_rms = math.sqrt(
                        float(np.mean(last_samples.astype(np.float64) ** 2))
                    )
                else:
                    self._last_dc_offset = 0.0
                    self._last_raw_capture_rms = 0.0
                if self._on_rms is not None:
                    self._on_rms(self._last_raw_capture_rms)
            for frame in frames:
                if not self._running:
                    break
                try:
                    maybe = self._on_capture_frame(frame)
                    if asyncio.iscoroutine(maybe) or hasattr(maybe, "__await__"):
                        await maybe
                except Exception as exc:
                    _LOGGER.warning("desktop_audio.capture_callback_failed", error=str(exc))
            if frames and self._running and self._on_telemetry is not None:
                try:
                    maybe_tel = self._on_telemetry(self.capture_telemetry)
                    if asyncio.iscoroutine(maybe_tel) or hasattr(maybe_tel, "__await__"):
                        await maybe_tel
                except Exception as exc:
                    _LOGGER.debug("desktop_audio.telemetry_cb_failed", error=str(exc))

    def _create_stream_with_finished_hook(
        self,
        factory: StreamFactoryFn,
        *,
        kind: str,
        generation: int,
        **kwargs: Any,
    ) -> Any:
        def _on_finished() -> None:
            self._handle_stream_finished(kind, generation)

        try:
            return factory(**kwargs, finished_callback=_on_finished)
        except TypeError:
            return factory(**kwargs)

    def _handle_stream_finished(self, kind: str, generation: int | None = None) -> None:
        if not self._want_running or self._closing_streams or self._recovering:
            return
        if generation is not None and generation != self._stream_generation:
            return
        self._last_error = f"{kind} audio stream disconnected; recovering devices"
        loop = self._loop
        if loop is not None and not loop.is_closed():
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is loop:
                self._schedule_recovery(f"{kind}_finished")
            else:
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(self._schedule_recovery, f"{kind}_finished")

    def _prune_failures(self, now: float | None = None) -> deque[float]:
        ref = self._clock() if now is None else now
        cutoff = ref - self._config.failure_window_s
        while self._failure_timestamps and self._failure_timestamps[0] < cutoff:
            self._failure_timestamps.popleft()
        return self._failure_timestamps

    def _record_failure(self, now: float | None = None) -> int:
        ref = self._clock() if now is None else now
        self._failure_timestamps.append(ref)
        return len(self._prune_failures(ref))

    def _cancel_stability_task(self) -> None:
        timer = self._stability_timer
        self._stability_timer = None
        if timer is not None:
            timer.cancel()
        task = self._stability_task
        self._stability_task = None
        if task is not None and not task.done():
            task.cancel()

    def _reset_recovery_episode_state(self) -> None:
        self._recovery_attempt = 0
        self._recovery_episode_active = False
        self._episode_recovering_emitted = False
        self._episode_restored_emitted = False
        self._failure_timestamps.clear()

    def _schedule_recovery(self, reason: str) -> None:
        if not self._want_running:
            return
        now = self._clock()
        if (
            self._recovery_episode_active
            and not self._recovering
            and self._last_stream_started_at is not None
            and (now - self._last_stream_started_at) >= self._config.stability_window_s
        ):
            self._reset_recovery_episode_state()
        self._cancel_stability_task()
        self._record_failure(now)
        self._recovery_episode_active = True
        if self._recovery_task is not None and not self._recovery_task.done():
            return
        self._recovery_task = asyncio.create_task(self._recover_streams_loop(reason))

    async def _emit_recovery_event(self, message: str, recovered: bool) -> None:
        cb = self._on_recovery_event
        if cb is None:
            return
        try:
            maybe = cb(message, recovered)
            if inspect.isawaitable(maybe):
                await maybe
        except Exception as exc:
            _LOGGER.debug("desktop_audio.recovery_cb_failed", error=str(exc))

    async def _emit_stream_restarted(self, reason: str) -> None:
        cb = self._on_stream_restarted
        if cb is None:
            return
        try:
            maybe = cb(reason)
            if inspect.isawaitable(maybe):
                await maybe
        except Exception as exc:
            _LOGGER.debug("desktop_audio.stream_restarted_cb_failed", error=str(exc))

    async def _handle_topology_monitor_event(self, event: TopologyEvent) -> None:
        cb = self._on_topology_event
        if cb is None:
            return
        try:
            maybe = cb(event)
            if inspect.isawaitable(maybe):
                await maybe
        except Exception as exc:
            _LOGGER.debug("desktop_audio.topology_cb_failed", error=str(exc))

    async def _offload(
        self,
        fn: Callable[..., _T],
        *args: Any,
        **kwargs: Any,
    ) -> _T:
        if self._uses_real_portaudio:
            def _run_with_com() -> _T:
                with com_thread_scope():
                    return fn(*args, **kwargs)

            return await asyncio.to_thread(_run_with_com)
        return fn(*args, **kwargs)

    def _on_stability_timer_fired(self) -> None:
        self._stability_timer = None
        if not self._running or not self._want_running or self._recovering:
            return
        if self._last_stream_started_at is not None:
            elapsed = self._clock() - self._last_stream_started_at
            if elapsed < self._config.stability_window_s:
                if (
                    self._clock_override is None
                    and time.monotonic is _stdlib_time.monotonic
                ):
                    loop = self._loop
                    if loop is not None and not loop.is_closed():
                        remaining = max(0.01, self._config.stability_window_s - elapsed)
                        self._stability_timer = loop.call_later(
                            remaining,
                            self._on_stability_timer_fired,
                        )
                return
        self._reset_recovery_episode_state()
        _LOGGER.info(
            "desktop_audio.stability_window_passed",
            stability_window_s=self._config.stability_window_s,
        )

    def _arm_stability_timer(self) -> None:
        self._cancel_stability_task()
        loop = self._loop
        if loop is None or loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop = asyncio.get_running_loop()
        if loop is not None and not loop.is_closed():
            self._stability_timer = loop.call_later(
                self._config.stability_window_s,
                self._on_stability_timer_fired,
            )

    async def _reinitialize_portaudio_if_real(self) -> None:
        if sd is None:
            return
        if not (self._uses_real_portaudio or sd is not _ORIG_SD):
            return
        term = getattr(sd, "_terminate", None)
        init = getattr(sd, "_initialize", None)
        if callable(term) and callable(init):
            def _reset() -> None:
                with PORTAUDIO_LOCK:
                    gc.collect(0)
                    with contextlib.suppress(Exception):
                        term()
                    with contextlib.suppress(Exception):
                        init()

            await self._offload(_reset)

    async def _select_verified_fallback_output(self) -> bool:
        """Select and pin a verified healthy alternate HostAPI or speaker after repeated drops."""
        if self._active_output_hostapi:
            self._excluded_output_hostapis.add(self._active_output_hostapi.strip().lower())

        if sd is None:
            return False

        def _query_candidates() -> list[tuple[int, int, int, int, str, str | None, int]]:
            with PORTAUDIO_LOCK:
                raw_devices = sd.query_devices()
                devices = list(raw_devices) if raw_devices is not None else []
                hostapis: list[Any] = []
                with contextlib.suppress(Exception):
                    raw_apis = sd.query_hostapis()
                    hostapis = list(raw_apis) if raw_apis is not None else []

            current_name = self._pinned_output_device or self._current_output_device_name
            if not current_name and isinstance(self._config.output_device, str):
                current_name = self._config.output_device
            pseudo_tokens = (
                "microsoft sound mapper",
                "primary sound",
                "stereo mix",
                "pc speaker",
            )
            builtin_tokens = (
                "realtek",
                "amd",
                "intel",
                "built-in",
                "internal",
                "macbook",
                "conexant",
                "synaptics",
                "senary",
                "high definition",
            )
            candidates: list[tuple[int, int, int, int, str, str | None, int]] = []
            for idx, dev in enumerate(devices):
                if not isinstance(dev, dict) or int(dev.get("max_output_channels", 0)) <= 0:
                    continue
                dev_name = str(dev.get("name", "")).strip()
                low = dev_name.lower()
                if not low or any(tok in low for tok in pseudo_tokens):
                    continue
                api_name = _entry_hostapi_name(dev, hostapis)
                api_low = (api_name or "").strip().lower()
                is_excluded_api = bool(
                    api_low
                    and any(ex == api_low or ex in api_low for ex in self._excluded_output_hostapis)
                )
                sr = int(round(float(dev.get("default_samplerate", 48000.0))))
                api_rank = hostapi_priority(api_name or "")
                matches_cur = bool(
                    current_name and names_match_or_truncated(dev_name, current_name)
                )
                ep_kind = classify_endpoint(dev_name, direction="output")
                if matches_cur and not is_excluded_api:
                    candidates.append((0, 0, api_rank, idx, dev_name, api_name, sr))
                elif ep_kind == EndpointKind.SPEAKER:
                    is_builtin = any(tok in low for tok in builtin_tokens)
                    tier = 1 if is_builtin else 2
                    if matches_cur and is_excluded_api:
                        continue
                    candidates.append(
                        (tier, 1 if is_excluded_api else 0, api_rank, idx, dev_name, api_name, sr)
                    )
            candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
            return candidates

        try:
            candidates = await self._offload(_query_candidates)
        except Exception as exc:
            _LOGGER.debug("desktop_audio.fallback_enum_failed", error=str(exc))
            return False

        for _tier, _excl_rank, _api_rank, idx, dev_name, api_name, sr in candidates:
            try:
                await self._offload(
                    probe_openable_stream_settings,
                    device=idx,
                    kind="output",
                    preferred_rate=self._config.preferred_output_rate,
                    device_default_rate=sr,
                    check_output_fn=self._rate_checker_out,
                )
                self._pinned_output_device = dev_name
                self._pinned_output_hostapi = api_name
                if api_name:
                    self._excluded_output_hostapis.discard(api_name.strip().lower())
                self._config = self._config.model_copy(update={"output_device": dev_name})
                self._failure_timestamps.clear()
                _LOGGER.warning(
                    "desktop_audio.fallback_output_pinned",
                    device=dev_name,
                    hostapi=api_name,
                    index=idx,
                )
                return True
            except Exception as exc:
                _LOGGER.debug(
                    "desktop_audio.fallback_probe_failed",
                    device=dev_name,
                    hostapi=api_name,
                    error=str(exc),
                )
        return False

    async def _recover_streams_loop(self, reason: str) -> None:
        current_task = asyncio.current_task()
        self._recovering = True
        try:
            delays = self._config.backoff_delays_s
            if not self._episode_recovering_emitted:
                self._episode_recovering_emitted = True
                await self._emit_recovery_event(
                    f"Audio device interrupted ({reason}); attempting auto-recovery...",
                    False,
                )
            while self._want_running:
                delay_idx = min(self._recovery_attempt, len(delays) - 1)
                delay = delays[delay_idx]
                self._recovery_attempt += 1
                attempt_num = self._recovery_attempt
                await asyncio.sleep(delay)
                if not self._want_running:
                    return
                async with self._lifecycle_lock:
                    if not self._want_running:
                        return
                    await self._close_streams_only(await_consumer=False)
                    await self._reinitialize_portaudio_if_real()
                    if len(self._prune_failures()) >= self._config.fallback_failure_threshold:
                        await self._select_verified_fallback_output()
                    try:
                        await self._open_streams(restart_reason="recovery")
                        self._last_error = None
                        self._arm_stability_timer()
                        _LOGGER.info(
                            "desktop_audio.recovered",
                            reason=reason,
                            attempt=attempt_num,
                        )
                        self._recovering = False
                        if self._recovery_task is current_task:
                            self._recovery_task = None
                        if not self._episode_restored_emitted:
                            self._episode_restored_emitted = True
                            await self._emit_recovery_event(
                                f"Audio devices restored automatically (attempt {attempt_num}).",
                                True,
                            )
                        return
                    except Exception as exc:
                        self._record_failure()
                        self._last_error = str(exc)
                        _LOGGER.warning(
                            "desktop_audio.recovery_retry_failed",
                            attempt=attempt_num,
                            error=str(exc),
                        )
        finally:
            if self._recovery_task is current_task:
                self._recovering = False

    async def _open_streams(
        self,
        *,
        restart_reason: Literal["start", "recovery", "reconfigure"] = "start",
    ) -> None:
        self._stream_generation += 1
        generation = self._stream_generation
        excluded = (
            frozenset(self._excluded_output_hostapis)
            if self._excluded_output_hostapis
            else None
        )
        target_output: str | int | None = (
            self._pinned_output_device
            if self._pinned_output_device is not None
            else self._config.output_device
        )

        in_idx, in_default_sr, in_canonical, in_api = await self._offload(
            resolve_device_descriptor,
            self._config.input_device,
            kind="input",
        )
        out_idx, out_default_sr, out_canonical, out_api = await self._offload(
            resolve_device_descriptor,
            target_output,
            kind="output",
            preferred_hostapi=self._pinned_output_hostapi,
            excluded_hostapis=excluded,
        )
        # Canonicalize explicit integer indices to stable device names across reconnections
        if isinstance(self._config.input_device, int) and in_canonical:
            self._config = self._config.model_copy(update={"input_device": in_canonical})
        if isinstance(self._config.output_device, int) and out_canonical:
            self._config = self._config.model_copy(update={"output_device": out_canonical})

        self._input_index = in_idx
        self._output_index = out_idx
        self._active_input_hostapi = in_api
        self._active_output_hostapi = out_api

        self._capture_rate, self._in_channels = await self._offload(
            probe_openable_stream_settings,
            device=in_idx,
            kind="input",
            preferred_rate=self._config.preferred_input_rate,
            device_default_rate=in_default_sr,
            check_input_fn=self._rate_checker_in,
        )
        self._playback_rate, self._out_channels = await self._offload(
            probe_openable_stream_settings,
            device=out_idx,
            kind="output",
            preferred_rate=self._config.preferred_output_rate,
            device_default_rate=out_default_sr,
            check_output_fn=self._rate_checker_out,
        )

        self._capture_resampler = StatefulPolyphaseResampler(
            self._capture_rate, INPUT_SAMPLE_RATE
        )
        self._playback_resampler = StatefulPolyphaseResampler(
            OUTPUT_SAMPLE_RATE, self._playback_rate
        )
        self._capture_remainder = b""
        with self._capture_lock:
            self._capture_queue.clear()
        if self._acoustic_frontend is not None:
            self._acoustic_frontend.reset()

        in_block = max(1, int(round(self._capture_rate * (self._config.block_ms / 1000.0))))
        out_block = max(1, int(round(self._playback_rate * (self._config.block_ms / 1000.0))))

        def _open_and_start() -> tuple[Any, Any]:
            in_stream: Any | None = None
            out_stream: Any | None = None
            with PORTAUDIO_LOCK:
                try:
                    in_stream = self._create_stream_with_finished_hook(
                        self._input_factory,
                        kind="input",
                        generation=generation,
                        device=in_idx,
                        samplerate=self._capture_rate,
                        blocksize=in_block,
                        channels=self._in_channels,
                        dtype="int16",
                        callback=self._on_input_callback,
                    )
                    out_stream = self._create_stream_with_finished_hook(
                        self._output_factory,
                        kind="output",
                        generation=generation,
                        device=out_idx,
                        samplerate=self._playback_rate,
                        blocksize=out_block,
                        channels=self._out_channels,
                        dtype="int16",
                        callback=self._on_output_callback,
                    )
                    in_stream.start()
                    out_stream.start()
                    return in_stream, out_stream
                except Exception:
                    for partial in (out_stream, in_stream):
                        if partial is not None:
                            with contextlib.suppress(Exception):
                                partial.stop()
                            with contextlib.suppress(Exception):
                                partial.close()
                    raise

        in_stream, out_stream = await self._offload(_open_and_start)
        self._in_stream = in_stream
        self._out_stream = out_stream
        self._running = True
        self._last_stream_started_at = self._clock()
        self._current_input_device_name = in_canonical or (
            self._config.input_device
            if isinstance(self._config.input_device, str) and self._config.input_device.strip()
            else None
        )
        self._current_output_device_name = out_canonical or (
            target_output if isinstance(target_output, str) else None
        )
        if (
            self._pinned_output_device is None
            and self._config.auto_pin_speaker_on_default
            and out_canonical
            and classify_endpoint(out_canonical, direction="output") == EndpointKind.SPEAKER
        ):
            self._pinned_output_device = out_canonical
            self._config = self._config.model_copy(update={"output_device": out_canonical})

        if self._consumer_task is None or self._consumer_task.done():
            self._consumer_task = asyncio.create_task(self._capture_consumer_loop())
        self._last_error = None
        _LOGGER.info(
            "desktop_audio.started",
            input_device=in_idx,
            output_device=out_idx,
            output_name=self._current_output_device_name,
            output_hostapi=out_api,
            capture_rate=self._capture_rate,
            playback_rate=self._playback_rate,
            in_channels=self._in_channels,
            out_channels=self._out_channels,
            restart_reason=restart_reason,
        )
        await self._emit_stream_restarted(restart_reason)

    async def start(self) -> None:
        """Negotiate WASAPI/PortAudio rates and start input & output audio streams."""
        async with self._lifecycle_lock:
            if self._running:
                return
            self._reset_recovery_episode_state()
            self._want_running = True
            self._loop = asyncio.get_running_loop()
            self._capture_wakeup = asyncio.Event()
            self._capture_remainder = b""
            with self._capture_lock:
                self._capture_queue.clear()

            try:
                await self._open_streams(restart_reason="start")
            except Exception as exc:
                self._want_running = False
                self._last_error = str(exc)
                _LOGGER.warning("desktop_audio.start_failed", error=str(exc))
                await self._close_streams_only()
                raise

            if self._topology_monitor is not None:
                await self._topology_monitor.start()

    async def _close_streams_only(self, *, await_consumer: bool = True) -> None:
        self._closing_streams = True
        self._stream_generation += 1
        try:
            self._running = False
            if self._capture_wakeup is not None:
                self._capture_wakeup.set()
            if self._consumer_task is not None:
                ctask = self._consumer_task
                self._consumer_task = None
                ctask.cancel()
                if await_consumer:
                    with contextlib.suppress(BaseException):
                        await ctask
                else:
                    ctask.add_done_callback(
                        lambda t: t.exception() if not t.cancelled() else None
                    )

            in_stream = self._in_stream
            out_stream = self._out_stream
            self._in_stream = None
            self._out_stream = None
            for stream in (in_stream, out_stream):
                if stream is not None:
                    with contextlib.suppress(Exception):
                        await self._offload(stream.stop)
                    with contextlib.suppress(Exception):
                        await self._offload(stream.close)
            del in_stream
            del out_stream
            gc.collect(0)
        finally:
            self._closing_streams = False

    async def stop(self) -> None:
        """Stop PortAudio streams cleanly and cancel capture, stability, and recovery tasks."""
        self._want_running = False
        self._cancel_stability_task()
        if self._topology_monitor is not None:
            await self._topology_monitor.stop()
        if self._recovery_task is not None:
            self._recovery_task.cancel()
            with contextlib.suppress(BaseException):
                await self._recovery_task
            self._recovery_task = None
        async with self._lifecycle_lock:
            await self._close_streams_only()
            self._recovering = False
            self._reset_recovery_episode_state()

    async def reconfigure_devices(
        self,
        *,
        input_device: str | int | None = None,
        output_device: str | int | None = None,
        probe_before_close: bool = True,
    ) -> None:
        """Restart desktop audio streams cleanly targeting updated input/output devices."""
        if probe_before_close and (
            self._uses_real_portaudio
            or self._rate_checker_in is not None
            or self._rate_checker_out is not None
        ):
            target_in = input_device if input_device is not None else self._config.input_device
            target_out = output_device if output_device is not None else self._config.output_device
            if self._uses_real_portaudio or self._rate_checker_in is not None:
                in_idx, in_default_sr = (
                    resolve_device_index(target_in, kind="input")
                    if self._uses_real_portaudio
                    else (target_in, INPUT_SAMPLE_RATE)
                )
                probe_openable_stream_settings(
                    device=in_idx,
                    kind="input",
                    preferred_rate=INPUT_SAMPLE_RATE,
                    device_default_rate=in_default_sr,
                    check_input_fn=self._rate_checker_in,
                )
            if self._uses_real_portaudio or self._rate_checker_out is not None:
                out_idx, out_default_sr = (
                    resolve_device_index(target_out, kind="output")
                    if self._uses_real_portaudio
                    else (target_out, OUTPUT_SAMPLE_RATE)
                )
                probe_openable_stream_settings(
                    device=out_idx,
                    kind="output",
                    preferred_rate=OUTPUT_SAMPLE_RATE,
                    device_default_rate=out_default_sr,
                    check_output_fn=self._rate_checker_out,
                )
        self._want_running = False
        self._cancel_stability_task()
        if self._recovery_task is not None:
            self._recovery_task.cancel()
            with contextlib.suppress(BaseException):
                await self._recovery_task
            self._recovery_task = None
        async with self._lifecycle_lock:
            await self._close_streams_only()
            self._recovering = False
            self._reset_recovery_episode_state()
            self._excluded_output_hostapis.clear()
            self._pinned_output_hostapi = None
            self._pinned_output_device = (
                output_device.strip()
                if isinstance(output_device, str) and output_device.strip()
                else None
            )
            self._config = self._config.model_copy(
                update={"input_device": input_device, "output_device": output_device}
            )
            self._want_running = True
            self._loop = asyncio.get_running_loop()
            self._capture_wakeup = asyncio.Event()
            self._capture_remainder = b""
            with self._capture_lock:
                self._capture_queue.clear()
            await self._open_streams(restart_reason="reconfigure")
            if self._topology_monitor is not None and not self._topology_monitor.running:
                await self._topology_monitor.start()
