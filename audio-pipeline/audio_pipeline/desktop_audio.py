"""Real-time Windows/desktop WASAPI/PortAudio duplex engine with resampling & AEC reference."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import math
import threading
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Literal

import numpy as np
import structlog
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

from audio_pipeline.acoustic_frontend import (
    AcousticFrontend,
    AudioProfileName,
    normalize_audio_profile,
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

_LOGGER = structlog.get_logger(__name__)

RateCheckerFn = Callable[..., Any]
StreamFactoryFn = Callable[..., Any]
InputFrameCallback = Callable[[bytes], Awaitable[Any] | Any]
PlaybackRefCallback = Callable[[bytes], Any]
RecoveryEventCallback = Callable[[str, bool], Awaitable[Any] | Any]
TelemetryCallback = Callable[[dict[str, Any]], Awaitable[Any] | Any]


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

    def _pack(idx: int, dev: dict[str, Any]) -> tuple[int, int, str, str | None]:
        sr = int(round(float(dev.get("default_samplerate", 48000.0))))
        return idx, sr, str(dev.get("name", "")), _entry_hostapi_name(dev, hostapis)

    def _prefer_higher_hostapi(
        base_idx: int, base_dev: dict[str, Any]
    ) -> tuple[int, int, str, str | None]:
        base_name = str(base_dev.get("name", ""))
        base_rank = _entry_rank(base_dev, hostapis)
        best: tuple[int, int, dict[str, Any]] = (base_rank, base_idx, base_dev)
        for cand_idx, cand in enumerate(devices):
            if not isinstance(cand, dict) or int(cand.get(channel_key, 0)) <= 0:
                continue
            cand_name = str(cand.get("name", ""))
            if names_match_or_truncated(cand_name, base_name):
                cand_rank = _entry_rank(cand, hostapis)
                if cand_rank < best[0]:
                    best = (cand_rank, cand_idx, cand)
        return _pack(best[1], best[2])

    if isinstance(device, int):
        if (
            0 <= device < len(devices)
            and isinstance(devices[device], dict)
            and int(devices[device].get(channel_key, 0)) > 0
        ):
            return _prefer_higher_hostapi(device, devices[device])
    elif isinstance(device, str) and device.strip():
        needle = device.strip().lower()
        scored: list[tuple[int, int, int, dict[str, Any]]] = []
        for idx, dev in enumerate(devices):
            if not isinstance(dev, dict) or int(dev.get(channel_key, 0)) <= 0:
                continue
            dev_name = str(dev.get("name", "")).strip().lower()
            if names_match_or_truncated(dev_name, needle):
                scored.append((0, _entry_rank(dev, hostapis), idx, dev))
            elif needle in dev_name:
                scored.append((1, _entry_rank(dev, hostapis), idx, dev))
        if scored:
            scored.sort(key=lambda item: (item[0], item[1], item[2]))
            _, _, idx, dev = scored[0]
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
                return _prefer_higher_hostapi(default_idx, devices[default_idx])

    if isinstance(kind_dev, dict):
        idx_val = kind_dev.get("index")
        if (
            isinstance(idx_val, int)
            and 0 <= idx_val < len(devices)
            and isinstance(devices[idx_val], dict)
        ):
            return _prefer_higher_hostapi(idx_val, devices[idx_val])
        sr_val = int(round(float(kind_dev.get("default_samplerate", 48000.0))))
        return (
            (int(idx_val) if idx_val is not None else None),
            sr_val,
            str(kind_dev.get("name", "")) or None,
            _entry_hostapi_name(kind_dev, hostapis),
        )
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
                _LOGGER.debug(
                    "desktop_audio.rate_probe_skipped",
                    rate=rate,
                    channels=channels,
                    error=str(exc),
                )

    return (device_default_rate or preferred_rate), 1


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
        acoustic_frontend: AcousticFrontend | None = None,
        config: DesktopAudioConfig | None = None,
        rate_checker_in: RateCheckerFn | None = None,
        rate_checker_out: RateCheckerFn | None = None,
        input_stream_factory: StreamFactoryFn | None = None,
        output_stream_factory: StreamFactoryFn | None = None,
    ) -> None:
        self._ring_buffer = ring_buffer
        self._on_capture_frame = on_capture_frame
        self._on_playback_ref = on_playback_ref
        self._on_rms = on_rms
        self._on_recovery_event = on_recovery_event
        self._on_telemetry = on_telemetry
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
        self._capture_remainder: bytes = b""
        self._last_error: str | None = None
        self._recovering = False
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
        **kwargs: Any,
    ) -> Any:
        def _on_finished() -> None:
            self._handle_stream_finished(kind)

        try:
            return factory(**kwargs, finished_callback=_on_finished)
        except TypeError:
            return factory(**kwargs)

    def _handle_stream_finished(self, kind: str) -> None:
        if not self._want_running or self._recovering:
            return
        self._last_error = f"{kind} audio stream disconnected; recovering devices"
        loop = self._loop
        if loop is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._schedule_recovery, f"{kind}_finished")

    def _schedule_recovery(self, reason: str) -> None:
        if not self._want_running:
            return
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

    async def _reinitialize_portaudio_if_real(self) -> None:
        if (
            sd is not None
            and self._input_factory is getattr(sd, "InputStream", None)
            and self._output_factory is getattr(sd, "OutputStream", None)
        ):
            term = getattr(sd, "_terminate", None)
            init = getattr(sd, "_initialize", None)
            if callable(term) and callable(init):
                def _reset() -> None:
                    with PORTAUDIO_LOCK:
                        with contextlib.suppress(Exception):
                            term()
                        with contextlib.suppress(Exception):
                            init()

                await asyncio.to_thread(_reset)

    async def _recover_streams_loop(self, reason: str) -> None:
        self._recovering = True
        try:
            base_delays = (0.5, 1.0, 2.0, 4.0, 5.0, 5.0, 8.0, 10.0)
            await self._emit_recovery_event(
                f"Audio device interrupted ({reason}); attempting auto-recovery...",
                False,
            )
            attempt = 0
            while self._want_running:
                delay = base_delays[attempt] if attempt < len(base_delays) else 10.0
                attempt += 1
                await asyncio.sleep(delay)
                if not self._want_running:
                    return
                async with self._lifecycle_lock:
                    if not self._want_running:
                        return
                    await self._close_streams_only()
                    await self._reinitialize_portaudio_if_real()
                    try:
                        await self._open_streams()
                        self._last_error = None
                        _LOGGER.info("desktop_audio.recovered", reason=reason, attempt=attempt)
                        await self._emit_recovery_event(
                            f"Audio devices restored automatically (attempt {attempt}).",
                            True,
                        )
                        return
                    except Exception as exc:
                        self._last_error = str(exc)
                        _LOGGER.warning(
                            "desktop_audio.recovery_retry_failed",
                            attempt=attempt,
                            error=str(exc),
                        )
        finally:
            self._recovering = False

    async def _open_streams(self) -> None:
        in_idx, in_default_sr, in_canonical, _in_api = await asyncio.to_thread(
            resolve_device_descriptor,
            self._config.input_device,
            kind="input",
        )
        out_idx, out_default_sr, out_canonical, _out_api = await asyncio.to_thread(
            resolve_device_descriptor,
            self._config.output_device,
            kind="output",
        )
        # Canonicalize explicit integer indices to stable device names across reconnections
        if isinstance(self._config.input_device, int) and in_canonical:
            self._config = self._config.model_copy(update={"input_device": in_canonical})
        if isinstance(self._config.output_device, int) and out_canonical:
            self._config = self._config.model_copy(update={"output_device": out_canonical})

        self._input_index = in_idx
        self._output_index = out_idx

        self._capture_rate, self._in_channels = await asyncio.to_thread(
            probe_openable_stream_settings,
            device=in_idx,
            kind="input",
            preferred_rate=self._config.preferred_input_rate,
            device_default_rate=in_default_sr,
            check_input_fn=self._rate_checker_in,
        )
        self._playback_rate, self._out_channels = await asyncio.to_thread(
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

        in_stream, out_stream = await asyncio.to_thread(_open_and_start)
        self._in_stream = in_stream
        self._out_stream = out_stream
        self._running = True
        if self._consumer_task is None or self._consumer_task.done():
            self._consumer_task = asyncio.create_task(self._capture_consumer_loop())
        self._last_error = None
        _LOGGER.info(
            "desktop_audio.started",
            input_device=in_idx,
            output_device=out_idx,
            capture_rate=self._capture_rate,
            playback_rate=self._playback_rate,
            in_channels=self._in_channels,
            out_channels=self._out_channels,
        )

    async def start(self) -> None:
        """Negotiate WASAPI/PortAudio rates and start input & output audio streams."""
        async with self._lifecycle_lock:
            if self._running:
                return
            self._want_running = True
            self._loop = asyncio.get_running_loop()
            self._capture_wakeup = asyncio.Event()
            self._capture_remainder = b""
            with self._capture_lock:
                self._capture_queue.clear()

            try:
                await self._open_streams()
            except Exception as exc:
                self._want_running = False
                self._last_error = str(exc)
                _LOGGER.warning("desktop_audio.start_failed", error=str(exc))
                await self._close_streams_only()
                raise

    async def _close_streams_only(self) -> None:
        self._running = False
        if self._capture_wakeup is not None:
            self._capture_wakeup.set()
        if self._consumer_task is not None:
            self._consumer_task.cancel()
            with contextlib.suppress(BaseException):
                await self._consumer_task
            self._consumer_task = None

        for stream_attr in ("_in_stream", "_out_stream"):
            stream = getattr(self, stream_attr, None)
            if stream is not None:
                setattr(self, stream_attr, None)
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(stream.stop)
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(stream.close)

    async def stop(self) -> None:
        """Stop PortAudio streams cleanly and cancel capture and recovery tasks."""
        self._want_running = False
        if self._recovery_task is not None:
            self._recovery_task.cancel()
            with contextlib.suppress(BaseException):
                await self._recovery_task
            self._recovery_task = None
        async with self._lifecycle_lock:
            await self._close_streams_only()

    async def reconfigure_devices(
        self,
        *,
        input_device: str | int | None = None,
        output_device: str | int | None = None,
    ) -> None:
        """Restart desktop audio streams cleanly targeting updated input/output devices."""
        await self.stop()
        async with self._lifecycle_lock:
            self._config = self._config.model_copy(
                update={"input_device": input_device, "output_device": output_device}
            )
            self._want_running = True
            self._loop = asyncio.get_running_loop()
            self._capture_wakeup = asyncio.Event()
            self._capture_remainder = b""
            with self._capture_lock:
                self._capture_queue.clear()
            await self._open_streams()
