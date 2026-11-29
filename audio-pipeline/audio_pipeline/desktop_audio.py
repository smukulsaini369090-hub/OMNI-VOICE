"""Real-time Windows/desktop WASAPI/PortAudio duplex engine with resampling & AEC reference."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import threading
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Literal

import numpy as np
import sounddevice as sd
import structlog
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

from audio_pipeline.ring_buffer import RingBufferPCM
from audio_pipeline.wire_spec import (
    INPUT_FRAME_BYTES,
    INPUT_SAMPLE_RATE,
    OUTPUT_FRAME_BYTES,
    OUTPUT_SAMPLE_RATE,
    pcm16_rms,
    pcm16_to_float32,
    resample_float32,
    resample_pcm16,
    silence_frame,
    slice_pcm_frames,
)

_LOGGER = structlog.get_logger(__name__)

RateCheckerFn = Callable[..., Any]
StreamFactoryFn = Callable[..., Any]
InputFrameCallback = Callable[[bytes], Awaitable[Any] | Any]
PlaybackRefCallback = Callable[[bytes], Any]
RecoveryEventCallback = Callable[[str, bool], Awaitable[Any] | Any]


class DesktopAudioConfig(BaseModel):
    """Configuration for DesktopAudioEngine capture and playback streams."""

    model_config = ConfigDict(strict=True, extra="forbid")

    input_device: str | int | None = Field(default=None)
    output_device: str | int | None = Field(default=None)
    preferred_input_rate: int = Field(default=INPUT_SAMPLE_RATE, gt=0)
    preferred_output_rate: int = Field(default=OUTPUT_SAMPLE_RATE, gt=0)
    block_ms: int = Field(default=20, ge=10, le=50)
    max_queue_frames: int = Field(default=128, ge=16, le=2048)


def resolve_device_index(
    device: str | int | None,
    *,
    kind: Literal["input", "output"],
) -> tuple[int | None, int | None]:
    """Resolve explicit name/index or system default device index + default sample rate."""
    try:
        devices = list(sd.query_devices())
    except Exception:
        return None, None

    channel_key = "max_input_channels" if kind == "input" else "max_output_channels"

    if isinstance(device, int):
        if 0 <= device < len(devices) and int(devices[device].get(channel_key, 0)) > 0:
            sr = int(round(float(devices[device].get("default_samplerate", 48000.0))))
            return device, sr
    elif isinstance(device, str) and device.strip():
        needle = device.strip().lower()
        # Exact match first, then substring match matching preferred rate compatibility
        exact = [
            (idx, dev)
            for idx, dev in enumerate(devices)
            if int(dev.get(channel_key, 0)) > 0
            and str(dev.get("name", "")).strip().lower() == needle
        ]
        partial = [
            (idx, dev)
            for idx, dev in enumerate(devices)
            if int(dev.get(channel_key, 0)) > 0
            and needle in str(dev.get("name", "")).lower()
        ]
        chosen = exact[0] if exact else (partial[0] if partial else None)
        if chosen is not None:
            idx, dev = chosen
            sr = int(round(float(dev.get("default_samplerate", 48000.0))))
            return idx, sr

    default_pair = getattr(getattr(sd, "default", None), "device", None)
    slot = 0 if kind == "input" else 1
    if default_pair is not None:
        with contextlib.suppress(Exception):
            default_idx = int(default_pair[slot])
            if (
                0 <= default_idx < len(devices)
                and int(devices[default_idx].get(channel_key, 0)) > 0
            ):
                sr = int(round(float(devices[default_idx].get("default_samplerate", 48000.0))))
                return default_idx, sr

    with contextlib.suppress(Exception):
        dev_info = sd.query_devices(kind=kind)
        if isinstance(dev_info, dict):
            idx_val = dev_info.get("index")
            sr_val = int(round(float(dev_info.get("default_samplerate", 48000.0))))
            return (int(idx_val) if idx_val is not None else None), sr_val
    return None, None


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
    candidates: list[int] = [preferred_rate]
    if device_default_rate and device_default_rate not in candidates:
        candidates.append(device_default_rate)
    for fallback in (48000, 44100, 16000, 24000):
        if fallback not in candidates:
            candidates.append(fallback)

    checker: RateCheckerFn = (
        (check_input_fn or sd.check_input_settings)
        if kind == "input"
        else (check_output_fn or sd.check_output_settings)
    )

    for rate in candidates:
        try:
            checker(device=device, channels=1, samplerate=rate)
            return rate
        except Exception as exc:
            _LOGGER.debug("desktop_audio.rate_probe_skipped", rate=rate, error=str(exc))

    return device_default_rate or preferred_rate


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
        self._config = config or DesktopAudioConfig()
        self._rate_checker_in = rate_checker_in
        self._rate_checker_out = rate_checker_out
        self._input_factory = input_stream_factory or sd.InputStream
        self._output_factory = output_stream_factory or sd.OutputStream

        self._running = False
        self._want_running = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._in_stream: Any | None = None
        self._out_stream: Any | None = None
        self._capture_rate: int = INPUT_SAMPLE_RATE
        self._playback_rate: int = OUTPUT_SAMPLE_RATE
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
    def last_error(self) -> str | None:
        """Return most recent hardware initialization error, if any."""
        return self._last_error

    @property
    def config(self) -> DesktopAudioConfig:
        """Return active DesktopAudioConfig."""
        return self._config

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
        if status and getattr(status, "input_underflow", False) is False:
            _LOGGER.debug("desktop_audio.input_status", status=str(status))
        if frames <= 0 or not self._running:
            return
        arr = np.asarray(indata)
        if arr.ndim > 1:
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
        if status and getattr(status, "output_underflow", False) is False:
            _LOGGER.debug("desktop_audio.output_status", status=str(status))
        if frames <= 0:
            return
        avail = self._ring_buffer.available_bytes()
        if avail <= 0:
            outdata.fill(0)
            if self._on_playback_ref is not None:
                self._on_playback_ref(silence_frame(OUTPUT_FRAME_BYTES))
            return

        need_24k_samples = max(1, int(round(frames * (OUTPUT_SAMPLE_RATE / self._playback_rate))))
        need_24k_bytes = need_24k_samples * 2
        chunk_24k = self._ring_buffer.read(min(avail, need_24k_bytes))
        if not chunk_24k:
            outdata.fill(0)
            if self._on_playback_ref is not None:
                self._on_playback_ref(silence_frame(OUTPUT_FRAME_BYTES))
            return

        if len(chunk_24k) < need_24k_bytes:
            chunk_24k = chunk_24k + (b"\x00" * (need_24k_bytes - len(chunk_24k)))

        # Emit actual played 24 kHz 960-byte AEC reference frame
        if self._on_playback_ref is not None:
            ref = chunk_24k[:OUTPUT_FRAME_BYTES]
            if len(ref) < OUTPUT_FRAME_BYTES:
                ref = ref + (b"\x00" * (OUTPUT_FRAME_BYTES - len(ref)))
            self._on_playback_ref(ref)

        samples_24k = pcm16_to_float32(chunk_24k)
        if self._playback_rate != OUTPUT_SAMPLE_RATE:
            samples_out = resample_float32(samples_24k, OUTPUT_SAMPLE_RATE, self._playback_rate)
        else:
            samples_out = samples_24k

        pcm_out = np.clip(np.rint(samples_out), -32768.0, 32767.0).astype(np.int16)
        copy_len = min(frames, pcm_out.size)
        outdata.fill(0)
        if copy_len > 0:
            if outdata.ndim > 1:
                outdata[:copy_len, 0] = pcm_out[:copy_len]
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
                pcm_16k = resample_pcm16(
                    raw_chunk,
                    self._capture_rate,
                    INPUT_SAMPLE_RATE,
                )
            else:
                pcm_16k = raw_chunk

            combined = self._capture_remainder + pcm_16k
            frames, self._capture_remainder = slice_pcm_frames(combined, INPUT_FRAME_BYTES)
            if frames and self._on_rms is not None:
                self._on_rms(pcm16_rms(frames[-1]))
            for frame in frames:
                if not self._running:
                    break
                maybe = self._on_capture_frame(frame)
                if asyncio.iscoroutine(maybe) or hasattr(maybe, "__await__"):
                    await maybe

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
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("desktop_audio.recovery_cb_failed", error=str(exc))

    async def _reinitialize_portaudio_if_real(self) -> None:
        if self._input_factory is sd.InputStream and self._output_factory is sd.OutputStream:
            term = getattr(sd, "_terminate", None)
            init = getattr(sd, "_initialize", None)
            if callable(term) and callable(init):
                def _reset() -> None:
                    with contextlib.suppress(Exception):
                        term()
                    with contextlib.suppress(Exception):
                        init()

                await asyncio.to_thread(_reset)

    async def _recover_streams_loop(self, reason: str) -> None:
        self._recovering = True
        try:
            delays = (0.5, 1.0, 2.0, 4.0, 5.0, 5.0, 8.0, 8.0)
            await self._emit_recovery_event(
                f"Audio device interrupted ({reason}); attempting auto-recovery...",
                False,
            )
            for attempt, delay in enumerate(delays, start=1):
                if not self._want_running:
                    return
                await asyncio.sleep(delay)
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
                except Exception as exc:  # noqa: BLE001
                    self._last_error = str(exc)
                    _LOGGER.warning(
                        "desktop_audio.recovery_retry_failed",
                        attempt=attempt,
                        error=str(exc),
                    )
        finally:
            self._recovering = False

    async def _open_streams(self) -> None:
        in_idx, in_default_sr = await asyncio.to_thread(
            resolve_device_index,
            self._config.input_device,
            kind="input",
        )
        out_idx, out_default_sr = await asyncio.to_thread(
            resolve_device_index,
            self._config.output_device,
            kind="output",
        )
        self._input_index = in_idx
        self._output_index = out_idx

        self._capture_rate = await asyncio.to_thread(
            probe_openable_sample_rate,
            device=in_idx,
            kind="input",
            preferred_rate=self._config.preferred_input_rate,
            device_default_rate=in_default_sr,
            check_input_fn=self._rate_checker_in,
        )
        self._playback_rate = await asyncio.to_thread(
            probe_openable_sample_rate,
            device=out_idx,
            kind="output",
            preferred_rate=self._config.preferred_output_rate,
            device_default_rate=out_default_sr,
            check_output_fn=self._rate_checker_out,
        )

        in_block = max(1, int(round(self._capture_rate * (self._config.block_ms / 1000.0))))
        out_block = max(1, int(round(self._playback_rate * (self._config.block_ms / 1000.0))))

        self._running = True
        if self._consumer_task is None or self._consumer_task.done():
            self._consumer_task = asyncio.create_task(self._capture_consumer_loop())

        in_stream = self._create_stream_with_finished_hook(
            self._input_factory,
            kind="input",
            device=in_idx,
            samplerate=self._capture_rate,
            blocksize=in_block,
            channels=1,
            dtype="int16",
            callback=self._on_input_callback,
        )
        out_stream = self._create_stream_with_finished_hook(
            self._output_factory,
            kind="output",
            device=out_idx,
            samplerate=self._playback_rate,
            blocksize=out_block,
            channels=1,
            dtype="int16",
            callback=self._on_output_callback,
        )
        in_stream.start()
        out_stream.start()
        self._in_stream = in_stream
        self._out_stream = out_stream
        self._last_error = None
        _LOGGER.info(
            "desktop_audio.started",
            input_device=in_idx,
            output_device=out_idx,
            capture_rate=self._capture_rate,
            playback_rate=self._playback_rate,
        )

    async def start(self) -> None:
        """Negotiate WASAPI/PortAudio rates and start input & output audio streams."""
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
            self._last_error = str(exc)
            _LOGGER.warning("desktop_audio.start_failed", error=str(exc))
            await self.stop()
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
        await self._close_streams_only()

    async def reconfigure_devices(
        self,
        *,
        input_device: str | int | None = None,
        output_device: str | int | None = None,
    ) -> None:
        """Restart desktop audio streams cleanly targeting updated input/output devices."""
        should_be_running = self._running or self._want_running
        if self._running or self._want_running:
            await self.stop()
        self._config = self._config.model_copy(
            update={"input_device": input_device, "output_device": output_device}
        )
        if should_be_running:
            await self.start()
