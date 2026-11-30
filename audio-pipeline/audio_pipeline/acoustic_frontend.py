"""Acoustic front-end: hardware mute gate, linear AEC, RMS noise gate, AGC, device probe."""

from __future__ import annotations

import contextlib
import math
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import numpy as np
import structlog
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

from audio_pipeline.wire_spec import (
    INPUT_FRAME_BYTES,
    INPUT_FRAME_SAMPLES,
    INPUT_SAMPLE_RATE,
    OUTPUT_FRAME_SAMPLES,
    OUTPUT_SAMPLE_RATE,
    PORTAUDIO_LOCK,
    StatefulPolyphaseResampler,
    float32_to_pcm16,
    hostapi_priority,
    names_match_or_truncated,
    pcm16_to_float32,
    resample_float32,
    silence_frame,
    validate_input_frame,
    validate_pcm_bytes,
)

try:
    import sounddevice as _sd

    _SD_IMPORT_ERROR: str | None = None
except Exception as exc:
    _sd = None
    _SD_IMPORT_ERROR = str(exc)

sd: Any = _sd

logger = structlog.get_logger(__name__)


class AcousticConfig(BaseModel):
    """Configuration for acoustic echo cancellation, noise suppression, AGC, and mute gate."""

    model_config = ConfigDict(strict=True, extra="forbid")

    enable_aec: bool = True
    enable_ns: bool = True
    enable_agc: bool = True
    muted: bool = False
    noise_gate_rms: float = Field(default=120.0, ge=0.0)
    agc_target_rms: float = Field(default=4000.0, gt=0.0)
    agc_max_gain: float = Field(default=8.0, ge=1.0)
    aec_attenuation: float = Field(default=0.95, ge=0.0, le=1.0)


@dataclass(frozen=True, slots=True)
class DeviceProbeResult:
    """Result of safely probing host audio input/output devices."""

    audio_available: bool
    input_devices: list[str]
    output_devices: list[str]
    default_input: str | None = None
    default_output: str | None = None
    error: str | None = None


def _hostapi_rank_for_entry(entry: dict[str, Any], hostapis: list[Any]) -> int:
    idx = entry.get("hostapi")
    if isinstance(idx, int) and 0 <= idx < len(hostapis) and isinstance(hostapis[idx], dict):
        return hostapi_priority(str(hostapis[idx].get("name", "")))
    return 1 if hostapis else 2


def _collect_ranked_device_names(
    device_list: list[Any],
    hostapis: list[Any],
    channel_key: str,
) -> list[str]:
    ranked: list[tuple[int, int, int, str]] = []
    for idx, entry in enumerate(device_list):
        if not isinstance(entry, dict):
            continue
        if int(entry.get(channel_key, 0)) <= 0:
            continue
        name = str(entry.get("name", "unknown"))
        ranked.append((_hostapi_rank_for_entry(entry, hostapis), -len(name), idx, name))
    ranked.sort()

    deduped: list[str] = []
    for _rank, _neg_len, _idx, name in ranked:
        if any(names_match_or_truncated(existing, name) for existing in deduped):
            continue
        deduped.append(name)
    return deduped


def _upgrade_default_name(
    raw_name: str | None,
    ranked_names: list[str],
) -> str | None:
    if raw_name is None:
        return None
    for candidate in ranked_names:
        if names_match_or_truncated(candidate, raw_name):
            return candidate
    return raw_name


def probe_audio_devices() -> DeviceProbeResult:
    """Safely inspect PortAudio devices via sounddevice; never raises on headless hosts."""
    if sd is None:
        return DeviceProbeResult(
            audio_available=False,
            input_devices=[],
            output_devices=[],
            error=_SD_IMPORT_ERROR or "PortAudio audio backend unavailable",
        )
    try:
        with PORTAUDIO_LOCK:
            raw_devices: Any = sd.query_devices()
            hostapis: list[Any] = []
            with contextlib.suppress(Exception):
                raw_apis = sd.query_hostapis()
                hostapis = list(raw_apis) if raw_apis is not None else []
            try:
                device_list: list[Any] = list(raw_devices)
            except Exception:
                device_list = [raw_devices] if raw_devices else []

            input_names = _collect_ranked_device_names(
                device_list, hostapis, "max_input_channels"
            )
            output_names = _collect_ranked_device_names(
                device_list, hostapis, "max_output_channels"
            )

            default_in_name: str | None = None
            default_out_name: str | None = None

            default_pair = getattr(sd.default, "device", None)
            if isinstance(default_pair, (list, tuple)) and len(default_pair) >= 2:
                in_idx, out_idx = default_pair[0], default_pair[1]
                if isinstance(in_idx, int) and 0 <= in_idx < len(device_list):
                    dev = device_list[in_idx]
                    if isinstance(dev, dict):
                        default_in_name = _upgrade_default_name(str(dev.get("name")), input_names)
                if isinstance(out_idx, int) and 0 <= out_idx < len(device_list):
                    dev = device_list[out_idx]
                    if isinstance(dev, dict):
                        default_out_name = _upgrade_default_name(
                            str(dev.get("name")), output_names
                        )

            if default_in_name is None:
                try:
                    d = sd.query_devices(kind="input")
                    if isinstance(d, dict):
                        default_in_name = _upgrade_default_name(str(d.get("name")), input_names)
                except (sd.PortAudioError, OSError, RuntimeError, ValueError, TypeError) as exc:
                    logger.debug(
                        "acoustic.default_device_lookup_skipped", kind="input", error=str(exc)
                    )
            if default_out_name is None:
                try:
                    d = sd.query_devices(kind="output")
                    if isinstance(d, dict):
                        default_out_name = _upgrade_default_name(str(d.get("name")), output_names)
                except (sd.PortAudioError, OSError, RuntimeError, ValueError, TypeError) as exc:
                    logger.debug(
                        "acoustic.default_device_lookup_skipped", kind="output", error=str(exc)
                    )

        available = len(input_names) > 0
        return DeviceProbeResult(
            audio_available=available,
            input_devices=input_names,
            output_devices=output_names,
            default_input=default_in_name,
            default_output=default_out_name,
            error=None if available else "No audio input capture devices detected",
        )
    except Exception as exc:
        logger.warning("acoustic.device_probe_unavailable", error=str(exc))
        return DeviceProbeResult(
            audio_available=False,
            input_devices=[],
            output_devices=[],
            error=str(exc),
        )


def _resample_to_input_frame(ref_samples: NDArray[np.float32]) -> NDArray[np.float32]:
    """Resample arbitrary reference frame length (e.g. 24kHz 480 samples) to 320 samples."""
    if ref_samples.size == INPUT_FRAME_SAMPLES:
        return ref_samples
    if ref_samples.size == 0:
        return np.zeros(INPUT_FRAME_SAMPLES, dtype=np.float32)
    return resample_float32(ref_samples, int(ref_samples.size), INPUT_FRAME_SAMPLES)


class AcousticFrontend:
    """Microphone frame conditioner: mute gate, delayed FFT AEC, noise gate, smoothed AGC."""

    def __init__(
        self,
        config: AcousticConfig | None = None,
        device_probe: Callable[[], DeviceProbeResult] | None = None,
    ) -> None:
        self._config: AcousticConfig = config or AcousticConfig()
        self._probe_fn: Callable[[], DeviceProbeResult] = device_probe or probe_audio_devices
        self._device_status: DeviceProbeResult = self._probe_fn()
        self._ref_resampler = StatefulPolyphaseResampler(OUTPUT_SAMPLE_RATE, INPUT_SAMPLE_RATE)
        self._ref_resampler_warmed: bool = False
        self._ref_history: deque[NDArray[np.float32]] = deque(maxlen=12)
        self._frames_since_playback: int = 0
        self._agc_gain: float = 1.0
        self._last_pre_agc_rms: float = 0.0
        self._last_far_end_active: bool = False

    @property
    def config(self) -> AcousticConfig:
        """Current acoustic processing configuration."""
        return self._config

    @property
    def muted(self) -> bool:
        """Whether the hard microphone mute gate is active."""
        return self._config.muted

    @property
    def device_status(self) -> DeviceProbeResult:
        """Cached device probe status from sounddevice or custom probe."""
        return self._device_status

    @property
    def audio_available(self) -> bool:
        """Return True if at least one capture audio device is available."""
        return self._device_status.audio_available

    @property
    def last_pre_agc_rms(self) -> float:
        """Return RMS after AEC + noise gate and before AGC boost."""
        return self._last_pre_agc_rms

    @property
    def last_far_end_active(self) -> bool:
        """Return True when active far-end playback echo reference was present."""
        return self._last_far_end_active

    def reset(self) -> None:
        """Clear delayed AEC history, resampler FIR state, and smoothed AGC state."""
        self._ref_resampler.reset()
        self._ref_resampler_warmed = False
        self._ref_history.clear()
        self._frames_since_playback = 0
        self._agc_gain = 1.0
        self._last_pre_agc_rms = 0.0
        self._last_far_end_active = False

    def refresh_devices(self) -> DeviceProbeResult:
        """Re-run device probe safely and update cached status."""
        self._device_status = self._probe_fn()
        return self._device_status

    def set_muted(self, muted: bool) -> None:
        """Enable or disable the hard microphone mute gate."""
        self._config = self._config.model_copy(update={"muted": muted})

    def toggle_mute(self) -> bool:
        """Toggle mute state and return the new mute status."""
        new_state = not self._config.muted
        self.set_muted(new_state)
        return new_state

    def _apply_delayed_aec(
        self,
        samples: NDArray[np.float32],
        cold_candidate: NDArray[np.float32] | None,
    ) -> tuple[NDArray[np.float32], bool]:
        if not self._ref_history and cold_candidate is None:
            return samples, False

        mic_f64 = samples.astype(np.float64)
        frame_len = INPUT_FRAME_SAMPLES
        best_slice: NDArray[np.float64] | None = None
        best_dot = 0.0
        best_energy = 1.0
        best_score = 0.0

        recent_frames = list(self._ref_history)
        far_end_active = any(
            math.sqrt(float(np.mean(r.astype(np.float64) ** 2))) > 20.0
            for r in recent_frames[-6:]
        )

        if recent_frames:
            ref_buf = np.concatenate(recent_frames).astype(np.float64)
            buf_len = ref_buf.size
            if buf_len == frame_len:
                dots = np.array([float(np.dot(mic_f64, ref_buf))], dtype=np.float64)
                energies = np.array([float(np.dot(ref_buf, ref_buf))], dtype=np.float64)
            else:
                nfft = 1 << (buf_len + frame_len - 1).bit_length()
                corr = np.fft.irfft(
                    np.fft.rfft(ref_buf, n=nfft) * np.conj(np.fft.rfft(mic_f64, n=nfft)),
                    n=nfft,
                )
                dots = corr[: buf_len - frame_len + 1]
                sq = np.concatenate(([0.0], ref_buf * ref_buf))
                cs = np.cumsum(sq)
                energies = cs[frame_len:] - cs[:-frame_len]

            valid_mask = (energies > 1e-6) & (dots > 0.0)
            if bool(np.any(valid_mask)):
                scores = np.where(
                    valid_mask,
                    (dots * dots) / np.maximum(energies, 1e-12),
                    -1.0,
                )
                idx = int(np.argmax(scores))
                best_score = float(scores[idx])
                best_dot = float(dots[idx])
                best_energy = float(energies[idx])
                best_slice = ref_buf[idx : idx + frame_len]

        if cold_candidate is not None:
            cand_f64 = cold_candidate.astype(np.float64)
            cand_energy = float(np.dot(cand_f64, cand_f64))
            cand_dot = float(np.dot(mic_f64, cand_f64))
            far_end_active = far_end_active or (
                math.sqrt(float(np.mean(cand_f64**2))) > 20.0
            )
            if cand_energy > 1e-6 and cand_dot > 0.0:
                cand_score = (cand_dot * cand_dot) / cand_energy
                if cand_score > best_score:
                    best_score = cand_score
                    best_dot = cand_dot
                    best_energy = cand_energy
                    best_slice = cand_f64

        if best_slice is None or best_energy <= 1e-6:
            return samples, far_end_active

        alpha = max(0.0, min(1.5, best_dot / best_energy)) * self._config.aec_attenuation
        cleaned = samples - np.float32(alpha) * best_slice.astype(np.float32)
        return cleaned, far_end_active

    def process_frame(self, mic_frame: bytes, playback_ref: bytes | None = None) -> bytes:
        """Process one 640-byte 16 kHz capture frame through mute gate, delayed AEC, NS, and AGC."""
        validate_input_frame(mic_frame)
        if self._config.muted:
            self._last_pre_agc_rms = 0.0
            self._last_far_end_active = False
            return silence_frame(INPUT_FRAME_BYTES)

        samples = pcm16_to_float32(mic_frame)
        cold_candidate: NDArray[np.float32] | None = None
        far_end_active = False

        if self._config.enable_aec:
            has_active_ref = False
            if playback_ref:
                validate_pcm_bytes(playback_ref, allow_empty=True)
                ref_raw = pcm16_to_float32(playback_ref)
                if ref_raw.size > 0:
                    if ref_raw.size == INPUT_FRAME_SAMPLES:
                        ref_16k = ref_raw
                    elif ref_raw.size == OUTPUT_FRAME_SAMPLES:
                        if not self._ref_resampler_warmed:
                            cold_candidate = resample_float32(
                                ref_raw, OUTPUT_SAMPLE_RATE, INPUT_SAMPLE_RATE
                            )[:INPUT_FRAME_SAMPLES]
                            self._ref_resampler_warmed = True
                        ref_16k = self._ref_resampler.process(ref_raw)
                    else:
                        ref_16k = _resample_to_input_frame(ref_raw)
                    if ref_16k.size < INPUT_FRAME_SAMPLES:
                        ref_16k = np.pad(
                            ref_16k, (0, INPUT_FRAME_SAMPLES - ref_16k.size)
                        ).astype(np.float32)
                    elif ref_16k.size > INPUT_FRAME_SAMPLES:
                        ref_16k = ref_16k[:INPUT_FRAME_SAMPLES]
                    self._ref_history.append(ref_16k.astype(np.float32, copy=False))
                    if math.sqrt(float(np.mean(ref_raw.astype(np.float64) ** 2))) > 20.0:
                        has_active_ref = True

            if has_active_ref:
                self._frames_since_playback = 0
            else:
                self._frames_since_playback += 1
                if self._frames_since_playback >= 6:
                    self._ref_history.clear()
                    self._ref_resampler.reset()
                    self._ref_resampler_warmed = False

            if self._ref_history or cold_candidate is not None:
                samples, far_end_active = self._apply_delayed_aec(samples, cold_candidate)

        self._last_far_end_active = far_end_active

        rms = math.sqrt(float(np.mean(samples.astype(np.float64) ** 2)))

        if self._config.enable_ns and self._config.noise_gate_rms > 0.0:
            gate = self._config.noise_gate_rms
            if rms <= gate * 0.5:
                samples = np.zeros_like(samples)
                rms = 0.0
            elif rms < gate:
                attenuation = (rms / gate) ** 2
                samples = samples * np.float32(attenuation)
                rms = rms * attenuation

        self._last_pre_agc_rms = rms

        if self._config.enable_agc and rms > 1.0:
            gate_floor = (
                self._config.noise_gate_rms * 2.0
                if self._config.noise_gate_rms > 0.0
                else 0.0
            )
            if far_end_active or rms < gate_floor:
                target_gain = min(1.0, self._config.agc_target_rms / rms)
            else:
                target_gain = min(self._config.agc_max_gain, self._config.agc_target_rms / rms)

            peak = float(np.max(np.abs(samples)))
            if peak > 1.0:
                target_gain = min(target_gain, 32767.0 / peak)

            coeff = 0.70 if target_gain > self._agc_gain else 0.25
            self._agc_gain = self._agc_gain + coeff * (target_gain - self._agc_gain)
            samples = samples * np.float32(self._agc_gain)
        elif self._config.enable_agc:
            self._agc_gain = self._agc_gain + 0.25 * (1.0 - self._agc_gain)

        return float32_to_pcm16(samples)
