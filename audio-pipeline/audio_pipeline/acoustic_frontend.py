"""Acoustic front-end: hardware mute gate, linear AEC, RMS noise gate, AGC, device probe."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import numpy as np
import sounddevice as sd
import structlog
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

from audio_pipeline.wire_spec import (
    INPUT_FRAME_BYTES,
    INPUT_FRAME_SAMPLES,
    float32_to_pcm16,
    pcm16_to_float32,
    silence_frame,
    validate_input_frame,
    validate_pcm_bytes,
)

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


def probe_audio_devices() -> DeviceProbeResult:
    """Safely inspect PortAudio devices via sounddevice; never raises on headless hosts."""
    try:
        # sounddevice.query_devices() returns a DeviceList (not list/tuple), so always
        # convert explicitly — DeviceList IS iterable and indexable like a list of dicts.
        raw_devices: Any = sd.query_devices()
        try:
            device_list: list[Any] = list(raw_devices)
        except Exception:
            device_list = [raw_devices] if raw_devices else []
        input_names: list[str] = []
        output_names: list[str] = []
        for entry in device_list:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "unknown"))
            if int(entry.get("max_input_channels", 0)) > 0:
                input_names.append(name)
            if int(entry.get("max_output_channels", 0)) > 0:
                output_names.append(name)

        default_in_name: str | None = None
        default_out_name: str | None = None

        # sd.default.device is [in_idx, out_idx]; indices may be -1 if unset.
        default_pair = getattr(sd.default, "device", None)
        if isinstance(default_pair, (list, tuple)) and len(default_pair) >= 2:
            in_idx, out_idx = default_pair[0], default_pair[1]
            if isinstance(in_idx, int) and 0 <= in_idx < len(device_list):
                dev = device_list[in_idx]
                if isinstance(dev, dict):
                    default_in_name = str(dev.get("name"))
            if isinstance(out_idx, int) and 0 <= out_idx < len(device_list):
                dev = device_list[out_idx]
                if isinstance(dev, dict):
                    default_out_name = str(dev.get("name"))

        # Fallback: if still None (e.g. default pair was (-1,-1) or unresolvable),
        # ask sounddevice directly for the OS-selected default device by kind.
        if default_in_name is None:
            try:
                d = sd.query_devices(kind="input")
                if isinstance(d, dict):
                    default_in_name = str(d.get("name"))
            except Exception as exc:  # noqa: BLE001
                logger.debug("acoustic.default_device_lookup_skipped", kind="input", error=str(exc))
        if default_out_name is None:
            try:
                d = sd.query_devices(kind="output")
                if isinstance(d, dict):
                    default_out_name = str(d.get("name"))
            except Exception as exc:  # noqa: BLE001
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
    src_x = np.linspace(0.0, 1.0, num=ref_samples.size, endpoint=False)
    dst_x = np.linspace(0.0, 1.0, num=INPUT_FRAME_SAMPLES, endpoint=False)
    interpolated = np.interp(dst_x, src_x, ref_samples.astype(np.float64))
    return interpolated.astype(np.float32)


class AcousticFrontend:
    """Microphone frame conditioner: mute gate, linear AEC, noise gate, and AGC."""

    def __init__(
        self,
        config: AcousticConfig | None = None,
        device_probe: Callable[[], DeviceProbeResult] | None = None,
    ) -> None:
        self._config: AcousticConfig = config or AcousticConfig()
        self._probe_fn: Callable[[], DeviceProbeResult] = device_probe or probe_audio_devices
        self._device_status: DeviceProbeResult = self._probe_fn()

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

    def process_frame(self, mic_frame: bytes, playback_ref: bytes | None = None) -> bytes:
        """Process one 640-byte 16 kHz capture frame through mute gate, AEC, NS, and AGC."""
        validate_input_frame(mic_frame)
        if self._config.muted:
            return silence_frame(INPUT_FRAME_BYTES)

        samples = pcm16_to_float32(mic_frame)

        if self._config.enable_aec and playback_ref:
            validate_pcm_bytes(playback_ref, allow_empty=True)
            ref_raw = pcm16_to_float32(playback_ref)
            if ref_raw.size > 0:
                ref = _resample_to_input_frame(ref_raw)
                ref_energy = float(np.dot(ref.astype(np.float64), ref.astype(np.float64)))
                if ref_energy > 1e-6:
                    corr = float(np.dot(samples.astype(np.float64), ref.astype(np.float64)))
                    alpha = max(0.0, min(1.5, corr / ref_energy)) * self._config.aec_attenuation
                    samples = samples - np.float32(alpha) * ref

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

        if self._config.enable_agc and rms > 1.0:
            gain = min(self._config.agc_max_gain, self._config.agc_target_rms / rms)
            samples = samples * np.float32(gain)

        return float32_to_pcm16(samples)
