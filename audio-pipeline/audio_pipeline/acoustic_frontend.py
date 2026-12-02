"""Acoustic front-end: hardware mute gate, linear AEC, RMS noise gate, AGC, device probe."""

from __future__ import annotations

import contextlib
import math
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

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
    from scipy.signal import butter as _scipy_butter
    from scipy.signal import lfilter as _scipy_lfilter
    from scipy.signal import lfilter_zi as _scipy_lfilter_zi
except ImportError:  # pragma: no cover
    _scipy_butter = None
    _scipy_lfilter = None
    _scipy_lfilter_zi = None

try:
    import sounddevice as _sd

    _SD_IMPORT_ERROR: str | None = None
except Exception as exc:
    _sd = None
    _SD_IMPORT_ERROR = str(exc)

sd: Any = _sd

logger = structlog.get_logger(__name__)

AudioProfileName = Literal["headphones_full_duplex", "laptop_echo_safe"]
_VALID_AUDIO_PROFILES: tuple[AudioProfileName, AudioProfileName] = (
    "headphones_full_duplex",
    "laptop_echo_safe",
)
_BLEED_PROFILE_HINT = (
    "Continuous speaker bleed detected. Connect headphones or switch to "
    "wake-word mode for cleaner hands-free pickup."
)


def normalize_audio_profile(profile: str) -> AudioProfileName:
    """Validate and normalize an audio profile identifier."""
    raw = str(getattr(profile, "value", profile)).strip().lower()
    if raw == "headphones_full_duplex":
        return "headphones_full_duplex"
    if raw == "laptop_echo_safe":
        return "laptop_echo_safe"
    raise ValueError(
        f"Unsupported audio_profile {profile!r}; expected one of {_VALID_AUDIO_PROFILES}"
    )


class AcousticConfig(BaseModel):
    """Configuration for acoustic echo cancellation, noise suppression, AGC, and mute gate."""

    model_config = ConfigDict(strict=True, extra="forbid")

    enable_aec: bool = True
    enable_ns: bool = True
    enable_agc: bool = True
    muted: bool = False
    noise_gate_rms: float = Field(default=120.0, ge=0.0, allow_inf_nan=False)
    agc_target_rms: float = Field(default=4000.0, gt=0.0, allow_inf_nan=False)
    agc_max_gain: float = Field(default=8.0, ge=1.0, allow_inf_nan=False)
    aec_attenuation: float = Field(default=0.95, ge=0.0, le=1.0, allow_inf_nan=False)
    audio_profile: AudioProfileName = "headphones_full_duplex"
    enable_hpf: bool = True
    hpf_cutoff_hz: float = Field(default=95.0, ge=0.0, le=300.0, allow_inf_nan=False)
    laptop_noise_gate_rms: float = Field(default=260.0, ge=0.0, allow_inf_nan=False)
    laptop_agc_max_gain: float = Field(default=2.5, ge=1.0, allow_inf_nan=False)
    adaptive_bleed_gating: bool = True
    bleed_hint_frames: int = Field(default=150, ge=1)


@dataclass(frozen=True, slots=True)
class AcousticTelemetry:
    """Per-frame conditioning telemetry for bleed gating, VAD onset, and UI hints."""

    audio_profile: AudioProfileName
    raw_rms: float
    pre_agc_rms: float
    conditioned_rms: float
    noise_floor_rms: float
    effective_gate_rms: float
    agc_gain: float
    far_end_active: bool
    bleed_suppressed: bool
    sustained_bleed_frames: int
    speech_likely: bool
    speech_onset_streak: int
    suggest_headphone_or_wakeword: bool
    profile_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a camelCase payload for Hub and UI consumers."""
        return {
            "audioProfile": self.audio_profile,
            "rawRms": round(self.raw_rms, 2),
            "preAgcRms": round(self.pre_agc_rms, 2),
            "conditionedRms": round(self.conditioned_rms, 2),
            "noiseFloorRms": round(self.noise_floor_rms, 2),
            "effectiveGateRms": round(self.effective_gate_rms, 2),
            "agcGain": round(self.agc_gain, 4),
            "farEndActive": self.far_end_active,
            "bleedSuppressed": self.bleed_suppressed,
            "sustainedBleedFrames": self.sustained_bleed_frames,
            "speechLikely": self.speech_likely,
            "speechOnsetStreak": self.speech_onset_streak,
            "suggestHeadphoneOrWakeword": self.suggest_headphone_or_wakeword,
            "profileHint": self.profile_hint,
        }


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
    """Microphone frame conditioner: mute gate, delayed AEC, HPF, bleed gating, smoothed AGC."""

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

        self._hpf_b: NDArray[np.float64] | None = None
        self._hpf_a: NDArray[np.float64] | None = None
        self._hpf_zi_unit: NDArray[np.float64] | None = None
        self._hpf_zi: NDArray[np.float64] | None = None
        self._dc_prev_x: float = 0.0
        self._dc_prev_y: float = 0.0
        self._dc_initialized: bool = False
        self._configure_hpf()

        self._rms_history: deque[float] = deque(maxlen=65)
        self._noise_floor_rms: float = 0.0
        self._bleed_env_rms: float = 0.0
        self._sustained_bleed_frames: int = 0
        self._speech_onset_streak: int = 0
        self._last_telemetry: AcousticTelemetry = self._empty_telemetry()

    def _empty_telemetry(self) -> AcousticTelemetry:
        return AcousticTelemetry(
            audio_profile=self._config.audio_profile,
            raw_rms=0.0,
            pre_agc_rms=0.0,
            conditioned_rms=0.0,
            noise_floor_rms=self._noise_floor_rms,
            effective_gate_rms=self._effective_base_gate(),
            agc_gain=self._agc_gain,
            far_end_active=False,
            bleed_suppressed=False,
            sustained_bleed_frames=self._sustained_bleed_frames,
            speech_likely=False,
            speech_onset_streak=self._speech_onset_streak,
            suggest_headphone_or_wakeword=False,
            profile_hint=None,
        )

    def _effective_base_gate(self) -> float:
        if not self._config.enable_ns:
            return 0.0
        if self._config.audio_profile == "laptop_echo_safe":
            return max(self._config.noise_gate_rms, self._config.laptop_noise_gate_rms)
        return self._config.noise_gate_rms

    def _configure_hpf(self) -> None:
        self._hpf_zi = None
        self._dc_prev_x = 0.0
        self._dc_prev_y = 0.0
        self._dc_initialized = False
        if (
            not self._config.enable_hpf
            or self._config.hpf_cutoff_hz <= 0.0
            or _scipy_butter is None
            or _scipy_lfilter_zi is None
        ):
            self._hpf_b = None
            self._hpf_a = None
            self._hpf_zi_unit = None
            return
        b_raw, a_raw = _scipy_butter(
            2,
            self._config.hpf_cutoff_hz,
            btype="highpass",
            fs=INPUT_SAMPLE_RATE,
        )
        b_arr = np.asarray(b_raw, dtype=np.float64)
        a_arr = np.asarray(a_raw, dtype=np.float64)
        self._hpf_b = b_arr
        self._hpf_a = a_arr
        self._hpf_zi_unit = np.asarray(_scipy_lfilter_zi(b_arr, a_arr), dtype=np.float64)

    def _apply_hpf(self, samples: NDArray[np.float32]) -> NDArray[np.float32]:
        if not self._config.enable_hpf or self._config.hpf_cutoff_hz <= 0.0 or samples.size == 0:
            return samples
        if (
            _scipy_lfilter is not None
            and self._hpf_b is not None
            and self._hpf_a is not None
            and self._hpf_zi_unit is not None
        ):
            x64 = samples.astype(np.float64)
            if self._hpf_zi is None:
                init_dc = float(np.mean(x64[:8])) if x64.size >= 8 else float(x64[0])
                self._hpf_zi = self._hpf_zi_unit * init_dc
            filtered, next_zi = _scipy_lfilter(
                self._hpf_b,
                self._hpf_a,
                x64,
                zi=self._hpf_zi,
            )
            self._hpf_zi = np.asarray(next_zi, dtype=np.float64)
            return np.asarray(filtered, dtype=np.float32)

        # Fallback 1st-order DC-blocking IIR when scipy is unavailable
        x64 = samples.astype(np.float64)
        out = np.empty_like(x64)
        r = 0.965
        prev_x = float(x64[0]) if not self._dc_initialized else self._dc_prev_x
        prev_y = 0.0 if not self._dc_initialized else self._dc_prev_y
        self._dc_initialized = True
        for i in range(x64.size):
            cur_x = float(x64[i])
            cur_y = cur_x - prev_x + r * prev_y
            out[i] = cur_y
            prev_x = cur_x
            prev_y = cur_y
        self._dc_prev_x = prev_x
        self._dc_prev_y = prev_y
        return out.astype(np.float32)

    @property
    def config(self) -> AcousticConfig:
        """Current acoustic processing configuration."""
        return self._config

    @property
    def audio_profile(self) -> AudioProfileName:
        """Active acoustic duplex profile ('headphones_full_duplex' or 'laptop_echo_safe')."""
        return self._config.audio_profile

    @property
    def echo_safe_mode(self) -> bool:
        """Return True when laptop_echo_safe bleed suppression is active."""
        return self._config.audio_profile == "laptop_echo_safe"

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
        """Return RMS after AEC + HPF + noise/bleed gate and before AGC boost."""
        return self._last_pre_agc_rms

    @property
    def last_conditioned_rms(self) -> float:
        """Return RMS of the final conditioned output frame."""
        return self._last_telemetry.conditioned_rms

    @property
    def last_noise_floor_rms(self) -> float:
        """Return adaptive background/bleed floor RMS estimate."""
        return self._noise_floor_rms

    @property
    def last_far_end_active(self) -> bool:
        """Return True when active far-end playback echo reference was present."""
        return self._last_far_end_active

    @property
    def last_bleed_suppressed(self) -> bool:
        """Return True if the last frame was gated/attenuated as speaker/music bleed."""
        return self._last_telemetry.bleed_suppressed

    @property
    def last_speech_likely(self) -> bool:
        """Return True if the last frame passed speech-vs-bleed discrimination."""
        return self._last_telemetry.speech_likely

    @property
    def sustained_bleed_detected(self) -> bool:
        """Return True when sustained uncancelled speaker bleed reached the hint threshold."""
        return self._last_telemetry.suggest_headphone_or_wakeword

    @property
    def last_telemetry(self) -> AcousticTelemetry:
        """Return immutable telemetry snapshot from the most recent processed frame."""
        return self._last_telemetry

    def telemetry_snapshot(self) -> dict[str, Any]:
        """Return camelCase telemetry dictionary for orchestrator/UI reporting."""
        return self._last_telemetry.to_dict()

    def set_audio_profile(self, profile: str) -> AudioProfileName:
        """Switch audio profile and reset adaptive bleed-floor/AGC state cleanly."""
        normalized = normalize_audio_profile(profile)
        self._config = self._config.model_copy(update={"audio_profile": normalized})
        self.reset()
        return normalized

    def set_echo_safe_mode(self, enabled: bool) -> AudioProfileName:
        """Enable or disable laptop_echo_safe profile cleanly."""
        target: AudioProfileName = (
            "laptop_echo_safe" if enabled else "headphones_full_duplex"
        )
        return self.set_audio_profile(target)

    def reset(self) -> None:
        """Clear delayed AEC history, HPF state, adaptive floor, and smoothed AGC state."""
        self._ref_resampler.reset()
        self._ref_resampler_warmed = False
        self._ref_history.clear()
        self._frames_since_playback = 0
        self._agc_gain = 1.0
        self._last_pre_agc_rms = 0.0
        self._last_far_end_active = False
        self._hpf_zi = None
        self._dc_prev_x = 0.0
        self._dc_prev_y = 0.0
        self._dc_initialized = False
        self._rms_history.clear()
        self._noise_floor_rms = 0.0
        self._bleed_env_rms = 0.0
        self._sustained_bleed_frames = 0
        self._speech_onset_streak = 0
        self._last_telemetry = self._empty_telemetry()

    def reset_state(self) -> None:
        """Alias for reset() clearing delayed AEC, HPF, adaptive floor, and AGC state."""
        self.reset()

    def refresh_devices(self) -> DeviceProbeResult:
        """Re-run device probe safely and update cached status."""
        self._device_status = self._probe_fn()
        return self._device_status

    def set_muted(self, muted: bool) -> None:
        """Enable or disable the hard microphone mute gate."""
        self._config = self._config.model_copy(update={"muted": muted})
        if muted:
            self._rms_history.clear()
            self._noise_floor_rms = 0.0
            self._bleed_env_rms = 0.0
            self._sustained_bleed_frames = 0
            self._speech_onset_streak = 0
            self._agc_gain = 1.0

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
        """Process one 640-byte 16 kHz capture frame through AEC, HPF, bleed gate, and AGC."""
        validate_input_frame(mic_frame)
        if self._config.muted:
            self._last_pre_agc_rms = 0.0
            self._last_far_end_active = False
            self._hpf_zi = None
            self._dc_initialized = False
            self._rms_history.clear()
            self._noise_floor_rms = 0.0
            self._bleed_env_rms = 0.0
            self._sustained_bleed_frames = 0
            self._speech_onset_streak = 0
            self._agc_gain = 1.0
            self._last_telemetry = self._empty_telemetry()
            return silence_frame(INPUT_FRAME_BYTES)

        samples = pcm16_to_float32(mic_frame)
        raw_rms = math.sqrt(float(np.mean(samples.astype(np.float64) ** 2)))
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

        # Stage-1 DC offset & sub-95Hz rumble rejection after linear AEC
        samples = self._apply_hpf(samples)
        pre_gate_rms = math.sqrt(float(np.mean(samples.astype(np.float64) ** 2)))

        is_echo_safe = self._config.audio_profile == "laptop_echo_safe"
        bleed_suspected = False

        if is_echo_safe:
            base_gate = self._effective_base_gate()
            bleed_band_ceiling = max(base_gate * 2.9, 760.0)
            bleed_min_rms = (
                max(self._config.noise_gate_rms, 120.0) if self._config.enable_ns else 20.0
            )
            if self._config.enable_ns and self._config.adaptive_bleed_gating:
                self._rms_history.append(pre_gate_rms)
                n_hist = len(self._rms_history)
                if n_hist >= 4:
                    sorted_rms = sorted(self._rms_history)
                    floor_p20 = sorted_rms[max(0, (n_hist * 20) // 100)]
                    sub_speech_rms = [v for v in sorted_rms if v < bleed_band_ceiling]
                    env_p85 = (
                        sub_speech_rms[
                            min(len(sub_speech_rms) - 1, (len(sub_speech_rms) * 90) // 100)
                        ]
                        if sub_speech_rms
                        else 0.0
                    )
                else:
                    floor_p20 = pre_gate_rms
                    env_p85 = pre_gate_rms if pre_gate_rms < bleed_band_ceiling else 0.0

                if pre_gate_rms < self._noise_floor_rms:
                    self._noise_floor_rms += 0.22 * (pre_gate_rms - self._noise_floor_rms)
                    if self._noise_floor_rms < 1.0:
                        self._noise_floor_rms = 0.0
                elif (
                    pre_gate_rms < bleed_band_ceiling
                    and n_hist >= 4
                    and floor_p20 > self._noise_floor_rms
                ):
                    self._noise_floor_rms += 0.18 * (floor_p20 - self._noise_floor_rms)

                if pre_gate_rms < bleed_band_ceiling:
                    if pre_gate_rms < self._bleed_env_rms:
                        decay_rate = 0.25 if pre_gate_rms < bleed_min_rms else 0.005
                        self._bleed_env_rms += decay_rate * (pre_gate_rms - self._bleed_env_rms)
                        if self._bleed_env_rms < 1.0:
                            self._bleed_env_rms = 0.0
                    elif n_hist <= 6:
                        self._bleed_env_rms += 0.55 * (pre_gate_rms - self._bleed_env_rms)
                    elif env_p85 > self._bleed_env_rms:
                        self._bleed_env_rms += 0.40 * (env_p85 - self._bleed_env_rms)

            effective_gate = (
                max(
                    base_gate * 1.85,
                    self._noise_floor_rms * 1.65,
                    self._bleed_env_rms * 1.12,
                )
                if self._config.enable_ns
                else 0.0
            )
            bleed_suspected = bool(
                self._config.enable_ns
                and self._config.adaptive_bleed_gating
                and pre_gate_rms >= bleed_min_rms
                and pre_gate_rms < effective_gate
            )
            speech_likely = bool(
                not bleed_suspected and pre_gate_rms >= max(effective_gate, bleed_min_rms)
            )
            if bleed_suspected:
                self._sustained_bleed_frames += 1
                self._speech_onset_streak = 0
            elif speech_likely:
                self._speech_onset_streak += 1
                if self._speech_onset_streak >= 3:
                    self._sustained_bleed_frames = 0
            else:
                self._speech_onset_streak = 0
                self._sustained_bleed_frames = max(0, self._sustained_bleed_frames - 2)

            rms = pre_gate_rms
            if self._config.enable_ns:
                if bleed_suspected:
                    if pre_gate_rms <= effective_gate * 0.25:
                        samples = np.zeros_like(samples)
                        rms = 0.0
                    else:
                        ratio = min(1.0, pre_gate_rms / max(effective_gate, 1.0))
                        attenuation = min(0.18, (ratio ** 3) * 0.22)
                        samples = samples * np.float32(attenuation)
                        rms = pre_gate_rms * attenuation
                elif base_gate > 0.0 and pre_gate_rms <= base_gate * 0.5:
                    samples = np.zeros_like(samples)
                    rms = 0.0
                elif base_gate > 0.0 and pre_gate_rms < base_gate:
                    attenuation = (pre_gate_rms / base_gate) ** 2
                    samples = samples * np.float32(attenuation)
                    rms = pre_gate_rms * attenuation

            self._last_pre_agc_rms = rms

            if self._config.enable_agc and rms > 1.0:
                profile_max_gain = min(
                    self._config.agc_max_gain, self._config.laptop_agc_max_gain
                )
                agc_engage_floor = max(
                    effective_gate, self._noise_floor_rms * 2.1, base_gate * 2.5
                )
                onset_verified = self._speech_onset_streak >= 3 or pre_gate_rms >= 950.0
                if (
                    far_end_active
                    or bleed_suspected
                    or not speech_likely
                    or not onset_verified
                    or rms < agc_engage_floor
                ):
                    target_gain = min(1.0, self._config.agc_target_rms / rms)
                else:
                    target_gain = min(profile_max_gain, self._config.agc_target_rms / rms)

                peak = float(np.max(np.abs(samples)))
                if peak > 1.0:
                    target_gain = min(target_gain, 32767.0 / peak)

                if bleed_suspected:
                    self._agc_gain = min(self._agc_gain, 1.0)
                coeff = 0.55 if target_gain > self._agc_gain else 0.30
                self._agc_gain = self._agc_gain + coeff * (target_gain - self._agc_gain)
                samples = samples * np.float32(self._agc_gain)
            elif self._config.enable_agc:
                if bleed_suspected:
                    self._agc_gain = min(self._agc_gain, 1.0)
                self._agc_gain = self._agc_gain + 0.30 * (1.0 - self._agc_gain)
        else:
            rms = pre_gate_rms
            effective_gate = self._config.noise_gate_rms if self._config.enable_ns else 0.0
            if self._config.enable_ns and effective_gate > 0.0:
                if rms <= effective_gate * 0.5:
                    samples = np.zeros_like(samples)
                    rms = 0.0
                elif rms < effective_gate:
                    attenuation = (rms / effective_gate) ** 2
                    samples = samples * np.float32(attenuation)
                    rms = rms * attenuation

            self._last_pre_agc_rms = rms
            self._sustained_bleed_frames = 0
            speech_likely = bool(rms >= max(effective_gate, 20.0))
            self._speech_onset_streak = (self._speech_onset_streak + 1) if speech_likely else 0

            if self._config.enable_agc and rms > 1.0:
                gate_floor = (
                    self._config.noise_gate_rms * 2.0
                    if self._config.noise_gate_rms > 0.0
                    else 0.0
                )
                if far_end_active or rms < gate_floor:
                    target_gain = min(1.0, self._config.agc_target_rms / rms)
                else:
                    target_gain = min(
                        self._config.agc_max_gain, self._config.agc_target_rms / rms
                    )

                peak = float(np.max(np.abs(samples)))
                if peak > 1.0:
                    target_gain = min(target_gain, 32767.0 / peak)

                coeff = 0.70 if target_gain > self._agc_gain else 0.25
                self._agc_gain = self._agc_gain + coeff * (target_gain - self._agc_gain)
                samples = samples * np.float32(self._agc_gain)
            elif self._config.enable_agc:
                self._agc_gain = self._agc_gain + 0.25 * (1.0 - self._agc_gain)

        clipped_samples = np.clip(
            np.rint(np.nan_to_num(samples, nan=0.0, posinf=32767.0, neginf=-32768.0)),
            -32768.0,
            32767.0,
        )
        conditioned_rms = math.sqrt(float(np.mean(clipped_samples ** 2)))
        suggest = is_echo_safe and self._sustained_bleed_frames >= self._config.bleed_hint_frames
        self._last_telemetry = AcousticTelemetry(
            audio_profile=self._config.audio_profile,
            raw_rms=raw_rms,
            pre_agc_rms=rms,
            conditioned_rms=conditioned_rms,
            noise_floor_rms=self._noise_floor_rms,
            effective_gate_rms=effective_gate,
            agc_gain=self._agc_gain,
            far_end_active=far_end_active,
            bleed_suppressed=bleed_suspected,
            sustained_bleed_frames=self._sustained_bleed_frames,
            speech_likely=speech_likely,
            speech_onset_streak=self._speech_onset_streak,
            suggest_headphone_or_wakeword=suggest,
            profile_hint=_BLEED_PROFILE_HINT if suggest else None,
        )

        return float32_to_pcm16(samples)
