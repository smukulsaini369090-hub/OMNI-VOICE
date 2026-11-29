"""Audio wire specifications, PCM validation, frame slicing, and shared DSP helpers."""

from __future__ import annotations

import math
from typing import Final

import numpy as np
from numpy.typing import NDArray

try:
    from scipy.signal import resample_poly as _scipy_resample_poly
except ImportError:  # pragma: no cover
    _scipy_resample_poly = None

INPUT_SAMPLE_RATE: Final[int] = 16000
INPUT_CHANNELS: Final[int] = 1
INPUT_SAMPLE_WIDTH_BYTES: Final[int] = 2
INPUT_FRAME_MS: Final[int] = 20
INPUT_FRAME_SAMPLES: Final[int] = 320
INPUT_FRAME_BYTES: Final[int] = 640
INPUT_MIME_TYPE: Final[str] = "audio/pcm;rate=16000"

OUTPUT_SAMPLE_RATE: Final[int] = 24000
OUTPUT_CHANNELS: Final[int] = 1
OUTPUT_SAMPLE_WIDTH_BYTES: Final[int] = 2
OUTPUT_FRAME_MS: Final[int] = 20
OUTPUT_FRAME_SAMPLES: Final[int] = 480
OUTPUT_FRAME_BYTES: Final[int] = 960
OUTPUT_PRE_ROLL_BYTES: Final[int] = 1920
OUTPUT_MIME_TYPE: Final[str] = "audio/pcm;rate=24000"


class PcmValidationError(ValueError):
    """Raised when PCM audio payloads violate alignment, framing, or type invariants."""


def validate_pcm_bytes(
    pcm: bytes,
    *,
    sample_width_bytes: int = INPUT_SAMPLE_WIDTH_BYTES,
    expected_bytes: int | None = None,
    allow_empty: bool = False,
) -> None:
    """Validate that raw PCM bytes conform to sample width and optional exact length."""
    if not isinstance(pcm, bytes):
        raise PcmValidationError(f"Expected bytes payload, got {type(pcm).__name__}")
    if sample_width_bytes <= 0:
        raise PcmValidationError("sample_width_bytes must be positive")
    if not allow_empty and len(pcm) == 0:
        raise PcmValidationError("PCM payload must not be empty")
    if len(pcm) % sample_width_bytes != 0:
        raise PcmValidationError(
            f"PCM length {len(pcm)} is not aligned to {sample_width_bytes}-byte samples"
        )
    if expected_bytes is not None and len(pcm) != expected_bytes:
        raise PcmValidationError(
            f"Expected exact {expected_bytes}-byte PCM frame, got {len(pcm)} bytes"
        )


def validate_input_frame(pcm_frame: bytes) -> None:
    """Validate a deterministic 20 ms 16 kHz 16-bit mono PCM input frame (640 bytes)."""
    validate_pcm_bytes(
        pcm_frame,
        sample_width_bytes=INPUT_SAMPLE_WIDTH_BYTES,
        expected_bytes=INPUT_FRAME_BYTES,
        allow_empty=False,
    )


def validate_output_pcm(pcm: bytes, *, allow_empty: bool = False) -> None:
    """Validate an output 24 kHz 16-bit mono PCM chunk."""
    validate_pcm_bytes(
        pcm,
        sample_width_bytes=OUTPUT_SAMPLE_WIDTH_BYTES,
        expected_bytes=None,
        allow_empty=allow_empty,
    )


def slice_pcm_frames(
    pcm: bytes,
    frame_bytes: int = INPUT_FRAME_BYTES,
) -> tuple[list[bytes], bytes]:
    """Slice raw PCM bytes into fixed-size frames and return any trailing partial bytes."""
    if frame_bytes <= 0 or frame_bytes % INPUT_SAMPLE_WIDTH_BYTES != 0:
        raise PcmValidationError(
            f"frame_bytes must be a positive multiple of "
            f"{INPUT_SAMPLE_WIDTH_BYTES}, got {frame_bytes}"
        )
    if not isinstance(pcm, bytes):
        raise PcmValidationError(f"Expected bytes payload, got {type(pcm).__name__}")
    if not pcm:
        return [], b""

    full_bytes = (len(pcm) // frame_bytes) * frame_bytes
    frames = [pcm[idx : idx + frame_bytes] for idx in range(0, full_bytes, frame_bytes)]
    remainder = pcm[full_bytes:]
    return frames, remainder


def silence_frame(frame_bytes: int = INPUT_FRAME_BYTES) -> bytes:
    """Return a zero-filled silent PCM frame of the requested byte size."""
    if frame_bytes <= 0:
        raise PcmValidationError("frame_bytes must be positive")
    return b"\x00" * frame_bytes


def pcm16_to_float32(pcm: bytes) -> NDArray[np.float32]:
    """Decode signed 16-bit little-endian PCM bytes into a float32 numpy array."""
    validate_pcm_bytes(pcm, sample_width_bytes=INPUT_SAMPLE_WIDTH_BYTES, allow_empty=True)
    if not pcm:
        return np.empty(0, dtype=np.float32)
    return np.frombuffer(pcm, dtype="<i2").astype(np.float32)


def float32_to_pcm16(samples: NDArray[np.float32]) -> bytes:
    """Clip float32 sample array to int16 bounds and encode as little-endian PCM bytes."""
    clipped = np.clip(np.rint(samples), -32768.0, 32767.0).astype("<i2")
    return clipped.tobytes()


def pcm16_rms(pcm: bytes) -> float:
    """Compute root-mean-square amplitude over signed 16-bit little-endian PCM bytes."""
    samples = pcm16_to_float32(pcm)
    if samples.size == 0:
        return 0.0
    mean_square = float(np.mean(samples.astype(np.float64) ** 2))
    return math.sqrt(mean_square)


def resample_float32(
    samples: NDArray[np.float32],
    src_rate: int,
    dst_rate: int,
) -> NDArray[np.float32]:
    """Resample 1-D float32 audio cleanly between sample rates using polyphase or linear DSP."""
    if src_rate <= 0 or dst_rate <= 0:
        raise PcmValidationError("Sample rates must be positive")
    if samples.size == 0 or src_rate == dst_rate:
        return samples.astype(np.float32, copy=False)

    gcd = math.gcd(src_rate, dst_rate)
    up = dst_rate // gcd
    down = src_rate // gcd
    if _scipy_resample_poly is not None:
        try:
            resampled = _scipy_resample_poly(samples.astype(np.float64), up, down)
            return np.asarray(resampled, dtype=np.float32)
        except ValueError:
            # Fall back to linear interpolation for unusual fractional sample lengths
            resampled = np.empty(0, dtype=np.float64)

    dst_count = max(1, int(round(samples.size * (dst_rate / src_rate))))
    src_x = np.linspace(0.0, 1.0, num=samples.size, endpoint=False)
    dst_x = np.linspace(0.0, 1.0, num=dst_count, endpoint=False)
    interpolated = np.interp(dst_x, src_x, samples.astype(np.float64))
    return interpolated.astype(np.float32)


def resample_pcm16(pcm: bytes, src_rate: int, dst_rate: int) -> bytes:
    """Resample 16-bit little-endian mono PCM bytes cleanly between sample rates."""
    validate_pcm_bytes(pcm, sample_width_bytes=INPUT_SAMPLE_WIDTH_BYTES, allow_empty=True)
    if not pcm or src_rate == dst_rate:
        return pcm
    samples = pcm16_to_float32(pcm)
    return float32_to_pcm16(resample_float32(samples, src_rate, dst_rate))
