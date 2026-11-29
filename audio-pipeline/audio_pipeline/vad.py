"""Voice Activity Detection (Silero ONNX + energy fallback) with endpointing."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import numpy as np
import onnxruntime as ort
import structlog
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field, model_validator

from audio_pipeline.wire_spec import (
    INPUT_FRAME_MS,
    INPUT_SAMPLE_RATE,
    pcm16_rms,
    pcm16_to_float32,
    validate_input_frame,
)

logger = structlog.get_logger(__name__)


class VadConfig(BaseModel):
    """Configuration for VAD speech threshold, endpointing window, and hangover."""

    model_config = ConfigDict(strict=True, extra="forbid")

    threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    sample_rate: int = Field(default=INPUT_SAMPLE_RATE)
    endpointing_ms: int = Field(default=600, ge=200)
    hangover_frames: int = Field(default=3, ge=0)
    frame_ms: int = Field(default=INPUT_FRAME_MS, gt=0)
    min_endpointing_ms: int = Field(default=500, ge=200)
    max_endpointing_ms: int = Field(default=750, ge=200)

    @model_validator(mode="after")
    def _validate_bounds(self) -> VadConfig:
        if self.sample_rate not in (8000, 16000):
            raise ValueError(f"sample_rate must be 8000 or 16000, got {self.sample_rate}")
        if self.min_endpointing_ms > self.max_endpointing_ms:
            raise ValueError("min_endpointing_ms cannot exceed max_endpointing_ms")
        if not (self.min_endpointing_ms <= self.endpointing_ms <= self.max_endpointing_ms):
            raise ValueError(
                f"endpointing_ms ({self.endpointing_ms}) must lie within "
                f"[{self.min_endpointing_ms}, {self.max_endpointing_ms}]"
            )
        return self


@runtime_checkable
class VadBackend(Protocol):
    """Protocol for frame-level speech probability scoring backends."""

    def score(self, pcm_frame: bytes) -> float:
        """Return speech probability in [0.0, 1.0] for one 16kHz 20ms PCM frame."""
        ...


class EnergyFallbackVadBackend:
    """Deterministic log-RMS speech energy backend for CI and fallback operation."""

    def __init__(
        self,
        *,
        speech_midpoint_rms: float = 900.0,
        slope: float = 4.0,
    ) -> None:
        if speech_midpoint_rms <= 1.0:
            raise ValueError("speech_midpoint_rms must be > 1.0")
        self._midpoint_log10: float = math.log10(speech_midpoint_rms)
        self._slope: float = slope

    def score(self, pcm_frame: bytes) -> float:
        """Score one 640-byte PCM frame into [0.0, 1.0] via log-RMS logistic curve."""
        validate_input_frame(pcm_frame)
        rms = pcm16_rms(pcm_frame)
        if rms <= 0.0:
            return 0.0
        exponent = -self._slope * (math.log10(max(rms, 1.0)) - self._midpoint_log10)
        exponent = max(-40.0, min(40.0, exponent))
        prob = 1.0 / (1.0 + math.exp(exponent))
        return max(0.0, min(1.0, prob))


SessionFactory = Callable[[str, list[str] | None], Any]


class SileroOnnxVadBackend:
    """Silero ONNX VAD backend using onnxruntime with graceful fallback on errors."""

    def __init__(
        self,
        model_path: Path | str | None = None,
        sample_rate: int = INPUT_SAMPLE_RATE,
        *,
        session_factory: SessionFactory | None = None,
        fallback_backend: VadBackend | None = None,
    ) -> None:
        self._sample_rate: int = sample_rate
        self._fallback: VadBackend = fallback_backend or EnergyFallbackVadBackend()
        self._session: Any | None = None
        self._input_names: set[str] = set()
        self._state: NDArray[np.float32] = np.zeros((2, 1, 128), dtype=np.float32)
        self._h: NDArray[np.float32] = np.zeros((2, 1, 64), dtype=np.float32)
        self._c: NDArray[np.float32] = np.zeros((2, 1, 64), dtype=np.float32)
        self._last_error: str | None = None

        if model_path is None:
            self._last_error = "No Silero ONNX model path supplied; using fallback VAD"
            return

        resolved = Path(model_path)
        if not resolved.is_file():
            self._last_error = f"Silero ONNX model file not found: {resolved}"
            logger.warning("vad.silero_model_missing", model_path=str(resolved))
            return

        factory = session_factory or self._default_session_factory
        try:
            session = factory(str(resolved), ["CPUExecutionProvider"])
            inputs = session.get_inputs()
            self._input_names = {str(node.name) for node in inputs}
            self._session = session
            self._last_error = None
        except Exception as exc:
            self._session = None
            self._last_error = f"Failed to initialize Silero ONNX session: {exc}"
            logger.warning(
                "vad.silero_init_failed",
                model_path=str(resolved),
                error=str(exc),
            )

    @staticmethod
    def _default_session_factory(path: str, providers: list[str] | None) -> Any:
        return ort.InferenceSession(path, providers=providers)

    @property
    def onnx_loaded(self) -> bool:
        """Return True when an onnxruntime session is initialized and active."""
        return self._session is not None

    @property
    def using_fallback(self) -> bool:
        """Return True when scoring delegates to the fallback backend."""
        return self._session is None

    @property
    def last_error(self) -> str | None:
        """Return the last load or runtime diagnostic message if fallback is active."""
        return self._last_error

    def reset_states(self) -> None:
        """Reset recurrent hidden state tensors between utterances."""
        self._state = np.zeros((2, 1, 128), dtype=np.float32)
        self._h = np.zeros((2, 1, 64), dtype=np.float32)
        self._c = np.zeros((2, 1, 64), dtype=np.float32)

    def score(self, pcm_frame: bytes) -> float:
        """Run Silero ONNX inference on one 640-byte frame, falling back cleanly on error."""
        validate_input_frame(pcm_frame)
        if self._session is None:
            return self._fallback.score(pcm_frame)

        samples = (pcm16_to_float32(pcm_frame) / 32768.0).reshape(1, -1)
        feeds: dict[str, Any] = {"input": samples}
        if "sr" in self._input_names:
            feeds["sr"] = np.array(self._sample_rate, dtype=np.int64)
        if "state" in self._input_names:
            feeds["state"] = self._state
        if "h" in self._input_names and "c" in self._input_names:
            feeds["h"] = self._h
            feeds["c"] = self._c

        try:
            outputs: list[Any] = self._session.run(None, feeds)
            raw_prob = float(np.asarray(outputs[0], dtype=np.float32).reshape(-1)[0])
            if "state" in self._input_names and len(outputs) >= 2:
                self._state = np.asarray(outputs[1], dtype=np.float32)
            elif "h" in self._input_names and len(outputs) >= 3:
                self._h = np.asarray(outputs[1], dtype=np.float32)
                self._c = np.asarray(outputs[2], dtype=np.float32)
            return max(0.0, min(1.0, raw_prob))
        except Exception as exc:
            self._last_error = f"Silero ONNX inference failed: {exc}"
            logger.warning("vad.silero_inference_failed", error=str(exc))
            self._session = None
            return self._fallback.score(pcm_frame)


@dataclass(frozen=True, slots=True)
class VadEvent:
    """Frame-level VAD state decision emitted by VadDetector."""

    speech_active: bool
    just_started: bool
    just_ended: bool
    probability: float
    silence_ms: float = 0.0
    frame_index: int = 0


class VadDetector:
    """Stateful endpointing VAD tracking speech onset, hangover, and EOS silence."""

    def __init__(
        self,
        config: VadConfig | None = None,
        backend: VadBackend | None = None,
    ) -> None:
        self._config: VadConfig = config or VadConfig()
        self._backend: VadBackend = backend or EnergyFallbackVadBackend()
        self._speech_active: bool = False
        self._silence_ms: float = 0.0
        self._hangover_remaining: int = 0
        self._frame_index: int = 0

    @property
    def config(self) -> VadConfig:
        """Active VAD configuration."""
        return self._config

    @property
    def speech_active(self) -> bool:
        """Whether speech is currently considered active."""
        return self._speech_active

    def reset(self) -> None:
        """Reset speech state, endpointing timers, and Silero hidden states if applicable."""
        self._speech_active = False
        self._silence_ms = 0.0
        self._hangover_remaining = 0
        self._frame_index = 0
        if isinstance(self._backend, SileroOnnxVadBackend):
            self._backend.reset_states()

    def process_frame(self, pcm_frame: bytes) -> VadEvent:
        """Score a 20 ms 16 kHz PCM frame and update onset/endpointing state."""
        validate_input_frame(pcm_frame)
        self._frame_index += 1
        prob = max(0.0, min(1.0, float(self._backend.score(pcm_frame))))
        is_speech = prob >= self._config.threshold

        just_started = False
        just_ended = False

        if not self._speech_active:
            if is_speech:
                self._speech_active = True
                just_started = True
                self._silence_ms = 0.0
                self._hangover_remaining = self._config.hangover_frames
        elif is_speech:
            self._silence_ms = 0.0
            self._hangover_remaining = self._config.hangover_frames
        else:
            self._silence_ms += float(self._config.frame_ms)
            if self._hangover_remaining > 0:
                self._hangover_remaining -= 1
            if (
                self._hangover_remaining == 0
                and self._silence_ms >= float(self._config.endpointing_ms)
            ):
                self._speech_active = False
                just_ended = True
                self._silence_ms = 0.0

        return VadEvent(
            speech_active=self._speech_active,
            just_started=just_started,
            just_ended=just_ended,
            probability=prob,
            silence_ms=self._silence_ms,
            frame_index=self._frame_index,
        )
