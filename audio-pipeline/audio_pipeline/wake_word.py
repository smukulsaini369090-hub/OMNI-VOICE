"""Local wake-word detection engine and sleep-phrase matcher with zero network calls."""

from __future__ import annotations

import importlib
import importlib.util
import re
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import numpy as np
import structlog
from pydantic import BaseModel, ConfigDict, Field, field_validator

from audio_pipeline.wire_spec import (
    INPUT_FRAME_BYTES,
    pcm16_rms,
    pcm16_to_float32,
    slice_pcm_frames,
    validate_input_frame,
    validate_pcm_bytes,
)

logger = structlog.get_logger(__name__)


_DEFAULT_FALLBACK_WAKE_LABEL = "Hey OMNI"
_MODEL_VERSION_SUFFIX_RE = re.compile(r"(?:[_\-\s]*v\d+(?:\.\d+)*)$", re.IGNORECASE)
_MODEL_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")


def format_wake_phrase_label(
    model_paths: Sequence[Path | str],
    *,
    energy_fallback: bool = False,
) -> str:
    """Resolve an honest human-readable wake phrase from loaded ONNX filenames."""
    if energy_fallback:
        return _DEFAULT_FALLBACK_WAKE_LABEL
    phrases: list[str] = []
    seen: set[str] = set()
    for raw_item in model_paths:
        raw_str = str(raw_item).strip()
        if not raw_str:
            continue
        basename = raw_str.replace("\\", "/").rsplit("/", 1)[-1]
        if basename.lower().endswith(".onnx"):
            basename = basename[:-5]
        basename = _MODEL_VERSION_SUFFIX_RE.sub("", basename)
        cleaned = _MODEL_NON_ALNUM_RE.sub(" ", basename).strip()
        if not cleaned:
            continue
        display = " ".join(part.title() for part in cleaned.split())
        key = display.lower()
        if key not in seen:
            seen.add(key)
            phrases.append(display)
        if len(phrases) >= 2:
            break
    if not phrases:
        return _DEFAULT_FALLBACK_WAKE_LABEL
    return ", ".join(phrases)


def _normalize_phrases(phrases: Sequence[str]) -> tuple[str, ...]:
    cleaned = tuple(p.strip().lower() for p in phrases if p.strip())
    if not cleaned:
        raise ValueError("Phrase tuple must contain at least one non-empty phrase")
    return cleaned


class WakeWordConfig(BaseModel):
    """Configuration for local wake-word trigger thresholds, phrases, and cooldown."""

    model_config = ConfigDict(strict=True, extra="forbid")

    wake_phrases: tuple[str, ...] = ("hey omni", "omni")
    sleep_phrases: tuple[str, ...] = ("go to sleep", "standby")
    threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    cooldown_ms: int = Field(default=1500, ge=0)
    window_frames: int = Field(default=4, ge=1, le=20)

    @field_validator("wake_phrases", "sleep_phrases")
    @classmethod
    def _validate_phrases(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _normalize_phrases(value)


@runtime_checkable
class WakeWordBackend(Protocol):
    """Protocol for local wake-word confidence scoring over PCM audio windows."""

    def score(self, pcm_window: bytes) -> dict[str, float]:
        """Return mapping from wake phrase label to confidence in [0.0, 1.0]."""
        ...


@dataclass(frozen=True, slots=True)
class WakeWordDetection:
    """Result of evaluating one frame/window against the wake-word engine."""

    detected: bool
    phrase: str | None
    confidence: float
    in_cooldown: bool


class EnergyFeatureWakeBackend:
    """Deterministic zero-network energy & zero-crossing wake scorer for CI/fallback."""

    def __init__(
        self,
        wake_phrases: tuple[str, ...] = ("hey omni", "omni"),
        *,
        activation_rms: float = 3500.0,
    ) -> None:
        self._wake_phrases: tuple[str, ...] = _normalize_phrases(wake_phrases)
        self._activation_rms: float = max(100.0, activation_rms)

    @property
    def active_wake_phrase(self) -> str:
        """Honest fallback phrase label when running without a loaded ONNX model."""
        return format_wake_phrase_label((), energy_fallback=True)

    def score(self, pcm_window: bytes) -> dict[str, float]:
        """Score local acoustic energy and voice-band zero-crossing density in [0.0, 1.0]."""
        validate_pcm_bytes(pcm_window, allow_empty=False)
        rms = pcm16_rms(pcm_window)
        if rms <= 1.0:
            return {phrase: 0.0 for phrase in self._wake_phrases}

        samples = pcm16_to_float32(pcm_window)
        if samples.size < 2:
            return {phrase: 0.0 for phrase in self._wake_phrases}

        crossings = int(np.sum((samples[:-1] >= 0.0) != (samples[1:] >= 0.0)))
        zcr = crossings / float(samples.size - 1)
        # Voice-band frames exhibit moderate ZCR (~0.02..0.28)
        zcr_weight = 1.0 if 0.015 <= zcr <= 0.35 else 0.35
        energy_score = min(1.0, (rms / self._activation_rms) * 0.65 * zcr_weight)
        return {phrase: round(energy_score, 6) for phrase in self._wake_phrases}


class OpenWakeWordOnnxBackend:
    """Optional local openWakeWord ONNX backend; never downloads models over network."""

    prefers_streaming_frames: bool = True

    def __init__(
        self,
        model_paths: Sequence[Path | str] | None = None,
        wake_phrases: tuple[str, ...] = ("hey omni", "omni"),
        *,
        fallback_backend: WakeWordBackend | None = None,
        melspec_model_path: Path | str | None = None,
        embedding_model_path: Path | str | None = None,
    ) -> None:
        self._wake_phrases: tuple[str, ...] = _normalize_phrases(wake_phrases)
        self._fallback: WakeWordBackend = fallback_backend or EnergyFeatureWakeBackend(
            wake_phrases=self._wake_phrases
        )
        self._model: Any | None = None
        self._loaded_model_paths: tuple[Path, ...] = ()
        self._last_error: str | None = None
        self._pcm_chunk_buffer = bytearray()
        self._last_scores: dict[str, float] = {p: 0.0 for p in self._wake_phrases}
        self._degraded: bool = False
        self._consecutive_errors: int = 0

        resolved_paths = [Path(p) for p in (model_paths or ()) if Path(p).is_file()]
        if not resolved_paths:
            self._last_error = "No local openWakeWord ONNX models provided; using local fallback"
            return

        if importlib.util.find_spec("openwakeword") is None:
            self._last_error = "openwakeword package not installed; using local fallback"
            return

        model_dir = resolved_paths[0].parent
        mel_candidate = (
            Path(melspec_model_path)
            if melspec_model_path
            else (model_dir / "melspectrogram.onnx")
        )
        emb_candidate = (
            Path(embedding_model_path)
            if embedding_model_path
            else (model_dir / "embedding_model.onnx")
        )

        # Prevent openwakeword from attempting runtime network/external model resolution offline.
        if not (mel_candidate.is_file() and emb_candidate.is_file()):
            self._last_error = (
                "Local openWakeWord preprocessor ONNX models missing in model directory; "
                "using local fallback"
            )
            logger.warning(
                "wake_word.preprocessors_missing",
                model_dir=str(model_dir),
            )
            return

        model_kwargs: dict[str, Any] = {
            "melspec_model_path": str(mel_candidate),
            "embedding_model_path": str(emb_candidate),
        }

        try:
            oww_module = importlib.import_module("openwakeword.model")
            model_cls = oww_module.Model
            self._model = model_cls(
                wakeword_models=[str(p) for p in resolved_paths],
                inference_framework="onnx",
                **model_kwargs,
            )
            self._loaded_model_paths = tuple(resolved_paths)
            self._last_error = None
        except Exception as exc:
            self._model = None
            self._loaded_model_paths = ()
            self._last_error = f"Failed to initialize openWakeWord local ONNX model: {exc}"
            logger.warning("wake_word.openwakeword_init_failed", error=str(exc))

    @property
    def available(self) -> bool:
        """Return True only when openWakeWord ONNX is loaded locally."""
        return self._model is not None and not self._degraded

    @property
    def active_wake_phrase(self) -> str:
        """Return human-readable phrase for loaded ONNX model(s), or honest fallback label."""
        return format_wake_phrase_label(
            self._loaded_model_paths,
            energy_fallback=not self.available,
        )

    @property
    def last_error(self) -> str | None:
        """Return initialization/fallback diagnostic message if unavailable."""
        return self._last_error

    def reset(self) -> None:
        """Reset buffered PCM frames, cached wake scores, and openWakeWord state."""
        self._pcm_chunk_buffer.clear()
        self._last_scores = {p: 0.0 for p in self._wake_phrases}
        if self._model is not None and hasattr(self._model, "reset"):
            self._model.reset()
        if self._model is not None and self._consecutive_errors < 3:
            self._degraded = False

    def score(self, pcm_window: bytes) -> dict[str, float]:
        """Predict local wake-word confidences without any network communication."""
        validate_pcm_bytes(pcm_window, allow_empty=False)
        if self._model is None or self._degraded:
            return self._fallback.score(pcm_window)

        self._pcm_chunk_buffer.extend(pcm_window)
        block_bytes = INPUT_FRAME_BYTES * 4  # 1280 samples (80 ms)
        if len(self._pcm_chunk_buffer) < block_bytes:
            return dict(self._last_scores)

        try:
            latest = dict(self._last_scores)
            while len(self._pcm_chunk_buffer) >= block_bytes:
                chunk = bytes(self._pcm_chunk_buffer[:block_bytes])
                del self._pcm_chunk_buffer[:block_bytes]
                audio_i16 = np.frombuffer(chunk, dtype="<i2")
                prediction: dict[str, float] = self._model.predict(audio_i16)
                latest = {
                    str(label).lower(): max(0.0, min(1.0, float(val)))
                    for label, val in prediction.items()
                }
            self._last_scores = latest
            self._consecutive_errors = 0
            return dict(latest)
        except Exception as exc:
            self._last_error = f"openWakeWord inference failed: {exc}"
            self._consecutive_errors += 1
            self._degraded = True
            self._pcm_chunk_buffer.clear()
            self._last_scores = {p: 0.0 for p in self._wake_phrases}
            logger.warning("wake_word.openwakeword_predict_failed", error=str(exc))
            if self._consecutive_errors >= 3:
                self._model = None
            return self._fallback.score(pcm_window)


class WakeWordEngine:
    """Sliding-window local wake-word engine with cooldown and sleep-phrase matching."""

    def __init__(
        self,
        config: WakeWordConfig | None = None,
        backend: WakeWordBackend | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config: WakeWordConfig = config or WakeWordConfig()
        self._backend: WakeWordBackend = backend or EnergyFeatureWakeBackend(
            wake_phrases=self._config.wake_phrases
        )
        self._clock: Callable[[], float] = clock
        self._window: deque[bytes] = deque(maxlen=self._config.window_frames)
        self._last_trigger_at: float | None = None
        self._sleep_patterns: tuple[re.Pattern[str], ...] = self._compile_phrase_patterns(
            self._config.sleep_phrases
        )
        self._wake_patterns: tuple[re.Pattern[str], ...] = self._compile_phrase_patterns(
            self._config.wake_phrases
        )

    @staticmethod
    def _compile_phrase_patterns(phrases: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
        return tuple(
            re.compile(rf"(?<!\w){re.escape(phrase)}(?!\w)", re.IGNORECASE)
            for phrase in phrases
        )

    @property
    def config(self) -> WakeWordConfig:
        """Active wake-word configuration."""
        return self._config

    @property
    def active_wake_phrase(self) -> str:
        """Return honest human-readable phrase matching the active backend."""
        raw_label = getattr(self._backend, "active_wake_phrase", None)
        if isinstance(raw_label, str) and raw_label.strip():
            return raw_label.strip()
        return format_wake_phrase_label((), energy_fallback=True)

    def reset(self) -> None:
        """Clear buffered sliding frames and cooldown timestamp."""
        self._window.clear()
        self._last_trigger_at = None
        reset_fn = getattr(self._backend, "reset", None)
        if callable(reset_fn):
            reset_fn()

    def matches_sleep_phrase(self, transcript: str) -> bool:
        """Return True if normalized transcript contains a configured voice sleep phrase."""
        normalized = re.sub(r"[^\w\s]", " ", transcript).strip()
        if not normalized:
            return False
        normalized = re.sub(r"\s+", " ", normalized)
        return any(pattern.search(normalized) is not None for pattern in self._sleep_patterns)

    def matches_wake_phrase(self, transcript: str) -> bool:
        """Return True if normalized transcript contains a configured wake phrase."""
        normalized = re.sub(r"[^\w\s]", " ", transcript).strip()
        if not normalized:
            return False
        normalized = re.sub(r"\s+", " ", normalized)
        return any(pattern.search(normalized) is not None for pattern in self._wake_patterns)

    def _is_in_cooldown(self, now: float) -> bool:
        if self._last_trigger_at is None or self._config.cooldown_ms == 0:
            return False
        elapsed_ms = (now - self._last_trigger_at) * 1000.0
        return elapsed_ms < float(self._config.cooldown_ms)

    def process_frame(self, pcm_frame: bytes) -> WakeWordDetection:
        """Append a 640-byte 20 ms frame to the 80 ms sliding window and evaluate wake score."""
        validate_input_frame(pcm_frame)
        self._window.append(pcm_frame)
        if getattr(self._backend, "prefers_streaming_frames", False):
            scores = self._backend.score(pcm_frame)
        else:
            window_bytes = b"".join(self._window)
            scores = self._backend.score(window_bytes)

        best_phrase: str | None = None
        best_conf = 0.0
        for phrase, score in scores.items():
            clamped = max(0.0, min(1.0, float(score)))
            if clamped > best_conf:
                best_conf = clamped
                best_phrase = phrase

        now = self._clock()
        in_cooldown = self._is_in_cooldown(now)
        if best_conf >= self._config.threshold and best_phrase is not None:
            if in_cooldown:
                return WakeWordDetection(
                    detected=False,
                    phrase=best_phrase,
                    confidence=best_conf,
                    in_cooldown=True,
                )
            self._last_trigger_at = now
            return WakeWordDetection(
                detected=True,
                phrase=best_phrase,
                confidence=best_conf,
                in_cooldown=False,
            )

        return WakeWordDetection(
            detected=False,
            phrase=best_phrase,
            confidence=best_conf,
            in_cooldown=in_cooldown,
        )

    def process_audio(self, pcm: bytes) -> WakeWordDetection:
        """Slice arbitrary aligned PCM into 640-byte frames and return highest detection."""
        validate_pcm_bytes(pcm, allow_empty=False)
        frames, _ = slice_pcm_frames(pcm, INPUT_FRAME_BYTES)
        if not frames:
            return WakeWordDetection(
                detected=False,
                phrase=None,
                confidence=0.0,
                in_cooldown=self._is_in_cooldown(self._clock()),
            )
        last = WakeWordDetection(detected=False, phrase=None, confidence=0.0, in_cooldown=False)
        for frame in frames:
            det = self.process_frame(frame)
            if det.detected:
                return det
            last = det
        return last
