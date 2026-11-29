"""Deterministic 7-state Barge-In Finite State Machine for hands-free voice turns."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

import structlog

from audio_pipeline.ring_buffer import RingBufferPCM

logger = structlog.get_logger(__name__)


class VoiceState(StrEnum):
    """Explicit OMNI-VOICE interaction states from ARCHITECTURE.md Section 5.1."""

    IDLE_WAKEWORD = "IDLE_WAKEWORD"
    LISTENING = "LISTENING"
    STREAMING_AUDIO = "STREAMING_AUDIO"
    MODEL_SPEAKING = "MODEL_SPEAKING"
    BARGE_IN_FLUSH = "BARGE_IN_FLUSH"
    ASYNC_TOOL_RUNNING = "ASYNC_TOOL_RUNNING"
    FOLLOWUP_WINDOW = "FOLLOWUP_WINDOW"


class InvalidStateTransitionError(ValueError):
    """Raised when an illegal VoiceState transition is attempted."""


VALID_TRANSITIONS: Final[dict[VoiceState, frozenset[VoiceState]]] = {
    VoiceState.IDLE_WAKEWORD: frozenset({VoiceState.LISTENING}),
    VoiceState.LISTENING: frozenset({
        VoiceState.STREAMING_AUDIO,
        VoiceState.MODEL_SPEAKING,
        VoiceState.IDLE_WAKEWORD,
    }),
    VoiceState.STREAMING_AUDIO: frozenset({
        VoiceState.MODEL_SPEAKING,
        VoiceState.ASYNC_TOOL_RUNNING,
        VoiceState.FOLLOWUP_WINDOW,
        VoiceState.IDLE_WAKEWORD,
    }),
    VoiceState.MODEL_SPEAKING: frozenset({
        VoiceState.BARGE_IN_FLUSH,
        VoiceState.ASYNC_TOOL_RUNNING,
        VoiceState.FOLLOWUP_WINDOW,
        VoiceState.IDLE_WAKEWORD,
    }),
    VoiceState.BARGE_IN_FLUSH: frozenset({
        VoiceState.STREAMING_AUDIO,
        VoiceState.IDLE_WAKEWORD,
    }),
    VoiceState.ASYNC_TOOL_RUNNING: frozenset({
        VoiceState.MODEL_SPEAKING,
        VoiceState.BARGE_IN_FLUSH,
        VoiceState.FOLLOWUP_WINDOW,
        VoiceState.IDLE_WAKEWORD,
    }),
    VoiceState.FOLLOWUP_WINDOW: frozenset({
        VoiceState.STREAMING_AUDIO,
        VoiceState.MODEL_SPEAKING,
        VoiceState.IDLE_WAKEWORD,
    }),
}


@dataclass(frozen=True, slots=True)
class StateTransition:
    """Immutable audit record of a single FSM state transition."""

    previous_state: VoiceState
    next_state: VoiceState
    reason: str
    timestamp: float
    generation_id: int


@dataclass(frozen=True, slots=True)
class BargeInMetrics:
    """Latency and cancellation metrics produced by trigger_barge_in()."""

    flush_ms: float
    total_halt_ms: float
    within_budget: bool
    flushed_bytes: int
    generation_id: int
    transitions: tuple[StateTransition, ...]


class BargeInFsm:
    """Deterministic FSM coordinating wake, barge-in flush (<50ms/<100ms), and follow-up."""

    def __init__(
        self,
        followup_window_s: float = 10.0,
        ring_buffer: RingBufferPCM | None = None,
        on_halt_playback: Callable[[], Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
        *,
        prespeech_timeout_s: float = 5.0,
    ) -> None:
        if not (8.0 <= followup_window_s <= 12.0):
            raise ValueError(
                f"followup_window_s must be in [8.0, 12.0], got {followup_window_s}"
            )
        if prespeech_timeout_s <= 0.0:
            raise ValueError(
                f"prespeech_timeout_s must be positive, got {prespeech_timeout_s}"
            )

        self._followup_window_s: float = float(followup_window_s)
        self._prespeech_timeout_s: float = float(prespeech_timeout_s)
        self._ring_buffer: RingBufferPCM | None = ring_buffer
        self._on_halt_playback: Callable[[], Any] | None = on_halt_playback
        self._clock: Callable[[], float] = clock

        self._state: VoiceState = VoiceState.IDLE_WAKEWORD
        self._generation_id: int = 0
        self._followup_started_at: float | None = None
        self._listening_started_at: float | None = None
        self._lock: threading.RLock = threading.RLock()

    @property
    def state(self) -> VoiceState:
        """Current active VoiceState."""
        with self._lock:
            return self._state

    @property
    def generation_id(self) -> int:
        """Monotonic turn/cancellation generation id incremented on barge-in."""
        with self._lock:
            return self._generation_id

    @property
    def followup_window_s(self) -> float:
        """Configured follow-up listening timeout in seconds (8.0 to 12.0)."""
        return self._followup_window_s

    def set_on_halt_playback(self, callback: Callable[[], Any] | None) -> None:
        """Attach or replace the synchronous hardware playback halt callback cleanly."""
        with self._lock:
            self._on_halt_playback = callback

    def _apply_transition_locked(self, target: VoiceState, reason: str) -> StateTransition:
        allowed = VALID_TRANSITIONS[self._state]
        if target not in allowed:
            raise InvalidStateTransitionError(
                f"Illegal transition {self._state.value} -> {target.value}"
            )

        now = self._clock()
        prev = self._state
        self._state = target

        if target == VoiceState.FOLLOWUP_WINDOW:
            self._followup_started_at = now
        else:
            self._followup_started_at = None

        if target == VoiceState.LISTENING:
            self._listening_started_at = now
        else:
            self._listening_started_at = None

        return StateTransition(
            previous_state=prev,
            next_state=target,
            reason=reason,
            timestamp=now,
            generation_id=self._generation_id,
        )

    def transition(self, target: VoiceState, *, reason: str = "") -> StateTransition:
        """Execute a validated state transition and return a StateTransition record."""
        with self._lock:
            return self._apply_transition_locked(target, reason)

    def transition_if(
        self,
        allowed_sources: frozenset[VoiceState],
        target: VoiceState,
        *,
        reason: str = "",
    ) -> StateTransition | None:
        """Atomically transition to target only if current state is in allowed_sources."""
        with self._lock:
            if self._state not in allowed_sources:
                return None
            return self._apply_transition_locked(target, reason)

    def trigger_barge_in_if_active(
        self,
        *,
        reason: str = "user_barge_in",
    ) -> BargeInMetrics | None:
        """Atomically trigger barge-in only if speaking or executing async tools."""
        with self._lock:
            if self._state not in (VoiceState.MODEL_SPEAKING, VoiceState.ASYNC_TOOL_RUNNING):
                return None
            return self.trigger_barge_in(reason=reason)

    def trigger_barge_in(self, *, reason: str = "user_barge_in") -> BargeInMetrics:
        """Immediately flush playback ring (<50ms), halt DAC (<100ms), and resume streaming."""
        with self._lock:
            if self._state not in (VoiceState.MODEL_SPEAKING, VoiceState.ASYNC_TOOL_RUNNING):
                raise InvalidStateTransitionError(
                    f"Cannot trigger barge-in from state {self._state.value}"
                )

            t_start = time.perf_counter()
            tx_flush = self._apply_transition_locked(VoiceState.BARGE_IN_FLUSH, reason)

            flushed_bytes = 0
            flush_ms = 0.0
            if self._ring_buffer is not None:
                flush_res = self._ring_buffer.flush()
                flushed_bytes = flush_res.flushed_bytes
                flush_ms = flush_res.elapsed_ms

            if self._on_halt_playback is not None:
                try:
                    self._on_halt_playback()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("fsm.halt_playback_failed", error=str(exc))

            self._generation_id += 1
            tx_stream = self._apply_transition_locked(
                VoiceState.STREAMING_AUDIO,
                "barge_in_flushed",
            )
            total_halt_ms = (time.perf_counter() - t_start) * 1000.0
            within_budget = flush_ms < 50.0 and total_halt_ms < 100.0

            logger.info(
                "fsm.barge_in",
                generation_id=self._generation_id,
                flushed_bytes=flushed_bytes,
                flush_ms=round(flush_ms, 3),
                total_halt_ms=round(total_halt_ms, 3),
                within_budget=within_budget,
            )

            return BargeInMetrics(
                flush_ms=flush_ms,
                total_halt_ms=total_halt_ms,
                within_budget=within_budget,
                flushed_bytes=flushed_bytes,
                generation_id=self._generation_id,
                transitions=(tx_flush, tx_stream),
            )

    def check_followup_timeout(self) -> StateTransition | None:
        """Transition FOLLOWUP_WINDOW -> IDLE_WAKEWORD once 8-12s window expires."""
        with self._lock:
            if self._state != VoiceState.FOLLOWUP_WINDOW or self._followup_started_at is None:
                return None
            elapsed = self._clock() - self._followup_started_at
            if elapsed >= self._followup_window_s:
                return self._apply_transition_locked(
                    VoiceState.IDLE_WAKEWORD,
                    "followup_window_expired",
                )
            return None

    def check_prespeech_timeout(self) -> StateTransition | None:
        """Transition LISTENING -> IDLE_WAKEWORD if no speech onset occurs within timeout."""
        with self._lock:
            if self._state != VoiceState.LISTENING or self._listening_started_at is None:
                return None
            elapsed = self._clock() - self._listening_started_at
            if elapsed >= self._prespeech_timeout_s:
                return self._apply_transition_locked(
                    VoiceState.IDLE_WAKEWORD,
                    "prespeech_timeout",
                )
            return None

    def handle_sleep_phrase(self) -> StateTransition | None:
        """Return to IDLE_WAKEWORD cleanly from any active state, halting playback if needed."""
        with self._lock:
            if self._state == VoiceState.IDLE_WAKEWORD:
                return None

            if self._state in (VoiceState.MODEL_SPEAKING, VoiceState.ASYNC_TOOL_RUNNING):
                if self._ring_buffer is not None:
                    self._ring_buffer.flush()
                if self._on_halt_playback is not None and self._state == VoiceState.MODEL_SPEAKING:
                    try:
                        self._on_halt_playback()
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("fsm.halt_playback_failed", error=str(exc))
                self._generation_id += 1

            return self._apply_transition_locked(VoiceState.IDLE_WAKEWORD, "sleep_phrase")
