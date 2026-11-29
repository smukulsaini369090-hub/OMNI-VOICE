"""Thread-safe bounded PCM ring buffer with sub-50ms deterministic flush."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from audio_pipeline.wire_spec import OUTPUT_FRAME_BYTES, OUTPUT_SAMPLE_RATE, PcmValidationError


@dataclass(frozen=True, slots=True)
class FlushResult:
    """Metrics returned after flushing buffered playback audio."""

    flushed_bytes: int
    elapsed_ms: float


class RingBufferPCM:
    """Bounded thread-safe SPSC/MPSC byte ring buffer for 24 kHz PCM playback."""

    def __init__(
        self,
        capacity_bytes: int = 24000 * 2 * 4,
        sample_rate: int = OUTPUT_SAMPLE_RATE,
        *,
        pre_roll_bytes: int = 0,
        pre_roll_timeout_ms: float = 60.0,
    ) -> None:
        if capacity_bytes <= 0:
            raise ValueError(f"capacity_bytes must be positive, got {capacity_bytes}")
        if sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {sample_rate}")
        if pre_roll_bytes < 0 or pre_roll_bytes > capacity_bytes:
            raise ValueError(
                f"pre_roll_bytes must be in [0, {capacity_bytes}], got {pre_roll_bytes}"
            )

        self._capacity: int = capacity_bytes
        self._sample_rate: int = sample_rate
        self._pre_roll_bytes: int = int(pre_roll_bytes)
        self._pre_roll_timeout_s: float = max(0.01, float(pre_roll_timeout_ms) / 1000.0)
        self._pre_roll_active: bool = self._pre_roll_bytes > 0
        self._first_write_mono: float | None = None
        self._buf: bytearray = bytearray(capacity_bytes)
        self._zeros: bytes = bytes(capacity_bytes)
        self._head: int = 0
        self._tail: int = 0
        self._size: int = 0
        self._lock: threading.Lock = threading.Lock()

    @property
    def capacity_bytes(self) -> int:
        """Total ring buffer byte capacity."""
        return self._capacity

    @property
    def sample_rate(self) -> int:
        """Configured sample rate in Hz."""
        return self._sample_rate

    @property
    def free_bytes(self) -> int:
        """Remaining writable byte capacity."""
        with self._lock:
            return self._capacity - self._size

    def available_bytes(self) -> int:
        """Return number of buffered bytes currently ready for reading."""
        with self._lock:
            return self._size

    def available_ms(self) -> float:
        """Return buffered playback duration in milliseconds assuming 16-bit mono PCM."""
        bytes_per_ms = (self._sample_rate * 2) / 1000.0
        return self.available_bytes() / bytes_per_ms

    def write(self, data: bytes) -> int:
        """Write up to available free capacity without blocking; return bytes written."""
        if not isinstance(data, bytes):
            raise TypeError(f"Expected bytes payload, got {type(data).__name__}")
        if not data:
            return 0
        if len(data) % 2 != 0:
            raise PcmValidationError(
                f"PCM ring write must be 2-byte aligned, got {len(data)} bytes"
            )

        mv = memoryview(data)
        with self._lock:
            if self._size == 0 and self._pre_roll_bytes > 0:
                self._pre_roll_active = True
                self._first_write_mono = time.monotonic()
            free = self._capacity - self._size
            to_write = min(len(mv), free)
            to_write -= to_write % 2
            if to_write == 0:
                return 0

            first = min(to_write, self._capacity - self._tail)
            self._buf[self._tail : self._tail + first] = mv[:first]
            second = to_write - first
            if second > 0:
                self._buf[0:second] = mv[first:to_write]

            self._tail = (self._tail + to_write) % self._capacity
            self._size += to_write
            if self._pre_roll_active and self._size >= self._pre_roll_bytes:
                self._pre_roll_active = False
            return to_write

    def read(self, nbytes: int = OUTPUT_FRAME_BYTES) -> bytes:
        """Read up to nbytes from the ring buffer without blocking."""
        if nbytes < 0:
            raise ValueError(f"nbytes must be non-negative, got {nbytes}")
        if nbytes == 0:
            return b""

        with self._lock:
            if self._size == 0:
                return b""
            if self._pre_roll_active:
                timed_out = (
                    self._first_write_mono is not None
                    and (time.monotonic() - self._first_write_mono) >= self._pre_roll_timeout_s
                )
                if self._size < self._pre_roll_bytes and not timed_out:
                    return b""
                self._pre_roll_active = False

            to_read = min(nbytes, self._size)
            if to_read == 0:
                return b""

            first = min(to_read, self._capacity - self._head)
            second = to_read - first
            if second > 0:
                out = bytes(self._buf[self._head : self._head + first]) + bytes(
                    self._buf[0:second]
                )
            else:
                out = bytes(self._buf[self._head : self._head + first])

            self._head = (self._head + to_read) % self._capacity
            self._size -= to_read
            if self._size == 0 and self._pre_roll_bytes > 0:
                self._pre_roll_active = True
                self._first_write_mono = None
            return out

    def flush(self) -> FlushResult:
        """Immediately discard all buffered playback bytes and zero-clear state."""
        t0 = time.perf_counter()
        with self._lock:
            flushed = self._size
            self._head = 0
            self._tail = 0
            self._size = 0
            self._pre_roll_active = self._pre_roll_bytes > 0
            self._first_write_mono = None
            if flushed > 0:
                self._buf[:] = self._zeros
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return FlushResult(flushed_bytes=flushed, elapsed_ms=elapsed_ms)

    def clear(self) -> FlushResult:
        """Alias for flush() to clear all buffered audio immediately."""
        return self.flush()
