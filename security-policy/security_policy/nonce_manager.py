"""Single-use, 15s-TTL, digest-bound Tier-2 cryptographic nonce manager."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from shared_contracts.security_types import (
    ConfirmationChallenge,
    ConfirmationOrigin,
    OsPlatform,
)

_ALLOWED_CONFIRMATION_ORIGINS: frozenset[ConfirmationOrigin] = frozenset(
    {
        ConfirmationOrigin.USER_MIC,
        ConfirmationOrigin.ANDROID_MIC,
    }
)
_NONCE_METADATA_KEYS: frozenset[str] = frozenset({"confirmationNonce", "confirmation_nonce"})
_STRICT_TTL_SECONDS = 15


def canonical_action_digest(
    tool_name: str,
    args: dict[str, Any],
    *,
    platform: OsPlatform | str | None = None,
) -> str:
    """Compute SHA-256 over canonical compact JSON of tool name, args, and optional platform."""
    canonical_args = {k: v for k, v in args.items() if k not in _NONCE_METADATA_KEYS}
    payload: dict[str, Any] = {"tool": tool_name, "args": canonical_args}
    if platform is not None:
        payload["platform"] = (
            platform.value if isinstance(platform, OsPlatform) else str(platform).strip().lower()
        )
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class _PendingChallenge:
    nonce: str
    action_digest: str
    tool_name: str
    issued_monotonic: float
    expires_monotonic: float


_MAX_PENDING_CHALLENGES = 64


class NonceManager:
    """Thread-safe CSPRNG confirmation nonce issuer and single-use verifier."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        max_pending: int = _MAX_PENDING_CHALLENGES,
    ) -> None:
        self._clock = clock
        self._wall_clock = wall_clock
        self._max_pending = max(1, int(max_pending))
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingChallenge] = {}

    @staticmethod
    def canonical_action_digest(
        tool_name: str,
        args: dict[str, Any],
        *,
        platform: OsPlatform | str | None = None,
    ) -> str:
        """Return canonical SHA-256 action digest for a tool call, arguments, and platform."""
        return canonical_action_digest(tool_name, args, platform=platform)

    def _prune_expired_locked(self, now: float) -> None:
        expired_keys = [k for k, entry in self._pending.items() if now > entry.expires_monotonic]
        for key in expired_keys:
            self._pending.pop(key, None)

    def issue(
        self,
        tool_name: str,
        args: dict[str, Any],
        summary: str,
        ttl_seconds: int = _STRICT_TTL_SECONDS,
        *,
        platform: OsPlatform | str | None = None,
    ) -> ConfirmationChallenge:
        """Mint a CSPRNG single-use ConfirmationChallenge bound to canonical action digest."""
        if ttl_seconds <= 0 or ttl_seconds > _STRICT_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be in range 1..{_STRICT_TTL_SECONDS}")

        nonce = secrets.token_urlsafe(16)
        digest = canonical_action_digest(tool_name, args, platform=platform)
        now_mono = self._clock()
        expires_mono = now_mono + float(ttl_seconds)
        expires_epoch_ms = max(0, int((self._wall_clock() + float(ttl_seconds)) * 1000))

        entry = _PendingChallenge(
            nonce=nonce,
            action_digest=digest,
            tool_name=tool_name,
            issued_monotonic=now_mono,
            expires_monotonic=expires_mono,
        )
        with self._lock:
            self._prune_expired_locked(now_mono)
            while len(self._pending) >= self._max_pending:
                oldest_key = next(iter(self._pending))
                self._pending.pop(oldest_key, None)
            self._pending[nonce] = entry

        return ConfirmationChallenge(
            nonce=nonce,
            action_digest=digest,
            tool_name=tool_name,
            summary=summary[:512],
            expires_at_epoch_ms=expires_epoch_ms,
            ttl_seconds=ttl_seconds if ttl_seconds == _STRICT_TTL_SECONDS else _STRICT_TTL_SECONDS,
        )

    def consume(
        self,
        nonce: str,
        tool_name: str,
        args: dict[str, Any],
        origin: ConfirmationOrigin,
        *,
        platform: OsPlatform | str | None = None,
    ) -> bool:
        """Atomically consume a nonce iff origin, TTL, tool, and digest all verify."""
        if not nonce:
            return False

        now_mono = self._clock()
        with self._lock:
            entry = self._pending.pop(nonce, None)
            self._prune_expired_locked(now_mono)

        if entry is None:
            return False
        if origin not in _ALLOWED_CONFIRMATION_ORIGINS:
            return False
        if now_mono > entry.expires_monotonic:
            return False
        if entry.tool_name != tool_name:
            return False

        expected_digest = canonical_action_digest(tool_name, args, platform=platform)
        return hmac.compare_digest(entry.action_digest, expected_digest)
