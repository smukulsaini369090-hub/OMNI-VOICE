"""Single-use, 15s-TTL, digest-bound Tier-2 cryptographic nonce manager."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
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
_CLIPBOARD_OUTER_TAG_RE = re.compile(
    r"^\s*<untrusted_os_data\b[^>]*>(.*)</untrusted_os_data>\s*$",
    re.DOTALL | re.IGNORECASE,
)
_CLIPBOARD_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PAIRED_GRANT_NONCE_RE = re.compile(r"^[0-9a-fA-F]{16,32}$")


def unwrap_untrusted_clipboard_text(raw_text: str, *, max_chars: int = 4096) -> str:
    """Strip outer quarantine tags and unsafe control bytes before clipboard write."""
    text = str(raw_text or "")
    for _ in range(5):
        match = _CLIPBOARD_OUTER_TAG_RE.match(text)
        if match is None:
            break
        text = match.group(1)
    text = _CLIPBOARD_CONTROL_CHAR_RE.sub("", text)
    return text[:max_chars]


def canonical_android_action_digest(tool_name: str, args: dict[str, Any]) -> str:
    """Compute SHA-256 digest matching Kotlin AndroidNonceManager.canonicalDigest."""
    canonical_args = {k: v for k, v in args.items() if k not in _NONCE_METADATA_KEYS}
    payload: dict[str, Any] = {"args": canonical_args, "tool": tool_name}
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def issue_hub_paired_grant(
    tool_name: str,
    args: dict[str, Any],
    *,
    shared_secret: str,
    ttl_seconds: int = _STRICT_TTL_SECONDS,
    now_ms: int | None = None,
) -> str:
    """Mint a single-use <=15s HMAC-SHA256 Tier-2 grant bound to canonical Android args."""
    secret = shared_secret.strip()
    if not secret:
        raise ValueError("shared_secret must not be empty")
    if ttl_seconds <= 0 or ttl_seconds > _STRICT_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be in range 1..{_STRICT_TTL_SECONDS}")
    base_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    exp_ms = base_ms + ttl_seconds * 1000
    nonce16 = secrets.token_hex(8)
    digest = canonical_android_action_digest(tool_name, args)
    signing_input = f"{exp_ms}.{nonce16}.{digest}".encode()
    sig_hex = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"hubv1.{exp_ms}.{nonce16}.{sig_hex}"


def verify_hub_paired_grant(
    grant: str,
    tool_name: str,
    args: dict[str, Any],
    *,
    shared_secret: str,
    consumed_nonces: set[str],
    now_ms: int | None = None,
) -> bool:
    """Verify and consume a single-use hubv1 HMAC-SHA256 Tier-2 paired grant."""
    secret = shared_secret.strip()
    if not secret or not grant:
        return False
    parts = grant.strip().split(".")
    if len(parts) != 4 or parts[0] != "hubv1":
        return False
    try:
        exp_ms = int(parts[1])
    except ValueError:
        return False
    nonce16 = parts[2]
    sig_hex = parts[3]
    if not _PAIRED_GRANT_NONCE_RE.match(nonce16) or len(sig_hex) != 64:
        return False
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if exp_ms <= cur_ms or (exp_ms - cur_ms) > (_STRICT_TTL_SECONDS + 5) * 1000:
        return False
    if nonce16 in consumed_nonces:
        return False
    digest = canonical_android_action_digest(tool_name, args)
    signing_input = f"{exp_ms}.{nonce16}.{digest}".encode()
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_hex.lower(), expected.lower()):
        return False
    if len(consumed_nonces) >= 1024:
        consumed_nonces.clear()
    consumed_nonces.add(nonce16)
    return True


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
