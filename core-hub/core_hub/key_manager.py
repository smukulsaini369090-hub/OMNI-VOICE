"""Self-healing Gemini API key pool manager with OCR repair and exponential cooldown failover."""

from __future__ import annotations

import asyncio
import os
import threading
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol, runtime_checkable

import structlog
from google import genai

_LOGGER = structlog.get_logger(__name__)

DEFAULT_GEMINI_API_VERSION = "v1beta"
COOLDOWN_SCHEDULE_S: tuple[float, ...] = (60.0, 300.0, 900.0)


def build_genai_client(
    api_key: str | None = None,
    *,
    api_version: str = DEFAULT_GEMINI_API_VERSION,
) -> genai.Client:
    """Instantiate google.genai.Client pinned to v1beta so Live & bidi models are reachable."""
    return genai.Client(api_key=api_key, http_options={"api_version": api_version})

_PERMANENT_KEY_ERROR_MARKERS: tuple[str, ...] = (
    "API_KEY_INVALID",
    "API KEY NOT VALID",
    "ACCESS_TOKEN_TYPE_UNSUPPORTED",
)

_RECOVERABLE_KEY_ERROR_MARKERS: tuple[str, ...] = (
    "RESOURCE_EXHAUSTED",
    "RATE_LIMIT",
    "QUOTA",
    "UNAUTHENTICATED",
    "PERMISSION_DENIED",
    "UNAVAILABLE",
    "DEADLINE_EXCEEDED",
)


class KeyHealthState(StrEnum):
    """Lifecycle states of a candidate API key in the rotation pool."""

    UNPROBED = "UNPROBED"
    HEALTHY = "HEALTHY"
    COOLDOWN = "COOLDOWN"
    DISABLED = "DISABLED"


@dataclass(frozen=True, slots=True)
class KeyProbeOutcome:
    """Result of probing a single candidate API key against Gemini."""

    ok: bool
    status_code: int | None = None
    error_code: str = ""
    message: str = ""
    permanent: bool = False


@dataclass(frozen=True, slots=True)
class KeyHealthSnapshot:
    """Secret-safe masked status snapshot for one managed API key."""

    masked_key: str
    state: KeyHealthState
    repaired_from_ocr: bool
    cooldown_remaining_s: float
    failure_count: int
    last_error: str | None = None


@dataclass(frozen=True, slots=True)
class FailoverOutcome:
    """Result returned by report_failure() after key demotion and rotation."""

    rotated: bool
    previous_key_masked: str
    next_key_masked: str | None
    all_keys_exhausted: bool
    cooldown_seconds: float | None = None


@dataclass(slots=True)
class _KeyEntry:
    raw_key: str
    masked_key: str
    repaired_from_ocr: bool
    state: KeyHealthState = KeyHealthState.UNPROBED
    failure_count: int = 0
    cooldown_step: int = 0
    cooldown_until: float = 0.0
    needs_recovery_probe: bool = False
    last_error: str | None = None


KeyProbeFn = Callable[[str], Awaitable[KeyProbeOutcome]]


@runtime_checkable
class VaultKeyProviderProtocol(Protocol):
    """Protocol implemented by EncryptedSecretVault to feed encrypted keys safely."""

    def get_raw_keys(self) -> list[str]: ...


def mask_api_key(raw_key: str) -> str:
    """Return a masked key representation preserving only first 6 and last 4 characters."""
    cleaned = raw_key.strip()
    if len(cleaned) <= 10:
        return "***"
    return f"{cleaned[:6]}...{cleaned[-4:]}"


def normalize_and_repair_key(raw_key: str) -> tuple[str, bool]:
    """Normalize whitespace/quotes and auto-repair common OCR 'Alza' -> 'AIza' typos."""
    cleaned = raw_key.strip().strip('"').strip("'")
    if cleaned.startswith("Alza"):
        return f"AIza{cleaned[4:]}", True
    return cleaned, False


def collect_candidate_keys(
    raw_keys: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    extra_keys: Sequence[str] | None = None,
) -> list[tuple[str, bool]]:
    """Collect, auto-repair, and deduplicate candidate Gemini keys cleanly."""
    tokens: list[str] = []
    if raw_keys is not None:
        tokens.extend(raw_keys)
    else:
        source_env = os.environ if env is None else env
        pool_raw = source_env.get("GEMINI_API_KEYS", "")
        single_raw = source_env.get("GEMINI_API_KEY", "")
        if pool_raw:
            tokens.extend(pool_raw.split(","))
        if single_raw:
            tokens.append(single_raw)
    if extra_keys:
        tokens.extend(extra_keys)

    deduped: dict[str, bool] = {}
    for token in tokens:
        repaired_key, was_repaired = normalize_and_repair_key(token)
        if not repaired_key:
            continue
        deduped[repaired_key] = deduped.get(repaired_key, False) or was_repaired
    return list(deduped.items())


def _extract_status_code(exc: BaseException) -> int | None:
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    return None


def _classify_exception(exc: BaseException) -> KeyProbeOutcome:
    status_code = _extract_status_code(exc)
    detail = f"{type(exc).__name__}: {exc}".upper()
    permanent = any(marker in detail for marker in _PERMANENT_KEY_ERROR_MARKERS)
    error_code = "UNKNOWN"
    for marker in (*_PERMANENT_KEY_ERROR_MARKERS, *_RECOVERABLE_KEY_ERROR_MARKERS):
        if marker in detail:
            error_code = marker.replace(" ", "_")
            break
    return KeyProbeOutcome(
        ok=False,
        status_code=status_code,
        error_code=error_code,
        message=type(exc).__name__,
        permanent=permanent,
    )


async def default_sdk_key_probe(api_key: str) -> KeyProbeOutcome:
    """Probe one candidate key with google-genai Client(api_key=...) (never Bearer header)."""
    client = build_genai_client(api_key)
    try:
        pager = await client.aio.models.list(config={"page_size": 5})
        async for _ in pager:
            break
        return KeyProbeOutcome(ok=True, status_code=200, message="OK")
    except Exception as exc:  # noqa: BLE001 - network & SDK raise heterogeneous errors
        return _classify_exception(exc)
    finally:
        aio_obj = getattr(client, "aio", None)
        aclose_fn = getattr(aio_obj, "aclose", None) if aio_obj is not None else None
        try:
            if callable(aclose_fn):
                await aclose_fn()
        finally:
            close_fn = getattr(client, "close", None)
            if callable(close_fn):
                close_fn()


def _is_permanent_failure(status_code: int | None, error_code: str, message: str) -> bool:
    upper = f"{error_code} {message}".upper()
    if any(marker in upper for marker in _PERMANENT_KEY_ERROR_MARKERS):
        return True
    return status_code == 400 and "INVALID" in upper


class ApiKeyManager:
    """Thread-safe multi-key rotation pool with startup probing, cooldowns, and hot-reload."""

    def __init__(
        self,
        raw_keys: Sequence[str] | None = None,
        *,
        probe_fn: KeyProbeFn | None = None,
        clock: Callable[[], float] = time.monotonic,
        cooldown_schedule_s: tuple[float, ...] = COOLDOWN_SCHEDULE_S,
        dotenv_path: Path | None = None,
        vault: VaultKeyProviderProtocol | None = None,
    ) -> None:
        self._probe_fn: KeyProbeFn = probe_fn or default_sdk_key_probe
        self._clock = clock
        self._cooldown_schedule_s = cooldown_schedule_s or COOLDOWN_SCHEDULE_S
        self._dotenv_path = dotenv_path
        self._vault: VaultKeyProviderProtocol | None = vault
        self._explicit_raw_keys: list[str] | None = list(raw_keys) if raw_keys is not None else None
        self._lock = threading.RLock()
        self._entries: list[_KeyEntry] = []
        self._active_index: int = 0
        self._load_entries(collect_candidate_keys(raw_keys, extra_keys=self._read_vault_keys()))

    @property
    def vault(self) -> VaultKeyProviderProtocol | None:
        """Return attached EncryptedSecretVault instance if configured."""
        return self._vault

    def attach_vault(self, vault: VaultKeyProviderProtocol | None) -> None:
        """Attach an EncryptedSecretVault instance and merge any stored keys cleanly."""
        self._vault = vault
        base = self._explicit_raw_keys if self._explicit_raw_keys is not None else None
        self._load_entries(collect_candidate_keys(base, extra_keys=self._read_vault_keys()))

    def _read_vault_keys(self) -> list[str]:
        if self._vault is None:
            return []
        try:
            return list(self._vault.get_raw_keys())
        except Exception as exc:
            _LOGGER.warning("key_manager.vault_read_failed", error=type(exc).__name__)
            return []

    def _load_entries(self, candidates: Sequence[tuple[str, bool]]) -> None:
        with self._lock:
            existing_by_key = {entry.raw_key: entry for entry in self._entries}
            new_entries: list[_KeyEntry] = []
            for key, repaired in candidates:
                masked = mask_api_key(key)
                if repaired:
                    _LOGGER.info("key_manager.ocr_prefix_repaired", key=masked)
                prev = existing_by_key.get(key)
                if prev is not None and prev.state != KeyHealthState.DISABLED:
                    prev.repaired_from_ocr = prev.repaired_from_ocr or repaired
                    new_entries.append(prev)
                else:
                    new_entries.append(
                        _KeyEntry(
                            raw_key=key,
                            masked_key=masked,
                            repaired_from_ocr=repaired,
                        )
                    )
            self._entries = new_entries
            if self._active_index >= len(self._entries):
                self._active_index = 0

    def create_genai_client(self, api_key: str | None = None) -> genai.Client:
        """Instantiate an official genai.Client using api_key directly (never Bearer)."""
        selected = api_key if api_key is not None else self.get_active_key()
        if not selected:
            raise RuntimeError("No healthy Gemini API key is currently available")
        return build_genai_client(selected)

    def _refresh_expired_locked(self, now: float) -> None:
        for entry in self._entries:
            if (
                entry.state == KeyHealthState.COOLDOWN
                and not entry.needs_recovery_probe
                and now >= entry.cooldown_until
            ):
                entry.state = KeyHealthState.HEALTHY
                entry.last_error = None

    def advance_active_key(self) -> str | None:
        """Rotate to next healthy key without penalizing the current key (e.g. model 404)."""
        with self._lock:
            if len(self._entries) <= 1:
                return self.get_active_key()
            self._active_index = (self._active_index + 1) % len(self._entries)
            return self.get_active_key()

    def has_any_keys(self) -> bool:
        """Return True if at least one candidate key was loaded (any health state)."""
        with self._lock:
            return bool(self._entries)

    def has_healthy_key(self) -> bool:
        """Return True if at least one non-disabled, non-cooldown key is ready."""
        return self.get_active_key() is not None

    def get_active_key(self) -> str | None:
        """Return the highest-priority usable API key, or None if all exhausted/disabled."""
        with self._lock:
            if not self._entries:
                return None
            now = self._clock()
            self._refresh_expired_locked(now)
            count = len(self._entries)
            for offset in range(count):
                idx = (self._active_index + offset) % count
                entry = self._entries[idx]
                if entry.state in (KeyHealthState.HEALTHY, KeyHealthState.UNPROBED):
                    self._active_index = idx
                    return entry.raw_key
            return None

    async def probe_candidate_key(self, raw_key: str) -> KeyProbeOutcome:
        """Probe a candidate API key using the active probe function cleanly."""
        return await self._probe_fn(raw_key)

    async def probe_all(self) -> list[KeyHealthSnapshot]:
        """Concurrently probe every non-disabled candidate key and classify health cleanly."""
        with self._lock:
            targets = list(self._entries)

        if not targets:
            return []

        async def _run_probe(entry: _KeyEntry) -> tuple[_KeyEntry, KeyProbeOutcome]:
            outcome = await self._probe_fn(entry.raw_key)
            return entry, outcome

        results = await asyncio.gather(*(_run_probe(entry) for entry in targets))
        now = self._clock()
        with self._lock:
            for entry, outcome in results:
                if outcome.ok:
                    entry.state = KeyHealthState.HEALTHY
                    entry.cooldown_step = 0
                    entry.cooldown_until = 0.0
                    entry.needs_recovery_probe = False
                    entry.last_error = None
                elif outcome.permanent or _is_permanent_failure(
                    outcome.status_code, outcome.error_code, outcome.message
                ):
                    entry.state = KeyHealthState.DISABLED
                    entry.needs_recovery_probe = False
                    entry.failure_count += 1
                    entry.last_error = outcome.error_code or outcome.message or "DISABLED"
                else:
                    delay = self._cooldown_schedule_s[
                        min(entry.cooldown_step, len(self._cooldown_schedule_s) - 1)
                    ]
                    entry.state = KeyHealthState.COOLDOWN
                    entry.failure_count += 1
                    entry.cooldown_step = min(
                        entry.cooldown_step + 1, len(self._cooldown_schedule_s) - 1
                    )
                    entry.cooldown_until = now + delay
                    entry.needs_recovery_probe = True
                    entry.last_error = outcome.error_code or outcome.message or "COOLDOWN"

                _LOGGER.info(
                    "key_manager.probe_result",
                    key=entry.masked_key,
                    state=entry.state.value,
                    repaired=entry.repaired_from_ocr,
                    error=entry.last_error,
                )
            # Point active_index to first healthy key if available
            for idx, entry in enumerate(self._entries):
                if entry.state == KeyHealthState.HEALTHY:
                    self._active_index = idx
                    break
            return self.status_snapshot()

    def report_success(self, api_key: str) -> None:
        """Reset failure streak and cooldown backoff after a successful API call."""
        with self._lock:
            for entry in self._entries:
                if entry.raw_key == api_key:
                    entry.state = KeyHealthState.HEALTHY
                    entry.cooldown_step = 0
                    entry.cooldown_until = 0.0
                    entry.needs_recovery_probe = False
                    entry.last_error = None
                    break

    def report_failure(
        self,
        api_key: str,
        *,
        status_code: int | None = None,
        error_code: str = "",
        message: str = "",
        permanent: bool = False,
        exc: BaseException | None = None,
    ) -> FailoverOutcome:
        """Record failure on api_key, apply cooldown/disable, and rotate to next healthy key."""
        if exc is not None:
            parsed = _classify_exception(exc)
            status_code = status_code if status_code is not None else parsed.status_code
            error_code = error_code or parsed.error_code
            message = message or parsed.message
            permanent = permanent or parsed.permanent

        now = self._clock()
        with self._lock:
            target: _KeyEntry | None = None
            target_idx = -1
            for idx, entry in enumerate(self._entries):
                if entry.raw_key == api_key:
                    target = entry
                    target_idx = idx
                    break

            prev_masked = mask_api_key(api_key)
            applied_cooldown: float | None = None
            if target is not None:
                target.failure_count += 1
                is_perm = permanent or _is_permanent_failure(status_code, error_code, message)
                if is_perm:
                    target.state = KeyHealthState.DISABLED
                    target.needs_recovery_probe = False
                    target.last_error = error_code or message or "API_KEY_INVALID"
                else:
                    step_idx = min(target.cooldown_step, len(self._cooldown_schedule_s) - 1)
                    applied_cooldown = self._cooldown_schedule_s[step_idx]
                    target.state = KeyHealthState.COOLDOWN
                    target.needs_recovery_probe = True
                    target.cooldown_until = now + applied_cooldown
                    target.cooldown_step = min(
                        target.cooldown_step + 1, len(self._cooldown_schedule_s) - 1
                    )
                    target.last_error = error_code or (
                        f"HTTP_{status_code}" if status_code is not None else message or "ERROR"
                    )
                if len(self._entries) > 1:
                    self._active_index = (target_idx + 1) % len(self._entries)

            next_key = self.get_active_key()
            next_masked = mask_api_key(next_key) if next_key is not None else None
            rotated = next_key is not None and next_key != api_key
            all_exhausted = next_key is None
            _LOGGER.warning(
                "key_manager.failover",
                previous_key=prev_masked,
                next_key=next_masked,
                rotated=rotated,
                all_keys_exhausted=all_exhausted,
                cooldown_s=applied_cooldown,
                status_code=status_code,
                error=error_code or message or None,
            )
            return FailoverOutcome(
                rotated=rotated,
                previous_key_masked=prev_masked,
                next_key_masked=next_masked,
                all_keys_exhausted=all_exhausted,
                cooldown_seconds=applied_cooldown,
            )

    async def recover_cooled_keys(self) -> bool:
        """Probe any cooled keys whose cooldown window elapsed and restore healthy keys."""
        now = self._clock()
        with self._lock:
            candidates = [
                entry
                for entry in self._entries
                if (entry.state == KeyHealthState.COOLDOWN or entry.needs_recovery_probe)
                and now >= entry.cooldown_until
            ]
        if not candidates:
            return self.has_healthy_key()

        any_recovered = False
        for entry in candidates:
            outcome = await self._probe_fn(entry.raw_key)
            now = self._clock()
            with self._lock:
                if outcome.ok:
                    entry.state = KeyHealthState.HEALTHY
                    entry.cooldown_until = 0.0
                    entry.needs_recovery_probe = False
                    entry.last_error = None
                    any_recovered = True
                elif outcome.permanent or _is_permanent_failure(
                    outcome.status_code, outcome.error_code, outcome.message
                ):
                    entry.state = KeyHealthState.DISABLED
                    entry.needs_recovery_probe = False
                    entry.last_error = outcome.error_code or outcome.message or "DISABLED"
                else:
                    step_idx = min(entry.cooldown_step, len(self._cooldown_schedule_s) - 1)
                    entry.state = KeyHealthState.COOLDOWN
                    entry.needs_recovery_probe = True
                    entry.cooldown_until = now + self._cooldown_schedule_s[step_idx]
                    entry.cooldown_step = min(
                        entry.cooldown_step + 1, len(self._cooldown_schedule_s) - 1
                    )
                    entry.last_error = outcome.error_code or outcome.message or "COOLDOWN"
        return any_recovered or self.has_healthy_key()

    async def reload_from_env(
        self,
        dotenv_path: Path | None = None,
        *,
        probe: bool = True,
    ) -> list[KeyHealthSnapshot]:
        """Hot-reload candidate keys from .env/environ cleanly and re-probe."""
        from dotenv import dotenv_values

        from core_hub.config import load_clean_env

        target_env = dotenv_path or self._dotenv_path
        if target_env is not None and target_env.is_file():
            file_vals = dotenv_values(target_env)
            if not (file_vals.get("GEMINI_API_KEYS") or "").strip():
                os.environ.pop("GEMINI_API_KEYS", None)
            if not (file_vals.get("GEMINI_API_KEY") or "").strip():
                os.environ.pop("GEMINI_API_KEY", None)
            load_clean_env(target_env, override=True)
            self._load_entries(collect_candidate_keys(extra_keys=self._read_vault_keys()))
        elif dotenv_path is not None and self._explicit_raw_keys is not None:
            self._load_entries(
                collect_candidate_keys(
                    self._explicit_raw_keys, extra_keys=self._read_vault_keys()
                )
            )
        else:
            load_clean_env(target_env, override=True)
            self._load_entries(collect_candidate_keys(extra_keys=self._read_vault_keys()))
        if probe:
            return await self.probe_all()
        return self.status_snapshot()

    def status_snapshot(self) -> list[KeyHealthSnapshot]:
        """Return strictly masked key pool statuses safe for /health and logs."""
        with self._lock:
            now = self._clock()
            snapshots: list[KeyHealthSnapshot] = []
            for entry in self._entries:
                rem = (
                    max(0.0, entry.cooldown_until - now)
                    if entry.state == KeyHealthState.COOLDOWN
                    else 0.0
                )
                snapshots.append(
                    KeyHealthSnapshot(
                        masked_key=entry.masked_key,
                        state=entry.state,
                        repaired_from_ocr=entry.repaired_from_ocr,
                        cooldown_remaining_s=round(rem, 3),
                        failure_count=entry.failure_count,
                        last_error=entry.last_error,
                    )
                )
            return snapshots
