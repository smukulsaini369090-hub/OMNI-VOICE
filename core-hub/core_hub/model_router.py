"""Adaptive Best-Model Router combining Live capability discovery and health scoring."""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
import structlog
from shared_contracts.security_types import ALLOWED_LIVE_MODELS, BANNED_LIVE_MODELS

from core_hub.config import HubSettings
from core_hub.key_manager import ApiKeyManager, build_genai_client, mask_api_key

_LOGGER = structlog.get_logger(__name__)

_LIVE_VERSION_RE = re.compile(r"^gemini-(\d+)(?:\.(\d+))?-live(?:-([a-z0-9-]+))?$")
_DEFAULT_DISCOVERY_TTL_S = 1800.0
_DEFAULT_DEMOTION_COOLDOWN_S = 120.0


@dataclass(frozen=True, slots=True)
class ModelCapability:
    """Discovered or configured Live / offline model candidate."""

    model_id: str
    priority_tier: int
    supports_bidi: bool
    supports_thinking: bool = False
    is_offline_ollama: bool = False
    source: str = "configured"


@dataclass(slots=True)
class _ModelHealthRecord:
    capability: ModelCapability
    successes: int = 0
    failures: int = 0
    consecutive_high_ttfb: int = 0
    consecutive_errors: int = 0
    ema_ttfb_ms: float | None = None
    demoted_until: float = 0.0
    disabled_404: bool = False
    last_error: str | None = None


@dataclass(frozen=True, slots=True)
class ModelSelectionDecision:
    """Active routing selection produced by AdaptiveModelRouter."""

    model_id: str
    priority_tier: int
    is_offline_ollama: bool
    key_masked: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class ModelHealthSnapshot:
    """Health telemetry snapshot for one tracked model candidate."""

    model_id: str
    priority_tier: int
    successes: int
    failures: int
    ema_ttfb_ms: float | None
    demoted_remaining_s: float
    disabled_404: bool
    last_error: str | None = None


ListModelsFn = Callable[[str], Awaitable[Sequence[Any]]]
OllamaTagsFn = Callable[[str], Awaitable[list[str]]]


def _strip_model_prefix(name: str) -> str:
    cleaned = name.strip()
    if cleaned.startswith("models/"):
        return cleaned[len("models/") :]
    return cleaned


def _supports_bidi(raw_model: Any) -> bool:
    """Detect bidiGenerateContent (Live API) support.

    Strategy (in order):
    1. Check supported_actions / supported_generation_methods field for 'bidiGenerateContent'.
    2. Fallback: match the model name against the gemini-*-live pattern, because the
       models.list() API may not expose bidiGenerateContent in supported_actions for
       OAuth2 / AQ.-prefix keys — but all gemini-*-live-* models are Live-capable.
    """
    # --- Strategy 1: check action fields ---
    actions = getattr(raw_model, "supported_actions", None)
    if actions is None:
        actions = getattr(raw_model, "supported_generation_methods", None)
    if isinstance(actions, (list, tuple, set)):
        normalized = {str(act).strip().lower() for act in actions}
        bidi_hits = ("bidigeneratecontent", "bidi_generate_content")
        if any(hit in act for act in normalized for hit in bidi_hits):
            return True
    elif isinstance(raw_model, dict):
        dict_actions = raw_model.get("supported_actions") or raw_model.get(
            "supported_generation_methods"
        )
        if isinstance(dict_actions, (list, tuple)) and any(
            "bidigeneratecontent" in str(a).lower() for a in dict_actions
        ):
            return True

    # --- Strategy 2: name-pattern fallback (handles AQ./OAuth2 keys where ---
    # --- models.list() omits bidiGenerateContent from supported_actions)   ---
    model_name = (
        str(raw_model.get("name", ""))
        if isinstance(raw_model, dict)
        else str(getattr(raw_model, "name", ""))
    )
    cleaned_name = _strip_model_prefix(model_name).lower()
    # Match: gemini-<version>-live, gemini-<version>-live-<variant>, gemini-live-*
    return bool(_LIVE_VERSION_RE.match(cleaned_name) or cleaned_name.startswith("gemini-live-"))


def _live_version_sort_key(model_id: str) -> tuple[int, int, int, str]:
    match = _LIVE_VERSION_RE.match(model_id)
    if match:
        major = int(match.group(1))
        minor = int(match.group(2) or "0")
        suffix = match.group(3) or ""
        stable_rank = 1 if not suffix else 0
        return (major, minor, stable_rank, model_id)
    return (0, 0, 0, model_id)


async def default_list_gemini_models(api_key: str) -> list[Any]:
    """Query google-genai models.list() on v1beta using explicit api_key authentication."""
    client = build_genai_client(api_key)
    try:
        pager = await client.aio.models.list()
        items: list[Any] = []
        async for model in pager:
            items.append(model)
        return items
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


async def default_fetch_ollama_tags(base_url: str) -> list[str]:
    """Query local loopback Ollama instance for pulled models."""
    url = f"{base_url.rstrip('/')}/api/tags"
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return []
            payload = resp.json()
    except Exception:  # noqa: BLE001 - local daemon may be stopped
        return []
    models = payload.get("models")
    if not isinstance(models, list):
        return []
    names: list[str] = []
    for item in models:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            names.append(item["name"])
    return names


class AdaptiveModelRouter:
    """Dynamically discovers bidiGenerateContent models, ranks tiers, and routes around faults."""

    def __init__(
        self,
        *,
        settings: HubSettings,
        key_manager: ApiKeyManager | None = None,
        list_models_fn: ListModelsFn | None = None,
        ollama_tags_fn: OllamaTagsFn | None = None,
        clock: Callable[[], float] = time.monotonic,
        discovery_ttl_s: float = _DEFAULT_DISCOVERY_TTL_S,
        demotion_cooldown_s: float = _DEFAULT_DEMOTION_COOLDOWN_S,
        high_ttfb_ms: float | None = None,
    ) -> None:
        self._settings = settings
        self._key_manager = key_manager
        self._list_models_fn: ListModelsFn = list_models_fn or default_list_gemini_models
        self._ollama_tags_fn: OllamaTagsFn = ollama_tags_fn or default_fetch_ollama_tags
        self._clock = clock
        self._discovery_ttl_s = discovery_ttl_s
        self._demotion_cooldown_s = demotion_cooldown_s
        self._high_ttfb_ms = (
            high_ttfb_ms if high_ttfb_ms is not None else settings.rtt_threshold_ms
        )

        self._lock = threading.RLock()
        self._records: dict[str, _ModelHealthRecord] = {}
        self._last_discovery_at: float | None = None
        self._discovered_ollama_models: list[str] = []
        self._seed_defaults()

    def _seed_defaults(self) -> None:
        with self._lock:
            defaults = (
                ModelCapability(
                    model_id=self._settings.primary_model,
                    priority_tier=1,
                    supports_bidi=True,
                    supports_thinking=False,
                    source="configured",
                ),
                ModelCapability(
                    model_id=self._settings.escalation_model,
                    priority_tier=2,
                    supports_bidi=True,
                    supports_thinking=True,
                    source="configured",
                ),
            )
            for cap in defaults:
                self._records[cap.model_id] = _ModelHealthRecord(capability=cap)

    def _classify_discovered_model(self, model_id: str) -> ModelCapability:
        if model_id == self._settings.primary_model or (
            model_id in ALLOWED_LIVE_MODELS and "extended-thinking" not in model_id
        ):
            return ModelCapability(
                model_id=model_id,
                priority_tier=1,
                supports_bidi=True,
                supports_thinking=False,
                source="discovered",
            )
        if model_id == self._settings.escalation_model or (
            model_id in ALLOWED_LIVE_MODELS and "extended-thinking" in model_id
        ):
            return ModelCapability(
                model_id=model_id,
                priority_tier=2,
                supports_bidi=True,
                supports_thinking=True,
                source="discovered",
            )
        match = _LIVE_VERSION_RE.match(model_id)
        if match and int(match.group(1)) >= 4 or (
            match and int(match.group(1)) == 3 and int(match.group(2) or "0") >= 8
        ):
            if "extended-thinking" in model_id or "thinking" in model_id:
                return ModelCapability(
                    model_id=model_id,
                    priority_tier=2,
                    supports_bidi=True,
                    supports_thinking=True,
                    source="discovered",
                )
            return ModelCapability(
                model_id=model_id,
                priority_tier=1,
                supports_bidi=True,
                supports_thinking=False,
                source="discovered",
            )
        return ModelCapability(
            model_id=model_id,
            priority_tier=3,
            supports_bidi=True,
            supports_thinking="thinking" in model_id,
            source="discovered",
        )

    def is_runtime_allowed(self, model_id: str) -> bool:
        """Return True if model_id is non-banned and registered (configured or bidi-discovered)."""
        cleaned = _strip_model_prefix(model_id)
        if cleaned in BANNED_LIVE_MODELS:
            return False
        if cleaned in ALLOWED_LIVE_MODELS:
            return True
        with self._lock:
            rec = self._records.get(cleaned)
            return (
                rec is not None
                and rec.capability.supports_bidi
                and not rec.capability.is_offline_ollama
            )

    def supports_thinking(self, model_id: str) -> bool:
        """Return True when model_id natively supports ThinkingConfig."""
        cleaned = _strip_model_prefix(model_id)
        with self._lock:
            rec = self._records.get(cleaned)
            if rec is not None:
                return rec.capability.supports_thinking
        return "thinking" in cleaned.lower()

    async def discover_models(
        self,
        *,
        force: bool = False,
        raise_on_error: bool = False,
    ) -> list[ModelCapability]:
        """Query Gemini models.list() and local Ollama /api/tags with 30m caching."""
        now = self._clock()
        api_key = (
            self._key_manager.get_active_key()
            if self._key_manager is not None
            else self._settings.gemini_api_key
        )
        with self._lock:
            cache_valid = (
                not force
                and self._last_discovery_at is not None
                and (now - self._last_discovery_at) < self._discovery_ttl_s
            )
            if cache_valid and not self._settings.local_only_mode and api_key:
                return [
                    r.capability
                    for r in self._records.values()
                    if not r.capability.is_offline_ollama
                ]

        ollama_tags = await self._ollama_tags_fn(self._settings.ollama_base_url)
        with self._lock:
            self._discovered_ollama_models = list(ollama_tags)

        if not api_key or self._settings.local_only_mode:
            with self._lock:
                return [
                    r.capability
                    for r in self._records.values()
                    if not r.capability.is_offline_ollama
                ]

        try:
            raw_models = await self._list_models_fn(api_key)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("model_router.discovery_failed", error=type(exc).__name__)
            if raise_on_error:
                raise
            return [
                r.capability
                for r in self._records.values()
                if not r.capability.is_offline_ollama
            ]

        discovered_caps: list[ModelCapability] = []
        name_pattern_fallbacks = 0
        for raw_model in raw_models:
            raw_name = (
                raw_model.get("name", "")
                if isinstance(raw_model, dict)
                else getattr(raw_model, "name", "")
            )
            model_id = _strip_model_prefix(str(raw_name))
            if not model_id or model_id in BANNED_LIVE_MODELS:
                continue
            actions = (
                (
                    raw_model.get("supported_actions")
                    or raw_model.get("supportedActions")
                    or raw_model.get("supported_generation_methods")
                )
                if isinstance(raw_model, dict)
                else (
                    getattr(raw_model, "supported_actions", None)
                    or getattr(raw_model, "supported_generation_methods", None)
                )
            )
            action_str = str(actions).lower() if actions else ""
            used_name_pattern = "bidigeneratecontent" not in action_str
            if not _supports_bidi(raw_model):
                continue
            if used_name_pattern:
                name_pattern_fallbacks += 1
            cap = self._classify_discovered_model(model_id)
            discovered_caps.append(cap)

        with self._lock:
            for cap in discovered_caps:
                existing = self._records.get(cap.model_id)
                if existing is None:
                    self._records[cap.model_id] = _ModelHealthRecord(capability=cap)
                else:
                    existing.capability = cap
            self._last_discovery_at = self._clock()

        _LOGGER.info(
            "model_router.discovered",
            cloud_bidi_count=len(discovered_caps),
            name_pattern_fallback_count=name_pattern_fallbacks,
            ollama_models=ollama_tags,
            note=(
                "models.list() supported_actions omits bidiGenerateContent for this key type; "
                "Live model detection used name-pattern fallback"
                if name_pattern_fallbacks > 0
                else "bidiGenerateContent detected via supported_actions field"
            ),
        )
        return discovered_caps

    def select_ollama_model(self) -> str:
        """Select configured or best pulled local Ollama model."""
        with self._lock:
            tags = list(self._discovered_ollama_models)
        if not tags:
            return self._settings.ollama_model
        if self._settings.ollama_model in tags:
            return self._settings.ollama_model
        for preferred_prefix in ("qwen2.5:", "llama3.2", "llama3.1", "mistral"):
            for tag in tags:
                if tag.startswith(preferred_prefix):
                    return tag
        return tags[0]

    def _ordered_cloud_candidates_locked(
        self, *, complex_workflow: bool, now: float
    ) -> list[_ModelHealthRecord]:
        healthy: list[_ModelHealthRecord] = []
        for rec in self._records.values():
            if rec.capability.is_offline_ollama:
                continue
            if rec.disabled_404:
                continue
            if rec.demoted_until > now:
                continue
            healthy.append(rec)

        def _specialty_penalty(model_id: str) -> int:
            lowered = model_id.lower()
            if any(
                marker in lowered
                for marker in ("transcribe", "translate", "robotics", "genie")
            ):
                return 1
            return 0

        def _sort_key(
            rec: _ModelHealthRecord,
        ) -> tuple[int, int, int, float, str]:
            tier = rec.capability.priority_tier
            if complex_workflow and tier == 2:
                desired_bucket = 0
            elif tier == 1:
                desired_bucket = 1
            elif tier == 2:
                desired_bucket = 2
            else:
                desired_bucket = tier
            penalty = _specialty_penalty(rec.capability.model_id)
            ver_maj, ver_min, stable, name = _live_version_sort_key(rec.capability.model_id)
            ttfb = round(rec.ema_ttfb_ms, 1) if rec.ema_ttfb_ms is not None else 400.0
            return (
                desired_bucket,
                penalty,
                -ver_maj * 100 - ver_min * 10 - stable,
                ttfb,
                name,
            )

        healthy.sort(key=_sort_key)
        return healthy

    async def select_best_model(self, *, complex_workflow: bool = False) -> ModelSelectionDecision:
        """Select the highest-priority healthy Live model or local Ollama fallback."""
        await self.discover_models(force=False)
        active_key = (
            self._key_manager.get_active_key()
            if self._key_manager is not None
            else self._settings.gemini_api_key
        )
        key_masked = mask_api_key(active_key) if active_key else None
        now = self._clock()

        if self._settings.local_only_mode or not active_key:
            ollama_model = self.select_ollama_model()
            return ModelSelectionDecision(
                model_id=ollama_model,
                priority_tier=4,
                is_offline_ollama=True,
                key_masked=None,
                reason="local_only_or_no_healthy_api_key",
            )

        with self._lock:
            ordered = self._ordered_cloud_candidates_locked(
                complex_workflow=complex_workflow, now=now
            )
            if ordered:
                top = ordered[0]
                return ModelSelectionDecision(
                    model_id=top.capability.model_id,
                    priority_tier=top.capability.priority_tier,
                    is_offline_ollama=False,
                    key_masked=key_masked,
                    reason="healthy_cloud_candidate",
                )

        ollama_model = self.select_ollama_model()
        return ModelSelectionDecision(
            model_id=ollama_model,
            priority_tier=4,
            is_offline_ollama=True,
            key_masked=key_masked,
            reason="all_cloud_models_demoted_or_404",
        )

    def record_turn_outcome(
        self,
        model_id: str,
        *,
        ttfb_ms: float | None = None,
        status_code: int | None = None,
        error: str | None = None,
    ) -> None:
        """Update rolling TTFB/error health scores and demote 404/429/5xx/slow models."""
        cleaned = _strip_model_prefix(model_id)
        now = self._clock()
        err_upper = (error or "").upper()
        with self._lock:
            rec = self._records.get(cleaned)
            if rec is None:
                if cleaned in BANNED_LIVE_MODELS:
                    return
                cap = self._classify_discovered_model(cleaned)
                rec = _ModelHealthRecord(capability=cap)
                self._records[cleaned] = rec

            if (
                status_code == 404
                or "MODEL_NOT_FOUND" in err_upper
                or (
                    "NOT FOUND" in err_upper
                    and "SESSION NOT FOUND" not in err_upper
                    and status_code != 1008
                )
            ):
                rec.failures += 1
                rec.disabled_404 = True
                rec.last_error = error or "HTTP_404_MODEL_NOT_FOUND"
                _LOGGER.warning("model_router.disabled_404", model=cleaned)
                return

            if (
                status_code in (429, 500, 502, 503, 504)
                or "RESOURCE_EXHAUSTED" in err_upper
                or "UNAVAILABLE" in err_upper
            ):
                rec.failures += 1
                rec.consecutive_errors += 1
                delay = min(
                    900.0,
                    self._demotion_cooldown_s
                    * float(2 ** min(rec.consecutive_errors - 1, 3)),
                )
                rec.demoted_until = now + delay
                rec.last_error = error or f"HTTP_{status_code}"
                _LOGGER.warning(
                    "model_router.demoted_transient",
                    model=cleaned,
                    delay_s=delay,
                    error=rec.last_error,
                )
                return

            if (status_code is not None and status_code >= 400) or (error and error.strip()):
                rec.failures += 1
                rec.consecutive_errors += 1
                rec.last_error = error or f"HTTP_{status_code}"
                return

            if ttfb_ms is not None:
                rec.ema_ttfb_ms = (
                    ttfb_ms if rec.ema_ttfb_ms is None else (0.3 * ttfb_ms + 0.7 * rec.ema_ttfb_ms)
                )
                if ttfb_ms > self._high_ttfb_ms:
                    rec.consecutive_high_ttfb += 1
                    if rec.consecutive_high_ttfb >= 3:
                        rec.demoted_until = now + self._demotion_cooldown_s
                        rec.last_error = f"SUSTAINED_HIGH_TTFB_{round(ttfb_ms, 1)}MS"
                        rec.consecutive_high_ttfb = 0
                        _LOGGER.warning(
                            "model_router.demoted_high_ttfb",
                            model=cleaned,
                            ttfb_ms=ttfb_ms,
                        )
                        return
                else:
                    rec.consecutive_high_ttfb = 0

            rec.successes += 1
            rec.consecutive_errors = 0
            rec.last_error = None

    def discovered_capabilities(self) -> list[ModelCapability]:
        """Return currently registered non-offline Live model capabilities sorted by priority."""
        with self._lock:
            caps = [
                rec.capability
                for rec in self._records.values()
                if not rec.capability.is_offline_ollama
            ]
        caps.sort(key=lambda c: (c.priority_tier, c.model_id))
        return caps

    def health_snapshot(self) -> list[ModelHealthSnapshot]:
        """Return diagnostic health snapshot of all tracked models."""
        with self._lock:
            now = self._clock()
            out: list[ModelHealthSnapshot] = []
            for rec in self._records.values():
                rem = max(0.0, rec.demoted_until - now) if rec.demoted_until > now else 0.0
                out.append(
                    ModelHealthSnapshot(
                        model_id=rec.capability.model_id,
                        priority_tier=rec.capability.priority_tier,
                        successes=rec.successes,
                        failures=rec.failures,
                        ema_ttfb_ms=(
                            round(rec.ema_ttfb_ms, 2) if rec.ema_ttfb_ms is not None else None
                        ),
                        demoted_remaining_s=round(rem, 3),
                        disabled_404=rec.disabled_404,
                        last_error=rec.last_error,
                    )
                )
            return out
