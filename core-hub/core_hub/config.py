"""Hub configuration and strict Gemini Live model policy validation."""

from __future__ import annotations

import os
import secrets
import sys
from enum import StrEnum
from pathlib import Path

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, field_validator
from shared_contracts.security_types import (
    ALLOWED_LIVE_MODELS,
    BANNED_LIVE_MODELS,
    OsPlatform,
)


class VoiceMode(StrEnum):
    """Voice routing profile selecting fast or extended-thinking Gemini Live model."""

    FAST = "fast"
    EXTENDED_THINKING = "extended_thinking"


def detect_host_platform() -> OsPlatform:
    """Detect the current host OS mapped to canonical OsPlatform enum."""
    if sys.platform.startswith("win"):
        return OsPlatform.WINDOWS
    if sys.platform == "darwin":
        return OsPlatform.MACOS
    return OsPlatform.LINUX


def validate_live_model_id(model_id: str) -> str:
    """Enforce the strict Gemini 3.8 Live allowlist and hard-reject banned/text-only models."""
    if not isinstance(model_id, str):
        raise ValueError(f"Model identifier must be a string, got {type(model_id).__name__}")
    cleaned = model_id.strip()
    if not cleaned:
        raise ValueError("Model identifier must not be empty or whitespace")
    if cleaned in BANNED_LIVE_MODELS:
        raise ValueError(
            f"Model '{cleaned}' is strictly banned by OMNI-VOICE policy; "
            f"allowed models: {ALLOWED_LIVE_MODELS}"
        )
    if cleaned not in ALLOWED_LIVE_MODELS:
        raise ValueError(
            f"Model '{cleaned}' is not in ALLOWED_LIVE_MODELS {ALLOWED_LIVE_MODELS}; "
            "text-only generateContent or non-3.8 Live models are forbidden"
        )
    return cleaned


def _parse_bool_env(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean environment value: {raw!r}")


def _generate_runtime_bearer_token() -> str:
    return secrets.token_urlsafe(24)


def load_clean_env(
    dotenv_path: Path | None = None,
    *,
    override: bool = False,
) -> dict[str, str]:
    """Load .env values safely and clear GOOGLE_API_KEY / GOOGLE_GENAI_USE_VERTEXAI overrides."""
    target = dotenv_path if dotenv_path is not None else Path(".env")
    loaded: dict[str, str] = {}
    if target.is_file():
        raw_values = dotenv_values(target)
        for key, value in raw_values.items():
            if value is None:
                continue
            loaded[key] = value
            if override or key not in os.environ:
                os.environ[key] = value

    has_gemini_keys = bool(
        (os.environ.get("GEMINI_API_KEYS") or "").strip()
        or (os.environ.get("GEMINI_API_KEY") or "").strip()
    )
    if has_gemini_keys:
        os.environ.pop("GOOGLE_API_KEY", None)
        os.environ.pop("GOOGLE_GENAI_USE_VERTEXAI", None)
    return loaded


def _parse_api_key_pool(raw_pool: str | None, single_key: str | None) -> tuple[str, ...]:
    candidates: list[str] = []
    if raw_pool:
        candidates.extend(part.strip() for part in raw_pool.split(",") if part.strip())
    if single_key and single_key.strip():
        candidates.append(single_key.strip())
    deduped = list(dict.fromkeys(candidates))
    return tuple(deduped)


class HubSettings(BaseModel):
    """Strict configuration for the OMNI-VOICE FastAPI Core Hub and Live sessions."""

    model_config = ConfigDict(strict=True, extra="forbid")

    primary_model: str = Field(default=ALLOWED_LIVE_MODELS[0])
    escalation_model: str = Field(default=ALLOWED_LIVE_MODELS[1])
    gemini_api_key: str | None = Field(default=None)
    gemini_api_keys: tuple[str, ...] = Field(default=())
    rtt_threshold_ms: float = Field(default=1500.0, gt=0.0)
    rtt_consecutive_samples: int = Field(default=3, ge=1, le=20)
    local_only_mode: bool = Field(default=False)
    sqlite_db_path: Path = Field(default=Path("data/omni_voice.db"))
    audit_log_path: Path = Field(default=Path("logs/actions.jsonl"))
    streamable_http_bearer_token: str = Field(
        default_factory=_generate_runtime_bearer_token,
        min_length=8,
    )
    ephemeral_token_ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    ephemeral_token_refresh_ratio: float = Field(default=0.75, gt=0.1, lt=1.0)
    heartbeat_interval_s: float = Field(default=5.0, gt=0.1)
    max_wss_reconnect_retries: int = Field(default=3, ge=1, le=20)
    reconnect_base_delay_s: float = Field(default=0.25, ge=0.005)
    followup_window_s: float = Field(default=10.0, ge=8.0, le=12.0)
    sliding_window_target_tokens: int = Field(default=12000, ge=1000)
    voice_name: str = Field(default="Aoede", min_length=1, max_length=64)
    ollama_base_url: str = Field(default="http://127.0.0.1:11434")
    ollama_model: str = Field(default="llama3.2", min_length=1)
    whisper_model_size: str = Field(default="small", min_length=1)
    piper_model_path: Path | None = Field(default=None)
    host_platform: OsPlatform = Field(default_factory=detect_host_platform)

    @field_validator("primary_model", "escalation_model")
    @classmethod
    def _validate_model_policy(cls, value: str) -> str:
        return validate_live_model_id(value)

    @property
    def resolved_api_keys(self) -> tuple[str, ...]:
        """Return deduplicated candidate API keys from gemini_api_keys and gemini_api_key."""
        combined = list(self.gemini_api_keys)
        if self.gemini_api_key and self.gemini_api_key.strip():
            combined.append(self.gemini_api_key.strip())
        return tuple(dict.fromkeys(k for k in combined if k))

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None) -> HubSettings:
        """Construct validated HubSettings after loading .env cleanly."""
        load_clean_env(dotenv_path)
        primary = os.environ.get("GEMINI_FAST_MODEL", ALLOWED_LIVE_MODELS[0])
        escalation = os.environ.get("GEMINI_THINKING_MODEL", ALLOWED_LIVE_MODELS[1])
        api_key = os.environ.get("GEMINI_API_KEY") or None
        api_keys = _parse_api_key_pool(os.environ.get("GEMINI_API_KEYS"), api_key)
        local_only = _parse_bool_env(os.environ.get("LOCAL_ONLY_MODE"), False)
        rtt_ms = float(os.environ.get("OMNI_RTT_THRESHOLD_MS", "1500.0"))
        rtt_samples = int(os.environ.get("OMNI_RTT_CONSECUTIVE_SAMPLES", "3"))
        db_path = Path(os.environ.get("OMNI_SQLITE_DB_PATH", "data/omni_voice.db"))
        audit_path = Path(os.environ.get("OMNI_AUDIT_LOG_PATH", "logs/actions.jsonl"))
        bearer = os.environ.get("OMNI_MCP_BEARER_TOKEN") or _generate_runtime_bearer_token()
        eph_ttl = int(os.environ.get("OMNI_EPHEMERAL_TOKEN_TTL_S", "1800"))
        ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
        ollama_model = os.environ.get("OLLAMA_MODEL", "llama3.2")
        whisper_size = os.environ.get("WHISPER_MODEL_SIZE", "small")
        piper_raw = os.environ.get("PIPER_MODEL_PATH")
        piper_path = Path(piper_raw) if piper_raw else None
        return cls(
            primary_model=primary,
            escalation_model=escalation,
            gemini_api_key=api_key or (api_keys[0] if api_keys else None),
            gemini_api_keys=api_keys,
            local_only_mode=local_only,
            rtt_threshold_ms=rtt_ms,
            rtt_consecutive_samples=rtt_samples,
            sqlite_db_path=db_path,
            audit_log_path=audit_path,
            streamable_http_bearer_token=bearer,
            ephemeral_token_ttl_seconds=eph_ttl,
            ollama_base_url=ollama_url,
            ollama_model=ollama_model,
            whisper_model_size=whisper_size,
            piper_model_path=piper_path,
        )
