"""Hub configuration and strict Gemini Live model policy validation."""

from __future__ import annotations

import os
import secrets
import sys
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlparse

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


class AudioProfile(StrEnum):
    """Acoustic duplex profile controlling speaker gating vs full-duplex barge-in."""

    LAPTOP_ECHO_SAFE = "laptop_echo_safe"
    HEADPHONES_FULL_DUPLEX = "headphones_full_duplex"


class ListeningMode(StrEnum):
    """Voice trigger mode controlling wake-word gating vs immediate VAD streaming."""

    DIRECT_TALK = "direct_talk"
    WAKE_WORD = "wake_word"


class AudioAutoSwitchPolicy(StrEnum):
    """Plug-and-play hot-plug audio switching behavior."""

    AUTO = "auto"
    ASK = "ask"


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


def validate_runtime_live_model_id(model_id: str) -> str:
    """Validate runtime Live models (config allowlist or dynamically discovered Live models)."""
    if not isinstance(model_id, str):
        raise ValueError(f"Model identifier must be a string, got {type(model_id).__name__}")
    cleaned = model_id.strip()
    if cleaned.startswith("models/"):
        cleaned = cleaned[len("models/") :]
    if not cleaned:
        raise ValueError("Model identifier must not be empty or whitespace")
    if cleaned in BANNED_LIVE_MODELS:
        raise ValueError(
            f"Model '{cleaned}' is strictly banned by OMNI-VOICE policy; "
            f"allowed models: {ALLOWED_LIVE_MODELS}"
        )
    if cleaned in ALLOWED_LIVE_MODELS or "live" in cleaned.lower():
        return cleaned
    raise ValueError(
        f"Model '{cleaned}' is not a permitted Gemini Live model; non-Live models are forbidden"
    )


def _env_or_default(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip()


def _parse_bool_env(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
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


def _parse_path_pool(raw_pool: str | None) -> tuple[Path, ...]:
    if not raw_pool:
        return ()
    return tuple(Path(part.strip()) for part in raw_pool.split(",") if part.strip())


def _discover_default_model_file(candidate: Path) -> Path | None:
    return candidate if candidate.is_file() else None


def _discover_default_model_dir(candidate: Path) -> Path | None:
    return candidate if candidate.is_dir() else None


def _discover_first_existing_file(*candidates: Path) -> Path | None:
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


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
    secret_vault_path: Path | None = Field(default=None)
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
    piper_hi_model_path: Path | None = Field(default=None)
    minilm_model_path: Path | None = Field(default=None)
    minilm_vocab_path: Path | None = Field(default=None)
    knowledge_max_file_bytes: int = Field(default=5_242_880, ge=1024, le=52_428_800)
    knowledge_max_pdf_pages: int = Field(default=100, ge=1, le=1000)
    kokoro_model_path: Path | None = Field(default=None)
    kokoro_voices_path: Path | None = Field(default=None)
    kokoro_voice: str = Field(default="af_heart", min_length=1, max_length=64)
    sherpa_stt_dir: Path | None = Field(default=None)
    sherpa_tts_dir: Path | None = Field(default=None)
    offline_stt_provider: str = Field(default="auto", min_length=1, max_length=16)
    offline_tts_provider: str = Field(default="auto", min_length=1, max_length=16)
    silero_vad_model_path: Path | None = Field(default=None)
    wake_word_model_paths: tuple[Path, ...] = Field(default=())
    ca_cert_path: Path | None = Field(default=None)
    host_platform: OsPlatform = Field(default_factory=detect_host_platform)
    auto_register_host_spoke: bool = Field(default=True)
    enable_desktop_audio: bool = Field(default=False)
    auto_connect_live: bool = Field(default=False)
    enable_background_triage: bool = Field(default=False)
    enable_hotkeys: bool = Field(default=False)
    hub_port: int = Field(default=8765, ge=1, le=65535)
    enable_mdns_discovery: bool = Field(default=True)
    mdns_refresh_interval_s: float = Field(default=15.0, ge=0.05, le=300.0)
    allow_safe_unlisted_app_launch: bool = Field(default=True)
    audio_profile: AudioProfile = Field(default=AudioProfile.HEADPHONES_FULL_DUPLEX)
    listening_mode: ListeningMode = Field(default=ListeningMode.WAKE_WORD)
    input_device: str | None = Field(default=None)
    output_device: str | None = Field(default=None)
    default_browser: str = Field(default="brave", min_length=1, max_length=32)
    youtube_autoplay_top_result: bool = Field(default=True)
    allow_incognito_launch: bool = Field(default=True)
    dictation_preserve_clipboard: bool = Field(default=True)
    dictation_max_chars: int = Field(default=1000, ge=100, le=2000)
    enable_hinglish_tier2_voice_confirm: bool = Field(default=True)
    bluetooth_protect_audio_quality: bool = Field(default=True)
    audio_auto_switch_policy: AudioAutoSwitchPolicy = Field(
        default=AudioAutoSwitchPolicy.AUTO
    )
    headphone_confirmation_timeout_s: float = Field(default=20.0, gt=0.0, le=120.0)
    vision_stream_fps: float = Field(default=1.0, gt=0.1, le=2.0)
    vision_max_dimension_px: int = Field(default=1024, ge=320, le=1280)
    vision_jpeg_quality: int = Field(default=75, ge=40, le=90)
    vision_max_payload_bytes: int = Field(default=524_288, ge=16_384, le=1_048_576)
    vision_auto_stop_seconds: float = Field(default=900.0, ge=10.0, le=7200.0)
    enable_security_headers: bool = Field(default=True)
    enable_rate_limiting: bool = Field(default=True)
    lan_rate_limit_requests: int = Field(default=120, ge=10, le=5000)
    max_auth_failures_per_minute: int = Field(default=15, ge=3, le=200)

    @field_validator("offline_stt_provider", "offline_tts_provider")
    @classmethod
    def _validate_offline_provider(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in {"auto", "cpu", "cuda"}:
            raise ValueError(
                f"Unsupported offline ONNX provider {value!r}; expected auto|cpu|cuda"
            )
        return norm

    @field_validator("default_browser")
    @classmethod
    def _validate_default_browser(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in {"brave", "chrome", "msedge", "firefox"}:
            raise ValueError(
                f"Unsupported default_browser {value!r}; expected brave|chrome|msedge|firefox"
            )
        return norm

    @field_validator("primary_model", "escalation_model")
    @classmethod
    def _validate_model_policy(cls, value: str) -> str:
        return validate_live_model_id(value)

    @field_validator("ollama_base_url")
    @classmethod
    def _validate_loopback_ollama(cls, value: str) -> str:
        parsed = urlparse(value.strip())
        if parsed.scheme not in {"http", "https"}:
            raise ValueError(f"Invalid ollama_base_url scheme: {parsed.scheme!r}")
        host = (parsed.hostname or "").lower()
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError(f"ollama_base_url must target loopback host, got {host!r}")
        return value.strip().rstrip("/")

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
        primary = _env_or_default("GEMINI_FAST_MODEL", ALLOWED_LIVE_MODELS[0])
        escalation = _env_or_default("GEMINI_THINKING_MODEL", ALLOWED_LIVE_MODELS[1])
        api_key = (os.environ.get("GEMINI_API_KEY") or "").strip() or None
        api_keys = _parse_api_key_pool(os.environ.get("GEMINI_API_KEYS"), api_key)
        local_only = _parse_bool_env(os.environ.get("LOCAL_ONLY_MODE"), False)
        rtt_ms = float(_env_or_default("OMNI_RTT_THRESHOLD_MS", "1500.0"))
        rtt_samples = int(_env_or_default("OMNI_RTT_CONSECUTIVE_SAMPLES", "3"))
        db_path = Path(_env_or_default("OMNI_SQLITE_DB_PATH", "data/omni_voice.db"))
        vault_raw = (os.environ.get("OMNI_SECRET_VAULT_PATH") or "").strip()
        if vault_raw:
            secret_vault_path: Path | None = Path(vault_raw)
        elif str(db_path) == ":memory:":
            secret_vault_path = None
        else:
            secret_vault_path = db_path.parent / "vault.bin"
        audit_path = Path(_env_or_default("OMNI_AUDIT_LOG_PATH", "logs/actions.jsonl"))
        from core_hub.secret_store import read_persistent_bearer_token

        raw_bearer = (os.environ.get("OMNI_MCP_BEARER_TOKEN") or "").strip()
        persisted_bearer = (
            read_persistent_bearer_token(db_path.parent / "pairing_token.bin")
            if not raw_bearer and str(db_path) != ":memory:"
            else None
        )
        bearer = raw_bearer or persisted_bearer or _generate_runtime_bearer_token()
        eph_ttl = int(_env_or_default("OMNI_EPHEMERAL_TOKEN_TTL_S", "1800"))
        ollama_url = _env_or_default("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
        ollama_model = _env_or_default("OLLAMA_MODEL", "llama3.2")
        whisper_size = _env_or_default("WHISPER_MODEL_SIZE", "small")
        piper_raw = (os.environ.get("PIPER_MODEL_PATH") or "").strip()
        piper_path = (
            Path(piper_raw)
            if piper_raw
            else _discover_default_model_file(Path("models/en_US-lessac-medium.onnx"))
        )
        piper_hi_raw = (
            os.environ.get("OMNI_PIPER_HI_MODEL_PATH")
            or os.environ.get("PIPER_HI_MODEL_PATH")
            or ""
        ).strip()
        piper_hi_path = (
            Path(piper_hi_raw)
            if piper_hi_raw
            else _discover_default_model_file(Path("models/hi_IN-rohan-medium.onnx"))
        )
        minilm_model_raw = (os.environ.get("OMNI_MINILM_MODEL_PATH") or "").strip()
        minilm_model_path = (
            Path(minilm_model_raw)
            if minilm_model_raw
            else _discover_default_model_file(Path("models/minilm/all-MiniLM-L6-v2-int8.onnx"))
        )
        minilm_vocab_raw = (os.environ.get("OMNI_MINILM_VOCAB_PATH") or "").strip()
        minilm_vocab_path = (
            Path(minilm_vocab_raw)
            if minilm_vocab_raw
            else _discover_default_model_file(Path("models/minilm/vocab.txt"))
        )
        knowledge_max_file_bytes = int(
            _env_or_default("OMNI_KNOWLEDGE_MAX_FILE_BYTES", "5242880")
        )
        knowledge_max_pdf_pages = int(
            _env_or_default("OMNI_KNOWLEDGE_MAX_PDF_PAGES", "100")
        )
        kokoro_model_raw = (os.environ.get("OMNI_KOKORO_MODEL_PATH") or "").strip()
        kokoro_model_path = (
            Path(kokoro_model_raw)
            if kokoro_model_raw
            else _discover_first_existing_file(
                Path("models/kokoro/kokoro-v1.0.onnx"),
                Path("models/kokoro-v1.0.onnx"),
            )
        )
        kokoro_voices_raw = (os.environ.get("OMNI_KOKORO_VOICES_PATH") or "").strip()
        kokoro_voices_path = (
            Path(kokoro_voices_raw)
            if kokoro_voices_raw
            else _discover_first_existing_file(
                Path("models/kokoro/voices-v1.0.bin"),
                Path("models/voices-v1.0.bin"),
            )
        )
        kokoro_voice = _env_or_default("OMNI_KOKORO_VOICE", "af_heart")
        sherpa_stt_raw = (os.environ.get("OMNI_SHERPA_STT_DIR") or "").strip()
        sherpa_stt_dir = (
            Path(sherpa_stt_raw)
            if sherpa_stt_raw
            else _discover_default_model_dir(Path("models/sherpa-onnx/stt"))
        )
        sherpa_tts_raw = (os.environ.get("OMNI_SHERPA_TTS_DIR") or "").strip()
        sherpa_tts_dir = (
            Path(sherpa_tts_raw)
            if sherpa_tts_raw
            else _discover_default_model_dir(Path("models/sherpa-onnx/tts"))
        )
        offline_stt_provider = _env_or_default("OMNI_OFFLINE_STT_PROVIDER", "auto").lower()
        offline_tts_provider = _env_or_default("OMNI_OFFLINE_TTS_PROVIDER", "auto").lower()
        silero_raw = (os.environ.get("OMNI_SILERO_VAD_MODEL_PATH") or "").strip()
        silero_path = (
            Path(silero_raw)
            if silero_raw
            else _discover_default_model_file(Path("models/silero_vad.onnx"))
        )
        wake_raw = _parse_path_pool(os.environ.get("OMNI_WAKE_WORD_MODEL_PATHS"))
        if not wake_raw:
            default_wake = _discover_default_model_file(
                Path("models/openwakeword/hey_jarvis_v0.1.onnx")
            )
            wake_raw = (default_wake,) if default_wake is not None else ()
        ca_raw = (os.environ.get("OMNI_CA_CERT_PATH") or "").strip()
        ca_path = Path(ca_raw) if ca_raw else _discover_default_model_file(Path("certs/ca.crt"))

        auto_spoke = _parse_bool_env(os.environ.get("OMNI_AUTO_REGISTER_HOST_SPOKE"), True)
        desktop_audio = _parse_bool_env(os.environ.get("OMNI_ENABLE_DESKTOP_AUDIO"), False)
        auto_live = _parse_bool_env(os.environ.get("OMNI_AUTO_CONNECT_LIVE"), False)
        bg_triage = _parse_bool_env(os.environ.get("OMNI_ENABLE_BACKGROUND_TRIAGE"), False)
        hotkeys = _parse_bool_env(os.environ.get("OMNI_ENABLE_HOTKEYS"), False)
        allow_dynamic_launch = _parse_bool_env(
            os.environ.get("OMNI_ALLOW_DYNAMIC_APP_LAUNCH"), True
        )
        audio_prof_raw = (
            os.environ.get("OMNI_AUDIO_PROFILE") or AudioProfile.HEADPHONES_FULL_DUPLEX.value
        ).strip()
        listen_mode_raw = (
            os.environ.get("OMNI_LISTENING_MODE") or ListeningMode.WAKE_WORD.value
        ).strip()
        in_dev = (os.environ.get("OMNI_INPUT_DEVICE") or "").strip() or None
        out_dev = (os.environ.get("OMNI_OUTPUT_DEVICE") or "").strip() or None
        def_browser = _env_or_default("OMNI_DEFAULT_BROWSER", "brave").lower()
        yt_autoplay = _parse_bool_env(os.environ.get("OMNI_YOUTUBE_AUTOPLAY_TOP_RESULT"), True)
        incog_launch = _parse_bool_env(os.environ.get("OMNI_ALLOW_INCOGNITO_LAUNCH"), True)
        preserve_clip = _parse_bool_env(os.environ.get("OMNI_DICTATION_PRESERVE_CLIPBOARD"), True)
        dict_max = int(_env_or_default("OMNI_DICTATION_MAX_CHARS", "1000"))
        hinglish_t2 = _parse_bool_env(
            os.environ.get("OMNI_ENABLE_HINGLISH_TIER2_CONFIRM"), True
        )
        bt_protect_quality = _parse_bool_env(
            os.environ.get("OMNI_BLUETOOTH_PROTECT_AUDIO_QUALITY"), True
        )
        auto_switch_raw = (
            os.environ.get("OMNI_AUDIO_AUTO_SWITCH") or AudioAutoSwitchPolicy.AUTO.value
        ).strip().lower()
        headphone_timeout_s = float(
            _env_or_default("OMNI_HEADPHONE_CONFIRMATION_TIMEOUT_S", "20.0")
        )
        hub_port = int(_env_or_default("OMNI_HUB_PORT", "8765"))
        enable_mdns = _parse_bool_env(os.environ.get("OMNI_ENABLE_MDNS"), True)
        mdns_refresh_s = float(_env_or_default("OMNI_MDNS_REFRESH_S", "15.0"))
        vision_stream_fps = float(_env_or_default("OMNI_VISION_STREAM_FPS", "1.0"))
        vision_max_dim = int(_env_or_default("OMNI_VISION_MAX_DIMENSION_PX", "1024"))
        vision_jpeg_quality = int(_env_or_default("OMNI_VISION_JPEG_QUALITY", "75"))
        vision_max_bytes = int(_env_or_default("OMNI_VISION_MAX_PAYLOAD_BYTES", "524288"))
        vision_auto_stop_s = float(_env_or_default("OMNI_VISION_AUTO_STOP_S", "900.0"))
        enable_sec_headers = _parse_bool_env(os.environ.get("OMNI_ENABLE_SECURITY_HEADERS"), True)
        enable_rate_lim = _parse_bool_env(os.environ.get("OMNI_ENABLE_RATE_LIMITING"), True)
        lan_rl_reqs = int(_env_or_default("OMNI_LAN_RATE_LIMIT_REQUESTS", "120"))
        max_auth_fail = int(_env_or_default("OMNI_MAX_AUTH_FAILURES_PER_MIN", "15"))

        return cls(
            primary_model=primary,
            escalation_model=escalation,
            gemini_api_key=api_key or (api_keys[0] if api_keys else None),
            gemini_api_keys=api_keys,
            local_only_mode=local_only,
            rtt_threshold_ms=rtt_ms,
            rtt_consecutive_samples=rtt_samples,
            sqlite_db_path=db_path,
            secret_vault_path=secret_vault_path,
            audit_log_path=audit_path,
            streamable_http_bearer_token=bearer,
            ephemeral_token_ttl_seconds=eph_ttl,
            ollama_base_url=ollama_url,
            ollama_model=ollama_model,
            whisper_model_size=whisper_size,
            piper_model_path=piper_path,
            piper_hi_model_path=piper_hi_path,
            minilm_model_path=minilm_model_path,
            minilm_vocab_path=minilm_vocab_path,
            knowledge_max_file_bytes=knowledge_max_file_bytes,
            knowledge_max_pdf_pages=knowledge_max_pdf_pages,
            kokoro_model_path=kokoro_model_path,
            kokoro_voices_path=kokoro_voices_path,
            kokoro_voice=kokoro_voice,
            sherpa_stt_dir=sherpa_stt_dir,
            sherpa_tts_dir=sherpa_tts_dir,
            offline_stt_provider=offline_stt_provider,
            offline_tts_provider=offline_tts_provider,
            silero_vad_model_path=silero_path,
            wake_word_model_paths=wake_raw,
            ca_cert_path=ca_path,
            auto_register_host_spoke=auto_spoke,
            enable_desktop_audio=desktop_audio,
            auto_connect_live=auto_live,
            enable_background_triage=bg_triage,
            enable_hotkeys=hotkeys,
            hub_port=hub_port,
            enable_mdns_discovery=enable_mdns,
            mdns_refresh_interval_s=mdns_refresh_s,
            allow_safe_unlisted_app_launch=allow_dynamic_launch,
            audio_profile=AudioProfile(audio_prof_raw),
            listening_mode=ListeningMode(listen_mode_raw),
            input_device=in_dev,
            output_device=out_dev,
            default_browser=def_browser,
            youtube_autoplay_top_result=yt_autoplay,
            allow_incognito_launch=incog_launch,
            dictation_preserve_clipboard=preserve_clip,
            dictation_max_chars=dict_max,
            enable_hinglish_tier2_voice_confirm=hinglish_t2,
            bluetooth_protect_audio_quality=bt_protect_quality,
            audio_auto_switch_policy=AudioAutoSwitchPolicy(auto_switch_raw),
            headphone_confirmation_timeout_s=headphone_timeout_s,
            vision_stream_fps=vision_stream_fps,
            vision_max_dimension_px=vision_max_dim,
            vision_jpeg_quality=vision_jpeg_quality,
            vision_max_payload_bytes=vision_max_bytes,
            vision_auto_stop_seconds=vision_auto_stop_s,
            enable_security_headers=enable_sec_headers,
            enable_rate_limiting=enable_rate_lim,
            lan_rate_limit_requests=lan_rl_reqs,
            max_auth_failures_per_minute=max_auth_fail,
        )
