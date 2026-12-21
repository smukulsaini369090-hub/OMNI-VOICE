"""FastAPI Core Hub factory: /health, Streamable HTTP /mcp, banned /sse, and /ws/audio."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import os
import platform
import re
import secrets
import signal
import sys
import time
from collections.abc import AsyncIterator, Callable, Mapping, MutableMapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlparse

import httpx
import structlog
from audio_pipeline import DesktopAudioConfig, DesktopAudioEngine, DesktopHotkeyManager
from audio_pipeline.acoustic_frontend import DeviceProbeResult, probe_audio_devices
from audio_pipeline.hotkeys import HOTKEY_ACTION_DEFAULTS, validate_hotkey_map
from audio_pipeline.wire_spec import INPUT_FRAME_BYTES, OUTPUT_FRAME_BYTES, slice_pcm_frames
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from security_policy import (
    issue_hub_paired_grant,
    redact_secrets,
    sanitize_plain_text,
    validate_custom_privacy_rule,
    validate_custom_tier1_app_name,
)
from security_policy.path_guard import PathSecurityError
from shared_contracts import (
    MCP_PROTOCOL_VERSION,
    TOOL_REGISTRY,
    ConfirmationOrigin,
    OsPlatform,
    ToolResultEnvelope,
    inline_schema_defs,
)
from workers.news_briefing import (
    DEFAULT_FEEDS,
    SsrfBlockedError,
    validate_custom_rss_feed_url,
)

from core_hub.config import AudioAutoSwitchPolicy, HubSettings
from core_hub.console import FAVICON_SVG, render_operator_console_html
from core_hub.desktop_health import probe_interactive_desktop
from core_hub.hub_tools import serialize_reminder_record
from core_hub.hud import render_floating_hud_html
from core_hub.key_manager import normalize_and_repair_key
from core_hub.mcp_router import ReverseMcpSessionTransport, build_host_stdio_spoke_client
from core_hub.mdns_advertiser import MdnsHubAdvertiser, reload_active_ssl_context
from core_hub.memory_store import (
    CustomPrivacyRuleRecord,
    CustomRssFeedRecord,
    SettingsResetSection,
)
from core_hub.model_router import default_fetch_ollama_tags
from core_hub.onboarding_tour import (
    TourStateUpdateRequest,
    apply_tour_state_update,
    load_tour_state_from_raw,
    serialize_tour_payload,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.pairing import (
    PairingWindowManager,
    build_pairing_qr_bundle,
    ensure_pairing_tls_certs,
)
from core_hub.rate_limit import SlidingWindowRateLimiter, compute_script_csp_sources
from core_hub.routines import (
    DEFAULT_STARTER_ROUTINES,
    RoutineUpsertPayload,
    routine_tool_catalog,
    serialize_routine_record,
    validate_routine_steps,
)
from core_hub.secret_store import EncryptedSecretVault, default_vault_backend
from core_hub.time_parser import parse_reminder_schedule
from core_hub.updater import (
    AppUpdaterService,
    UpdateCheckRequest,
    UpdateInstallRequest,
)
from core_hub.version import get_app_version


class _AdminControlRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    action: str = Field(min_length=1, max_length=64)
    value: Any = None


class _MemoryUpsertRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    key: str = Field(min_length=1, max_length=80)
    value: str = Field(min_length=1, max_length=500)
    category: str = Field(default="preference", min_length=1, max_length=40)


class _NotificationReplyTargetItem(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    ref_id: str = Field(alias="refId", min_length=1, max_length=32)
    app_name: str = Field(alias="appName", min_length=1, max_length=48)
    sender: str = Field(min_length=1, max_length=64)
    conversation_title: str = Field(
        default="", alias="conversationTitle", max_length=64
    )
    is_group_chat: bool = Field(default=False, alias="isGroupChat")
    preview: str = Field(default="", max_length=160)
    updated_ms: int = Field(default=0, alias="updatedMs", ge=0)


class _NotificationTargetsSyncPayload(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    type: Literal["notification_targets_sync"] = "notification_targets_sync"
    targets: list[_NotificationReplyTargetItem] = Field(max_length=50)


class _DeviceTelemetryPayload(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    type: Literal["device_telemetry"] = "device_telemetry"
    battery_percent: int = Field(alias="batteryPercent", ge=0, le=100)
    is_charging: bool = Field(alias="isCharging")
    network_type: Literal["wifi", "cellular", "none"] = Field(alias="networkType")


class _WeatherSettingsRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    city: str = Field(min_length=1, max_length=80)
    latitude: float = Field(ge=-90.0, le=90.0, allow_inf_nan=False)
    longitude: float = Field(ge=-180.0, le=180.0, allow_inf_nan=False)
    units: Literal["celsius", "fahrenheit"] = "celsius"


class _RssFeedCreateRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    name: str = Field(min_length=1, max_length=60)
    url: str = Field(min_length=10, max_length=512)
    category: str = Field(default="world", min_length=1, max_length=20)
    enabled: bool = True


class _AllowlistAppRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    appName: str = Field(min_length=1, max_length=80)


class _PrivacyRuleCreateRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    pattern: str = Field(min_length=1, max_length=120)
    kind: Literal["process", "title", "domain"] = "title"


class _SettingsResetRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    section: SettingsResetSection = "all"


class _AccessibilitySettingsRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    highContrast: bool = False
    fontScale: int = 100
    verboseAudioReadback: bool = False
    hotkeys: dict[str, str] = Field(default_factory=lambda: dict(HOTKEY_ACTION_DEFAULTS))


class _OnboardingKeySaveRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    apiKey: str = Field(min_length=1, max_length=320)
    label: str = Field(default="", max_length=64)


class _ReminderCreateRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    kind: Literal["alarm", "timer", "reminder"] = "reminder"
    title: str = Field(default="", max_length=160)
    durationSeconds: int | None = Field(default=None, ge=1, le=86400 * 30)
    whenText: str | None = Field(default=None, max_length=160)
    triggerAtIso: str | None = Field(default=None, max_length=64)
    rrule: str | None = Field(default=None, max_length=120)
    targetDevice: str = Field(default="hub", min_length=1, max_length=24)
    routineId: str | None = Field(default=None, max_length=64)


class _ReminderSnoozeRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    minutes: int = Field(default=5, ge=1, le=60)


class _KnowledgeSourceRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    scope: Literal["documents", "workspace"] = "documents"
    relativeSubdir: str = Field(default="", max_length=240)


class _KnowledgeQueryRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    query: str = Field(min_length=1, max_length=240)
    scope: Literal["all", "documents", "workspace"] = "all"
    topK: int = Field(default=3, ge=1, le=10)


class _OnboardingAudioDefaultsRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    inputDevice: str | None = Field(default=None, max_length=160)
    outputDevice: str | None = Field(default=None, max_length=160)
    autoSwitchPolicy: Literal["auto", "ask"] | None = None


class _AudioRoutingPolicyRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    autoSwitchPolicy: Literal["auto", "ask"]


def _inspect_local_models_status() -> dict[str, Any]:
    """Perform fast non-blocking inspection of local ONNX VAD, wake-word, and voice assets."""
    models_dir = Path("models")
    silero_ok = (models_dir / "silero_vad.onnx").is_file()
    wake_dir = models_dir / "openwakeword"
    wake_ok = wake_dir.is_dir() and any(wake_dir.glob("*.onnx"))
    piper_ok = (models_dir / "en_US-lessac-medium.onnx").is_file() or any(
        models_dir.glob("*.onnx")
    )
    kokoro_ok = (
        (models_dir / "kokoro" / "kokoro-v1.0.onnx").is_file()
        and (models_dir / "kokoro" / "voices-v1.0.bin").is_file()
    ) or (
        (models_dir / "kokoro-v1.0.onnx").is_file()
        and (models_dir / "voices-v1.0.bin").is_file()
    )
    sherpa_stt_dir = models_dir / "sherpa-onnx" / "stt"
    sherpa_tts_dir = models_dir / "sherpa-onnx" / "tts"
    sherpa_stt_ok = sherpa_stt_dir.is_dir() and any(sherpa_stt_dir.glob("*.onnx"))
    sherpa_tts_ok = sherpa_tts_dir.is_dir() and any(sherpa_tts_dir.glob("*.onnx"))
    piper_hi_ok = (models_dir / "hi_IN-rohan-medium.onnx").is_file()
    minilm_ok = (models_dir / "all-MiniLM-L6-v2.onnx").is_file() and (
        models_dir / "all-MiniLM-L6-v2.vocab.txt"
    ).is_file()
    items = [
        {"name": "Silero VAD", "path": "models/silero_vad.onnx", "ready": silero_ok},
        {"name": "OpenWakeWord", "path": "models/openwakeword", "ready": wake_ok},
        {"name": "Piper TTS", "path": "models/en_US-lessac-medium.onnx", "ready": piper_ok},
    ]
    missing_count = sum(1 for item in items if not item["ready"])
    return {
        "modelsReady": silero_ok,
        "missingModelsCount": missing_count,
        "artifacts": items,
        "kokoroTtsReady": kokoro_ok,
        "sherpaSttReady": sherpa_stt_ok,
        "sherpaTtsReady": sherpa_tts_ok,
        "piperHiTtsReady": piper_hi_ok,
        "minilmReady": minilm_ok,
    }


_GEO_PARENS_RE = re.compile(r"\([^)]*\)")
_COUNTRY_ALIAS_MAP: dict[str, tuple[str, ...]] = {
    "uk": ("united kingdom", "uk", "gb", "great britain"),
    "us": ("united states", "usa", "us"),
    "usa": ("united states", "usa", "us"),
    "uae": ("united arab emirates", "ae", "uae"),
    "in": ("india", "in"),
}


async def _geocode_fetch_json(url: str) -> str:
    """Bounded HTTPS lookup with generous timeout and retry for dual-stack networks."""
    headers = {
        "User-Agent": f"OMNI-VOICE/{get_app_version()}",
        "Accept": "application/json",
    }
    timeout = httpx.Timeout(10.0, connect=6.0)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        transport=httpx.AsyncHTTPTransport(retries=1),
    ) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        return resp.text


def _normalize_city_search_variants(raw_query: str) -> tuple[list[str], list[str]]:
    """Strip '(Default)' suffixes and split comma qualifiers for reliable geocoding."""
    no_parens = " ".join(_GEO_PARENS_RE.sub(" ", raw_query).split()).strip(" ,")
    base = no_parens or " ".join(raw_query.strip().split())
    parts = [p.strip() for p in base.split(",") if p.strip()]
    variants: list[str] = []
    if base:
        variants.append(base)
    qualifiers: list[str] = []
    if len(parts) >= 2:
        primary = parts[0]
        if len(primary) >= 2 and primary.lower() != base.lower():
            variants.append(primary)
        for q_tok in parts[1:]:
            ql = q_tok.lower()
            qualifiers.append(ql)
            qualifiers.extend(_COUNTRY_ALIAS_MAP.get(ql, ()))
    return variants, qualifiers


def _score_geocode_match(item: dict[str, Any], qualifiers: list[str]) -> int:
    if not qualifiers:
        return 0
    hay = " ".join(
        str(item.get(k) or "").lower()
        for k in ("admin1", "country", "country_code")
    )
    return sum(1 for q in qualifiers if q and q in hay)


def _extract_host_port(host_hdr: str) -> int | None:
    """Safely parse optional numeric TCP port from an HTTP Host header without URL assembly."""
    cleaned = host_hdr.strip()
    if not cleaned:
        return None
    if "@" in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValueError("Invalid Host header")
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket < 0:
            raise ValueError("Invalid IPv6 Host header")
        rest = cleaned[end_bracket + 1 :]
        if not rest:
            return None
        if not rest.startswith(":") or not rest[1:].isdigit():
            raise ValueError("Invalid Host header port")
        port_val = int(rest[1:])
    elif ":" in cleaned:
        _, port_str = cleaned.rsplit(":", 1)
        if not port_str.isdigit():
            raise ValueError("Invalid Host header port")
        port_val = int(port_str)
    else:
        return None
    if not (1 <= port_val <= 65535):
        raise ValueError("Invalid Host header port range")
    return port_val


def _default_process_shutdown() -> None:
    if hasattr(signal, "raise_signal"):
        signal.raise_signal(signal.SIGTERM)
    else:
        os.kill(os.getpid(), signal.SIGTERM)

_LOGGER = structlog.get_logger(__name__)
_inline_schema_defs = inline_schema_defs


def _build_mcp_tool_output_schema(output_schema: dict[str, Any]) -> dict[str, Any]:
    envelope_schema = _inline_schema_defs(ToolResultEnvelope.model_json_schema(by_alias=True))
    props = envelope_schema.get("properties")
    if isinstance(props, dict) and "data" in props:
        props["data"] = {"anyOf": [_inline_schema_defs(output_schema), {"type": "null"}]}
    return envelope_schema


def _default_outbound_queue() -> asyncio.Queue[str]:
    return asyncio.Queue(maxsize=64)


@dataclass(slots=True)
class _McpSessionState:
    session_id: str
    created_at: float
    last_seen: float
    closed_event: asyncio.Event = field(default_factory=asyncio.Event)
    outbound_queue: asyncio.Queue[str] = field(default_factory=_default_outbound_queue)
    pending_outbound: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    cancelled_outbound_ids: dict[str, None] = field(default_factory=dict)
    sse_ready_event: asyncio.Event = field(default_factory=asyncio.Event)
    active_sse_streams: int = 0
    sse_generation: int = 0
    sse_abort_event: asyncio.Event | None = None
    sse_started_event: asyncio.Event | None = None
    sse_finished_event: asyncio.Event | None = None
    spoke_platform: OsPlatform | None = None
    device_id: str | None = None
    device_label: str | None = None
    reverse_transport: ReverseMcpSessionTransport | None = None


def _should_drop_cancelled_outbound_payload(
    payload: str,
    session_state: _McpSessionState,
) -> bool:
    """Return True if payload is an outbound JSON-RPC request already cancelled or expired."""
    try:
        parsed = json.loads(payload)
    except ValueError:
        return False
    if not isinstance(parsed, dict):
        return False
    if "id" not in parsed or "method" not in parsed:
        return False
    out_id = parsed.get("id")
    if not isinstance(out_id, str) or not out_id:
        return False
    if out_id in session_state.cancelled_outbound_ids:
        return True
    fut = session_state.pending_outbound.get(out_id)
    return fut is None or fut.done()


def _detect_spoke_identity(
    request: Request,
    params: Mapping[str, Any],
) -> tuple[OsPlatform | None, str | None, str | None]:
    raw_hdr_platform = request.headers.get("x-omni-spoke-platform", "").strip().lower()
    raw_device_id = request.headers.get("x-omni-device-id", "").strip()[:64] or None
    raw_device_label = request.headers.get("x-omni-device-name", "").strip()[:80] or None

    if raw_hdr_platform:
        plat = OsPlatform(raw_hdr_platform)
        return plat, raw_device_id, raw_device_label or f"{plat.value.capitalize()} Spoke"

    client_info = params.get("clientInfo")
    if isinstance(client_info, Mapping):
        c_name = str(client_info.get("name") or "").strip().lower()
        if c_name == "omni-voice-android-spoke":
            return OsPlatform.ANDROID, raw_device_id, raw_device_label or "Android Companion"
    return None, raw_device_id, raw_device_label


_MAX_MCP_SESSIONS = 64


class _McpSessionStore:
    def __init__(
        self,
        ttl_seconds: float = 3600.0,
        *,
        max_sessions: int = _MAX_MCP_SESSIONS,
        on_session_closed: Callable[[_McpSessionState], None] | None = None,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_sessions = max(1, int(max_sessions))
        self._sessions: dict[str, _McpSessionState] = {}
        self._on_session_closed = on_session_closed

    @property
    def active_count(self) -> int:
        self._prune_expired()
        return len(self._sessions)

    def _finalize_session(self, sess: _McpSessionState) -> None:
        sess.closed_event.set()
        sess.sse_ready_event.clear()
        if sess.sse_abort_event is not None:
            sess.sse_abort_event.set()
        if sess.reverse_transport is not None:
            sess.reverse_transport.fail_pending("MCP session terminated")
        else:
            for req_id in list(sess.pending_outbound.keys()):
                sess.cancelled_outbound_ids[req_id] = None
                fut = sess.pending_outbound.pop(req_id, None)
                if fut is not None and not fut.done():
                    fut.set_exception(ConnectionError("MCP session terminated"))
        if self._on_session_closed is not None:
            self._on_session_closed(sess)

    def _prune_expired(self) -> None:
        now = time.monotonic()
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if sess.active_sse_streams <= 0 and (now - sess.last_seen) > self._ttl_seconds
        ]
        for sid in expired:
            sess = self._sessions.pop(sid)
            self._finalize_session(sess)

    def _evict_if_at_capacity(self) -> None:
        while len(self._sessions) >= self._max_sessions:
            idle_candidates = [
                (sid, sess)
                for sid, sess in self._sessions.items()
                if sess.active_sse_streams <= 0
            ]
            pool = idle_candidates if idle_candidates else list(self._sessions.items())
            victim_sid, _ = min(pool, key=lambda pair: pair[1].last_seen)
            victim = self._sessions.pop(victim_sid)
            self._finalize_session(victim)

    def mint(
        self,
        *,
        spoke_platform: OsPlatform | None = None,
        device_id: str | None = None,
        device_label: str | None = None,
    ) -> _McpSessionState:
        self._prune_expired()
        self._evict_if_at_capacity()
        sid = f"mcp_{secrets.token_urlsafe(16)}"
        now = time.monotonic()
        sess = _McpSessionState(
            session_id=sid,
            created_at=now,
            last_seen=now,
            spoke_platform=spoke_platform,
            device_id=device_id,
            device_label=device_label,
        )
        self._sessions[sid] = sess
        return sess

    def get(self, session_id: str) -> _McpSessionState | None:
        self._prune_expired()
        sess = self._sessions.get(session_id)
        if sess is None or sess.closed_event.is_set():
            return None
        sess.last_seen = time.monotonic()
        return sess

    def terminate(self, session_id: str) -> bool:
        sess = self._sessions.pop(session_id, None)
        if sess is None:
            return False
        self._finalize_session(sess)
        return True

    def close_all(self) -> None:
        for sid in list(self._sessions.keys()):
            sess = self._sessions.pop(sid)
            self._finalize_session(sess)
        self._sessions.clear()


def _extract_bearer_token(headers: Mapping[str, str]) -> str | None:
    raw = headers.get("authorization")
    if not raw or not raw.startswith("Bearer "):
        return None
    token = raw[len("Bearer ") :].strip()
    return token or None


async def _is_authorized_token(
    token: str | None,
    settings: HubSettings,
    orchestrator: OmniOrchestrator,
) -> bool:
    if not token:
        return False
    if secrets.compare_digest(token, settings.streamable_http_bearer_token):
        return True
    if orchestrator.memory_store.is_initialized:
        return await orchestrator.memory_store.validate_ephemeral_token(token)
    return False


def _jsonrpc_error_response(
    *,
    status_code: int,
    req_id: str | int | None,
    code: int,
    message: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        headers=headers or {},
        content={
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        },
    )


def create_app(
    settings: HubSettings | None = None,
    *,
    orchestrator: OmniOrchestrator | None = None,
    dotenv_path: Path | None = None,
    probe_keys_on_start: bool | None = None,
    enable_mdns_on_start: bool | None = None,
    shutdown_handler: Callable[[], Any] | None = None,
    require_ui_token: bool | None = None,
) -> FastAPI:
    """Create the FastAPI Core Hub exposing /, /health, /mcp, /admin/reload-keys, /ws/audio."""
    cfg = settings if settings is not None else HubSettings.from_env(dotenv_path=dotenv_path)
    owns_orchestrator = orchestrator is None
    active_orchestrator = orchestrator or OmniOrchestrator(settings=cfg)
    should_probe_startup = (
        (settings is None and orchestrator is None)
        if probe_keys_on_start is None
        else probe_keys_on_start
    )
    should_start_mdns = (
        (should_probe_startup and cfg.enable_mdns_discovery)
        if enable_mdns_on_start is None
        else enable_mdns_on_start
    )
    def _cleanup_closed_spoke_session(sess: _McpSessionState) -> None:
        if sess.spoke_platform is None or sess.reverse_transport is None:
            return
        if active_orchestrator.mcp_router.get_spoke(sess.spoke_platform) is sess.reverse_transport:
            active_orchestrator.mcp_router.unregister_spoke(sess.spoke_platform)
            active_orchestrator.on_spoke_topology_changed()

    mcp_sessions = _McpSessionStore(
        ttl_seconds=float(max(300, cfg.ephemeral_token_ttl_seconds)),
        on_session_closed=_cleanup_closed_spoke_session,
    )
    cached_audio_probe: list[DeviceProbeResult | None] = [None]
    desktop_audio_holder: list[DesktopAudioEngine | None] = [None]
    hotkey_holder: list[DesktopHotkeyManager | None] = [None]
    mdns_advertiser_holder: list[MdnsHubAdvertiser | None] = [None]
    desktop_audio_error: list[str | None] = [None]
    selected_devices: dict[str, str | None] = {
        "input": cfg.input_device,
        "output": cfg.output_device,
    }
    pairing_manager = PairingWindowManager()
    ui_session_token = secrets.token_urlsafe(32)
    shutdown_fn = shutdown_handler or _default_process_shutdown
    updater_data_dir = (
        cfg.sqlite_db_path.parent
        if str(cfg.sqlite_db_path) != ":memory:"
        else Path("data")
    )

    def _schedule_updater_shutdown() -> None:
        with contextlib.suppress(RuntimeError):
            asyncio.get_running_loop().call_later(0.25, shutdown_fn)

    updater_service = AppUpdaterService(
        current_version=get_app_version(),
        app_root=Path(__file__).resolve().parents[2],
        data_dir=updater_data_dir,
        local_only_mode=cfg.local_only_mode,
        ui_broadcaster=active_orchestrator._emit_ui_event,
        shutdown_fn=_schedule_updater_shutdown,
    )
    app_state_updater_ref: list[AppUpdaterService] = [updater_service]
    listener_tls_active = [
        (os.environ.get("OMNI_TLS_ENABLED") or "").strip().lower() in {"1", "true", "yes", "on"}
    ]
    probe_bg_tasks: set[asyncio.Task[Any]] = set()
    audio_handoff_lock = asyncio.Lock()
    active_android_audio_ids: set[str] = set()
    latest_android_audio_id: list[str | None] = [None]
    desktop_paused_for_android: list[bool] = [False]
    hub_closing = [False]

    def _active_audio_route_label() -> str:
        if active_android_audio_ids:
            return "android"
        eng = desktop_audio_holder[0]
        if eng is not None and eng.running:
            return "desktop"
        return "standby"

    def _resolve_ca_cert_path() -> Path | None:
        if cfg.ca_cert_path is not None:
            return cfg.ca_cert_path
        fallback = Path("certs/ca.crt")
        return fallback if fallback.is_file() else None

    def _mdns_snapshot() -> dict[str, Any]:
        adv = mdns_advertiser_holder[0]
        if adv is not None:
            return adv.snapshot()
        return {
            "active": False,
            "serviceType": "_omnivoice._tcp",
            "instanceName": None,
            "port": cfg.hub_port,
            "advertisedIps": [],
            "caSha256Fingerprint": None,
            "lastError": None,
        }

    async def _on_lan_ip_drift(new_ips: tuple[str, ...]) -> None:
        ca_path = _resolve_ca_cert_path()
        certs_dir = ca_path.parent if ca_path is not None else Path("certs")
        if not (certs_dir / "ca.crt").is_file():
            return
        try:
            await asyncio.to_thread(
                ensure_pairing_tls_certs,
                certs_dir,
                candidate_ips=new_ips,
            )
            reloaded = await asyncio.to_thread(reload_active_ssl_context)
            _LOGGER.info(
                "hub.tls_san_refreshed_on_ip_drift",
                ips=list(new_ips),
                ssl_reloaded=reloaded,
            )
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("hub.tls_san_refresh_failed", error=str(exc))

    def _is_tls_ready() -> bool:
        ca_path = _resolve_ca_cert_path()
        if ca_path is None or not ca_path.is_file():
            return False
        srv_cert = ca_path.parent / "server.crt"
        if not srv_cert.is_file():
            srv_cert = Path("certs/server.crt")
        return bool(listener_tls_active[0] and srv_cert.is_file())

    def _mark_scheme_tls(scheme: str | None) -> None:
        if (scheme or "").lower() in {"https", "wss"}:
            listener_tls_active[0] = True

    def _allow_asgi_test_identities() -> bool:
        return bool(os.environ.get("PYTEST_CURRENT_TEST"))

    def _is_valid_loopback_host_header(headers: Mapping[str, str]) -> bool:
        host_hdr = headers.get("host", "").strip()
        if not host_hdr:
            return True
        try:
            parsed_host = urlparse(f"http://{host_hdr}")
        except ValueError:
            return False
        if parsed_host.username or parsed_host.password:
            return False
        hostname = (parsed_host.hostname or "").strip().lower()
        allowed_hosts = {"127.0.0.1", "::1", "localhost"}
        if _allow_asgi_test_identities():
            allowed_hosts = allowed_hosts | {"testserver", "testclient"}
        return hostname in allowed_hosts

    def _is_loopback_client(request: Request) -> bool:
        _mark_scheme_tls(request.url.scheme)
        client = request.client
        if client is None:
            return False
        host = client.host.strip().lower()
        allowed_ips = {"127.0.0.1", "::1", "localhost"}
        if _allow_asgi_test_identities():
            allowed_ips = allowed_ips | {"testclient"}
        if host not in allowed_ips:
            return False
        return _is_valid_loopback_host_header(request.headers)

    def _is_loopback_websocket(websocket: WebSocket) -> bool:
        _mark_scheme_tls(websocket.url.scheme)
        client = websocket.client
        if client is None:
            return False
        host = client.host.strip().lower()
        allowed_ips = {"127.0.0.1", "::1", "localhost"}
        if _allow_asgi_test_identities():
            allowed_ips = allowed_ips | {"testclient"}
        if host not in allowed_ips:
            return False
        if not _is_valid_loopback_host_header(websocket.headers):
            return False
        origin = websocket.headers.get("origin", "").strip()
        if not origin:
            return True
        try:
            parsed = urlparse(origin)
        except ValueError:
            return False
        if parsed.scheme not in {"http", "https"}:
            return False
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False
        if (parsed.path or "") not in {"", "/"}:
            return False
        origin_host = (parsed.hostname or "").strip().lower()
        if origin_host not in allowed_ips | (
            {"testserver"} if _allow_asgi_test_identities() else set()
        ):
            return False
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host_hdr = websocket.headers.get("host", "").strip()
        try:
            host_hdr_port = urlparse(f"http://{host_hdr}").port if host_hdr else None
        except ValueError:
            return False
        target_port = (
            host_hdr_port
            or websocket.url.port
            or (443 if websocket.url.scheme == "wss" else 80)
        )
        return origin_port == target_port

    def _is_valid_ui_token(candidate: str | None) -> bool:
        cleaned = (candidate or "").strip()
        return bool(cleaned) and secrets.compare_digest(cleaned, ui_session_token)

    def _should_require_ui_token(client_host: str | None) -> bool:
        if require_ui_token is not None:
            return bool(require_ui_token)
        normalized = (client_host or "").strip().lower()
        return not (_allow_asgi_test_identities() and normalized == "testclient")

    def _hotkey_status_snapshot() -> dict[str, Any]:
        hk_inst = hotkey_holder[0]
        if hk_inst is None:
            return {
                "enabled": bool(cfg.enable_hotkeys),
                "requested": 0,
                "registered": 0,
                "partial": False,
                "registeredActions": [],
                "collisions": [],
            }
        get_diag = getattr(hk_inst, "get_hotkey_diagnostics", None)
        if callable(get_diag):
            raw_diag = get_diag()
            if isinstance(raw_diag, dict):
                return raw_diag
        active_flag = bool(getattr(hk_inst, "active", False))
        return {
            "enabled": active_flag,
            "requested": len(HOTKEY_ACTION_DEFAULTS),
            "registered": len(HOTKEY_ACTION_DEFAULTS) if active_flag else 0,
            "partial": False,
            "registeredActions": [],
            "collisions": [],
        }

    def _build_enriched_ui_snapshot() -> dict[str, Any]:
        snap = active_orchestrator.build_ui_snapshot()
        probe = cached_audio_probe[0]
        engine = desktop_audio_holder[0]
        snap["desktopAudioRunning"] = bool(engine is not None and engine.running)
        snap["desktopAudioError"] = desktop_audio_error[0] or (
            engine.last_error if engine else None
        )
        snap["inputDevices"] = list(probe.input_devices) if probe else []
        snap["outputDevices"] = list(probe.output_devices) if probe else []
        snap["defaultInput"] = probe.default_input if probe else None
        snap["defaultOutput"] = probe.default_output if probe else None
        snap["activeInputDevice"] = (
            selected_devices["input"]
            or (
                getattr(engine, "current_input_device_name", None)
                if engine is not None
                else None
            )
            or (probe.default_input if probe else None)
        )
        snap["activeOutputDevice"] = (
            snap.get("activeOutputDevice")
            or selected_devices["output"]
            or (probe.default_output if probe else None)
        )
        p_stat = pairing_manager.status()
        snap["pairingActive"] = p_stat["pairingActive"]
        snap["pairingRemainingS"] = p_stat["pairingRemainingS"]
        snap["tlsEnabled"] = _is_tls_ready()
        snap["androidAudioConnected"] = bool(active_android_audio_ids)
        snap["androidAudioClients"] = len(active_android_audio_ids)
        snap["activeAudioRoute"] = _active_audio_route_label()
        snap["mdns"] = _mdns_snapshot()
        snap["hotkeyStatus"] = _hotkey_status_snapshot()
        snap["version"] = get_app_version()
        return snap

    def _create_desktop_audio_engine(
        *,
        input_device: str | None,
        output_device: str | None,
    ) -> DesktopAudioEngine:
        def _on_audio_recovery(message: str, recovered: bool) -> None:
            desktop_audio_error[0] = None if recovered else message
            active_orchestrator._emit_ui_event(
                {
                    "type": "notification",
                    "id": f"audio_{int(time.time() * 1000)}",
                    "appName": "OMNI Audio Engine",
                    "urgency": "INFO" if recovered else "IMPORTANT",
                    "payload": message,
                }
            )
            if recovered:
                async def _refresh_probe() -> None:
                    cached_audio_probe[0] = await asyncio.to_thread(probe_audio_devices)
                    active_orchestrator.emit_state_snapshot()

                with contextlib.suppress(RuntimeError):
                    task = asyncio.create_task(_refresh_probe())
                    probe_bg_tasks.add(task)
                    task.add_done_callback(probe_bg_tasks.discard)
            else:
                active_orchestrator.emit_state_snapshot()

        return DesktopAudioEngine(
            ring_buffer=active_orchestrator.ring_buffer,
            on_capture_frame=lambda frame: active_orchestrator.handle_user_audio_frame(
                frame, origin=ConfirmationOrigin.USER_MIC
            ),
            on_playback_ref=active_orchestrator.push_playback_reference,
            on_recovery_event=_on_audio_recovery,
            on_stream_restarted=active_orchestrator.handle_audio_stream_restarted,
            on_topology_event=active_orchestrator.handle_topology_event,
            config=DesktopAudioConfig(
                input_device=input_device,
                output_device=output_device,
                audio_profile=active_orchestrator.audio_profile.value,
                bluetooth_protect_audio_quality=cfg.bluetooth_protect_audio_quality,
            ),
        )

    async def _start_desktop_audio_locked() -> None:
        if (
            desktop_audio_holder[0] is not None
            or hub_closing[0]
            or active_android_audio_ids
        ):
            return
        engine = _create_desktop_audio_engine(
            input_device=selected_devices["input"],
            output_device=selected_devices["output"],
        )
        try:
            await engine.start()
            desktop_audio_holder[0] = engine
            active_orchestrator.set_desktop_audio_engine(engine)
            active_orchestrator.fsm.set_on_halt_playback(engine.halt_playback_immediate)
            desktop_audio_error[0] = None
        except Exception as exc:
            desktop_audio_error[0] = str(exc)
            _LOGGER.warning("hub.desktop_audio_start_failed", error=str(exc))

    async def _stop_desktop_audio_locked() -> bool:
        eng = desktop_audio_holder[0]
        if eng is None:
            return False
        desktop_audio_holder[0] = None
        active_orchestrator.set_desktop_audio_engine(None)
        active_orchestrator.fsm.set_on_halt_playback(None)
        with contextlib.suppress(Exception):
            await eng.stop()
        return True

    async def _apply_selected_desktop_devices_locked(
        in_dev: str | None,
        out_dev: str | None,
    ) -> None:
        selected_devices["input"] = in_dev
        selected_devices["output"] = out_dev
        if active_android_audio_ids:
            if cfg.enable_desktop_audio:
                desktop_paused_for_android[0] = True
            return
        eng = desktop_audio_holder[0]
        try:
            if eng is not None:
                await eng.reconfigure_devices(input_device=in_dev, output_device=out_dev)
                desktop_audio_error[0] = None
            elif cfg.enable_desktop_audio:
                await _start_desktop_audio_locked()
        except Exception as exc:  # noqa: BLE001
            desktop_audio_error[0] = str(exc)

    async def _acquire_android_audio_route(conn_id: str) -> None:
        async with audio_handoff_lock:
            first_client = not active_android_audio_ids
            active_android_audio_ids.add(conn_id)
            latest_android_audio_id[0] = conn_id
            stopped = await _stop_desktop_audio_locked()
            if stopped:
                desktop_paused_for_android[0] = True
                _LOGGER.info(
                    "hub.audio_auto_ported_to_android",
                    conn_id=conn_id,
                    active_clients=len(active_android_audio_ids),
                )
        if first_client:
            active_orchestrator._emit_ui_event(
                {
                    "type": "notification",
                    "id": f"android_route_{int(time.time() * 1000)}",
                    "appName": "OMNI Audio Router",
                    "urgency": "INFO",
                    "payload": "Android device connected — voice & audio auto-ported to mobile",
                }
            )
            active_orchestrator.emit_state_snapshot()

    async def _release_android_audio_route(conn_id: str) -> None:
        restored = False
        no_clients = False
        async with audio_handoff_lock:
            active_android_audio_ids.discard(conn_id)
            if latest_android_audio_id[0] == conn_id:
                latest_android_audio_id[0] = next(iter(active_android_audio_ids), None)
            no_clients = not active_android_audio_ids
            if no_clients and desktop_paused_for_android[0]:
                desktop_paused_for_android[0] = False
                if cfg.enable_desktop_audio and not hub_closing[0]:
                    await _start_desktop_audio_locked()
                    eng_now = desktop_audio_holder[0]
                    restored = bool(eng_now is not None and eng_now.running)
        if no_clients:
            if restored:
                _LOGGER.info("hub.audio_restored_to_desktop")
                active_orchestrator._emit_ui_event(
                    {
                        "type": "notification",
                        "id": f"desktop_route_{int(time.time() * 1000)}",
                        "appName": "OMNI Audio Router",
                        "urgency": "INFO",
                        "payload": "Android disconnected — desktop mic & speaker restored",
                    }
                )
            active_orchestrator.emit_state_snapshot()

    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            if (
                cfg.auto_register_host_spoke
                and active_orchestrator.mcp_router.get_spoke(cfg.host_platform) is None
            ):
                host_spoke = build_host_stdio_spoke_client(
                    cfg.host_platform,
                    sqlite_db_path=cfg.sqlite_db_path,
                )
                if host_spoke is not None:
                    try:
                        await asyncio.wait_for(host_spoke.connect(), timeout=8.0)
                        active_orchestrator.mcp_router.register_spoke(cfg.host_platform, host_spoke)
                    except Exception as exc:
                        _LOGGER.warning(
                            "hub.host_spoke_autofail",
                            platform=cfg.host_platform.value,
                            error=str(exc),
                        )
                        with contextlib.suppress(Exception):
                            await host_spoke.close()

            await active_orchestrator.start(
                connect_live=cfg.auto_connect_live,
                probe_keys_on_start=should_probe_startup,
            )
            initial_op_settings = await active_orchestrator.memory_store.get_operator_settings()
            if (
                selected_devices["input"] is None
                and initial_op_settings.audio_defaults.input_device is not None
            ):
                selected_devices["input"] = initial_op_settings.audio_defaults.input_device
            if (
                selected_devices["output"] is None
                and initial_op_settings.audio_defaults.output_device is not None
            ):
                selected_devices["output"] = initial_op_settings.audio_defaults.output_device
            if initial_op_settings.audio_defaults.auto_switch_policy is not None:
                active_orchestrator.set_audio_auto_switch_policy(
                    initial_op_settings.audio_defaults.auto_switch_policy
                )
            if not cfg.local_only_mode and "PYTEST_CURRENT_TEST" not in os.environ:
                probe_task = asyncio.create_task(
                    updater_service.check_for_updates(force=False)
                )
                probe_bg_tasks.add(probe_task)
                probe_task.add_done_callback(probe_bg_tasks.discard)
            if should_probe_startup or cfg.enable_desktop_audio:
                cached_audio_probe[0] = await asyncio.to_thread(probe_audio_devices)
            if cfg.enable_background_triage:
                active_orchestrator.start_background_triage()
            if cfg.enable_desktop_audio:
                async with audio_handoff_lock:
                    await _start_desktop_audio_locked()

            if cfg.enable_hotkeys:
                async def _on_hk_listen() -> None:
                    from audio_pipeline import VoiceState

                    if active_orchestrator.fsm.state in {
                        VoiceState.MODEL_SPEAKING,
                        VoiceState.ASYNC_TOOL_RUNNING,
                    }:
                        await active_orchestrator.trigger_manual_barge_in()
                    else:
                        active_orchestrator.set_paused(not active_orchestrator.paused)

                hk = DesktopHotkeyManager(
                    on_mute_toggle=lambda: active_orchestrator.set_muted(
                        not active_orchestrator.muted
                    ),
                    on_listen_toggle=_on_hk_listen,
                    on_interrupt=active_orchestrator.trigger_manual_barge_in,
                    on_tier2_approve=lambda: active_orchestrator.resolve_tier2_from_ui(True),
                    on_tier2_cancel=lambda: active_orchestrator.resolve_tier2_from_ui(False),
                    bindings=initial_op_settings.accessibility.hotkeys,
                )
                hk.start(asyncio.get_running_loop())
                hotkey_holder[0] = hk

            if should_start_mdns:
                mdns_adv = MdnsHubAdvertiser(
                    port=cfg.hub_port,
                    ca_cert_path=_resolve_ca_cert_path(),
                    tls_enabled=_is_tls_ready() or listener_tls_active[0],
                    version=get_app_version(),
                    on_ip_change=_on_lan_ip_drift,
                    refresh_interval_s=cfg.mdns_refresh_interval_s,
                )
                mdns_advertiser_holder[0] = mdns_adv
                await mdns_adv.start()

            yield
        finally:
            hub_closing[0] = True
            active_orchestrator.fsm.set_on_halt_playback(None)
            hk_inst = hotkey_holder[0]
            if hk_inst is not None:
                hotkey_holder[0] = None
                with contextlib.suppress(Exception):
                    hk_inst.stop()
            async with audio_handoff_lock:
                await _stop_desktop_audio_locked()
            for task in list(probe_bg_tasks):
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
            probe_bg_tasks.clear()
            mdns_adv_stop = mdns_advertiser_holder[0]
            if mdns_adv_stop is not None:
                mdns_advertiser_holder[0] = None
                with contextlib.suppress(Exception):
                    await mdns_adv_stop.stop()
            with contextlib.suppress(Exception):
                mcp_sessions.close_all()
            if owns_orchestrator or active_orchestrator.memory_store.is_initialized:
                with contextlib.suppress(Exception):
                    await active_orchestrator.close()

    app = FastAPI(
        title="OMNI-VOICE Core Hub",
        version=get_app_version(),
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.ui_session_token = ui_session_token
    app.state.updater_service = app_state_updater_ref[0]

    rate_limiter = SlidingWindowRateLimiter(
        lan_max_requests=cfg.lan_rate_limit_requests,
        max_auth_failures=cfg.max_auth_failures_per_minute,
    )
    console_script_srcs = " ".join(
        compute_script_csp_sources(render_operator_console_html())
    ) or "'none'"
    hud_script_srcs = " ".join(
        compute_script_csp_sources(render_floating_hud_html())
    ) or "'none'"
    console_csp = (
        f"default-src 'self'; script-src 'self' {console_script_srcs}; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; object-src 'none'"
    )
    hud_csp = (
        f"default-src 'self'; script-src 'self' {hud_script_srcs}; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; object-src 'none'"
    )
    default_api_csp = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; object-src 'none'"
    )
    docs_csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data: https://fastapi.tiangolo.com; "
        "frame-ancestors 'none'; object-src 'none'"
    )

    def _apply_security_headers(resp: Response, *, req_path: str) -> None:
        if not cfg.enable_security_headers:
            return
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        resp.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if "Content-Security-Policy" not in resp.headers:
            if req_path == "/":
                resp.headers["Content-Security-Policy"] = console_csp
            elif req_path == "/hud":
                resp.headers["Content-Security-Policy"] = hud_csp
            elif req_path == "/docs":
                resp.headers["Content-Security-Policy"] = docs_csp
            else:
                resp.headers["Content-Security-Policy"] = default_api_csp
        if "Cache-Control" not in resp.headers:
            resp.headers["Cache-Control"] = "no-store"

    @app.middleware("http")
    async def security_and_rate_limit_middleware(
        request: Request,
        call_next: Any,
    ) -> Response:
        client_ip = request.client.host.strip() if request.client else "unknown"
        is_lb = _is_loopback_client(request)
        if cfg.enable_rate_limiting:
            rl = rate_limiter.check_request(client_ip, is_loopback=is_lb)
            if not rl.allowed:
                blocked_resp = JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(rl.retry_after_s)},
                    content={"detail": rl.reason},
                )
                _apply_security_headers(blocked_resp, req_path=request.url.path)
                return blocked_resp

        response: Response = await call_next(request)
        if cfg.enable_rate_limiting and response.status_code == 401:
            rate_limiter.record_auth_failure(client_ip, is_loopback=is_lb)
        _apply_security_headers(response, req_path=request.url.path)
        return response

    async def _ensure_store_ready() -> None:
        if not active_orchestrator.memory_store.is_initialized:
            await active_orchestrator.start(connect_live=False)

    async def _validate_mcp_headers(request: Request) -> JSONResponse | None:
        await _ensure_store_ready()
        token = _extract_bearer_token(request.headers)
        if not await _is_authorized_token(token, cfg, active_orchestrator):
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                content={"detail": "Missing or invalid Bearer token"},
            )
        proto = request.headers.get("mcp-protocol-version")
        if proto != MCP_PROTOCOL_VERSION:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": (
                        f"MCP-Protocol-Version header must equal '{MCP_PROTOCOL_VERSION}', "
                        f"got {proto!r}"
                    )
                },
            )
        return None

    @app.get("/", response_model=None)
    async def root_info(request: Request) -> Response | dict[str, Any]:
        """Root route: localhost/Bearer-guarded Operator Console or JSON descriptor."""
        denied = await _require_same_origin_loopback(request, "/")
        if denied is not None:
            return denied
        accept = request.headers.get("accept", "").lower()
        if "text/html" in accept:
            return HTMLResponse(
                content=render_operator_console_html(ui_token=ui_session_token),
                status_code=200,
            )
        return {
            "service": "OMNI-VOICE Core Hub",
            "version": "1.0.0",
            "appVersion": get_app_version(),
            "status": "running",
            "endpoints": {
                "health": "/health",
                "hud": "/hud",
                "mcp": "/mcp",
                "audio_ws": "/ws/audio",
                "ui_ws": "/ws/ui",
                "admin_reload_keys": "/admin/reload-keys",
            },
            "docs": "/docs",
        }

    @app.get("/hud", response_class=HTMLResponse, response_model=None)
    async def floating_hud(request: Request) -> Response:
        """Serve the compact Spatial Dark Glassmorphism Dynamic-Island HUD to authorized clients."""
        denied = await _require_same_origin_loopback(request, "/hud")
        if denied is not None:
            return denied
        return HTMLResponse(
            content=render_floating_hud_html(ui_token=ui_session_token),
            status_code=200,
        )

    @app.get("/openapi.json", include_in_schema=False)
    async def openapi_schema(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/openapi.json")
        if denied is not None:
            return denied
        return JSONResponse(
            get_openapi(
                title=app.title,
                version=app.version,
                routes=app.routes,
            )
        )

    @app.get("/docs", include_in_schema=False, response_model=None)
    async def protected_swagger_docs(request: Request) -> Response:
        denied = await _require_same_origin_loopback(request, "/docs")
        if denied is not None:
            return denied
        return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} - API Docs")

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        """Serve flat geometric OMNI-VOICE SVG icon cleanly (prevents browser 404 log noise)."""
        return Response(
            content=FAVICON_SVG,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        _mark_scheme_tls(request.url.scheme)
        token = _extract_bearer_token(request.headers)
        is_full_access = _is_loopback_client(request) or await _is_authorized_token(
            token, cfg, active_orchestrator
        )
        if not is_full_access:
            return {
                "status": "ok",
                "version": get_app_version(),
                "mcpProtocolVersion": MCP_PROTOCOL_VERSION,
            }
        key_statuses = active_orchestrator.key_manager.status_snapshot()
        audio_probe = cached_audio_probe[0]
        if audio_probe is None:
            audio_probe = await asyncio.to_thread(probe_audio_devices)
            cached_audio_probe[0] = audio_probe
        capabilities = active_orchestrator.model_router.discovered_capabilities()
        return {
            "status": "ok",
            "version": get_app_version(),
            "primaryModel": cfg.primary_model,
            "escalationModel": cfg.escalation_model,
            "activeModel": active_orchestrator.live_client.active_model,
            "ollamaModel": active_orchestrator.model_router.select_ollama_model(),
            "healthyKeys": sum(1 for k in key_statuses if k.state.value == "HEALTHY"),
            "totalKeys": len(key_statuses),
            "circuitState": active_orchestrator.circuit_breaker.state.value,
            "fsmState": active_orchestrator.fsm.state.value,
            "mcpProtocolVersion": MCP_PROTOCOL_VERSION,
            "legacySseBanned": True,
            "activeMcpSessions": mcp_sessions.active_count,
            "registeredSpokes": [
                p.value for p in active_orchestrator.mcp_router.registered_platforms()
            ],
            "androidTelemetry": active_orchestrator.android_telemetry,
            "toolCount": len(TOOL_REGISTRY),
            "keys": [
                {
                    "maskedKey": k.masked_key,
                    "state": k.state.value,
                    "repairedFromOcr": k.repaired_from_ocr,
                    "cooldownRemainingS": k.cooldown_remaining_s,
                }
                for k in key_statuses
            ],
            "discoveredBidiModels": [
                {
                    "modelId": c.model_id,
                    "priorityTier": c.priority_tier,
                    "supportsThinking": c.supports_thinking,
                }
                for c in capabilities
            ],
            "desktopAudioRunning": bool(
                desktop_audio_holder[0] is not None and desktop_audio_holder[0].running
            ),
            "androidAudioConnected": bool(active_android_audio_ids),
            "androidAudioClients": len(active_android_audio_ids),
            "activeAudioRoute": _active_audio_route_label(),
            "desktopSession": await asyncio.to_thread(probe_interactive_desktop),
            "listeningMode": active_orchestrator.listening_mode.value,
            "wakePhrase": active_orchestrator.wake_phrase,
            "audioProfile": active_orchestrator.audio_profile.value,
            "muted": active_orchestrator.muted,
            "paused": active_orchestrator.paused,
            "liveConnected": active_orchestrator.live_client.connected,
            **active_orchestrator.vision_status_dict(),
            "pairingActive": pairing_manager.is_active(),
            "pairingRemainingS": pairing_manager.remaining_seconds(),
            "tlsEnabled": _is_tls_ready(),
            "mdns": _mdns_snapshot(),
            "hotkeyStatus": _hotkey_status_snapshot(),
            "audio": {
                "audioAvailable": audio_probe.audio_available,
                "inputCount": len(audio_probe.input_devices),
                "outputCount": len(audio_probe.output_devices),
                "defaultInput": audio_probe.default_input,
                "defaultOutput": audio_probe.default_output,
                "inputDevices": audio_probe.input_devices,
                "outputDevices": audio_probe.output_devices,
            },
        }

    async def _require_loopback_bearer(request: Request, endpoint: str) -> JSONResponse | None:
        await _ensure_store_ready()
        if not _is_loopback_client(request):
            return JSONResponse(
                status_code=403,
                content={"detail": f"{endpoint} is restricted to localhost clients"},
            )
        token = _extract_bearer_token(request.headers)
        if not await _is_authorized_token(token, cfg, active_orchestrator):
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                content={"detail": "Missing or invalid Bearer token"},
            )
        return None

    async def _require_same_origin_loopback(
        request: Request,
        endpoint: str,
        *,
        require_json: bool = False,
        require_ui_read: bool = False,
    ) -> JSONResponse | None:
        await _ensure_store_ready()
        token = _extract_bearer_token(request.headers)
        if token is not None and await _is_authorized_token(token, cfg, active_orchestrator):
            return None
        if not _is_loopback_client(request):
            return JSONResponse(
                status_code=403,
                content={"detail": f"{endpoint} is restricted to localhost clients"},
            )
        sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
        if sec_fetch_site == "cross-site":
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-site requests are forbidden"},
            )
        origin = request.headers.get("origin", "").strip()
        if origin:
            try:
                parsed_origin = urlparse(origin)
            except ValueError:
                return JSONResponse(status_code=403, content={"detail": "Invalid Origin header"})
            if parsed_origin.scheme not in {"http", "https"}:
                return JSONResponse(status_code=403, content={"detail": "Invalid Origin scheme"})
            origin_host = (parsed_origin.hostname or "").strip().lower()
            allowed_origin_hosts = {"127.0.0.1", "localhost", "::1"}
            if _allow_asgi_test_identities():
                allowed_origin_hosts = allowed_origin_hosts | {"testserver", "testclient"}
            if origin_host not in allowed_origin_hosts:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-origin requests are forbidden"},
                )
            origin_port = parsed_origin.port or (
                443 if parsed_origin.scheme == "https" else 80
            )
            host_hdr = request.headers.get("host", "").strip()
            try:
                host_port = _extract_host_port(host_hdr)
            except ValueError:
                return JSONResponse(status_code=403, content={"detail": "Invalid Host header"})
            target_port = (
                host_port or request.url.port or (443 if request.url.scheme == "https" else 80)
            )
            if origin_port != target_port and not (
                _allow_asgi_test_identities() and origin_host == "testserver"
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-port Origin mismatch forbidden"},
                )
        ui_tok_hdr = request.headers.get("x-omni-ui-token")
        has_valid_ui_tok = _is_valid_ui_token(ui_tok_hdr)
        if ui_tok_hdr is not None and not has_valid_ui_tok:
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid UI capability token"},
            )
        if token is not None and not has_valid_ui_tok:
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                content={"detail": "Invalid Bearer token"},
            )
        is_mutating_api = endpoint.startswith("/api/") and request.method.upper() in {
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
        }
        needs_ui_token = (is_mutating_api or require_ui_read) and endpoint.startswith("/api/")
        client_host = request.client.host.strip().lower() if request.client else ""
        if needs_ui_token and _should_require_ui_token(client_host) and not has_valid_ui_tok:
            return JSONResponse(
                status_code=401,
                content={"detail": "Missing UI capability token or Bearer authorization"},
            )
        if require_json:
            ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if ctype and ctype != "application/json":
                return JSONResponse(
                    status_code=415,
                    content={"detail": "Content-Type must be application/json"},
                )
        return None

    async def _serialize_operator_settings() -> dict[str, Any]:
        snap = await active_orchestrator.memory_store.get_operator_settings()
        weather_payload = (
            {
                "city": snap.weather.city,
                "latitude": snap.weather.latitude,
                "longitude": snap.weather.longitude,
                "units": snap.weather.units,
                "updatedUtc": snap.weather.updated_utc,
                "isCustom": True,
            }
            if snap.weather is not None
            else {
                "city": "San Francisco (Default)",
                "latitude": 37.7749,
                "longitude": -122.4194,
                "units": "celsius",
                "updatedUtc": "",
                "isCustom": False,
            }
        )
        default_feeds = [
            {
                "id": f.source,
                "name": f.source,
                "url": f.url,
                "category": f.category.value,
                "enabled": True,
            }
            for f in DEFAULT_FEEDS
        ]
        custom_feeds = [
            {
                "id": f.id,
                "name": f.name,
                "url": f.url,
                "category": f.category,
                "enabled": f.enabled,
            }
            for f in snap.rss_feeds
        ]
        policy = active_orchestrator.policy_engine
        return {
            "weather": weather_payload,
            "rss": {
                "usingDefaults": len(custom_feeds) == 0,
                "defaultFeeds": default_feeds,
                "customFeeds": custom_feeds,
            },
            "allowlist": {
                "customApps": list(snap.custom_tier1_apps),
            },
            "privacy": {
                "customRules": [
                    {"id": r.id, "pattern": r.pattern, "kind": r.kind}
                    for r in snap.custom_privacy_rules
                ],
            },
            "accessibility": {
                "highContrast": snap.accessibility.high_contrast,
                "fontScale": snap.accessibility.font_scale,
                "verboseAudioReadback": snap.accessibility.verbose_audio_readback,
                "hotkeys": dict(snap.accessibility.hotkeys),
            },
            "hotkeyStatus": _hotkey_status_snapshot(),
            "audioDefaults": {
                "inputDevice": snap.audio_defaults.input_device,
                "outputDevice": snap.audio_defaults.output_device,
            },
            "lockedDefaults": {
                "builtInTier1Apps": list(policy.get_built_in_tier1_apps()),
                "immutableTier3Blocked": list(policy.get_immutable_tier3_blocked_apps()),
                "lockedPrivacyDefaults": list(policy.privacy_filter.get_locked_privacy_defaults()),
            },
            "updatedUtc": snap.updated_utc,
        }

    def _resolve_active_vault() -> EncryptedSecretVault | None:
        attached = active_orchestrator.key_manager.vault
        if isinstance(attached, EncryptedSecretVault):
            return attached
        if cfg.secret_vault_path is not None:
            new_vault = EncryptedSecretVault(cfg.secret_vault_path)
            active_orchestrator.key_manager.attach_vault(new_vault)
            return new_vault
        return None

    async def _serialize_onboarding_status() -> dict[str, Any]:
        vault = _resolve_active_vault()
        vault_entries: list[dict[str, str]] = []
        vault_masked: set[str] = set()
        if vault is not None:
            try:
                for entry in vault.list_entries():
                    vault_masked.add(entry.masked_key)
                    vault_entries.append(
                        {
                            "keyId": entry.key_id,
                            "maskedKey": entry.masked_key,
                            "label": entry.label,
                            "createdUtc": entry.created_utc,
                            "backend": entry.backend,
                        }
                    )
            except ValueError as exc:
                _LOGGER.warning("onboarding.vault_list_failed", error=str(exc))

        key_snaps = active_orchestrator.key_manager.status_snapshot()
        healthy_keys = sum(1 for k in key_snaps if k.state.value == "HEALTHY")
        total_keys = len(key_snaps)
        env_masked = [k.masked_key for k in key_snaps if k.masked_key not in vault_masked]

        audio_probe = cached_audio_probe[0]
        if audio_probe is None:
            audio_probe = await asyncio.to_thread(probe_audio_devices)
            cached_audio_probe[0] = audio_probe

        try:
            ollama_models = await asyncio.wait_for(
                default_fetch_ollama_tags(cfg.ollama_base_url),
                timeout=1.5,
            )
        except Exception:
            ollama_models = []

        local_models = await asyncio.to_thread(_inspect_local_models_status)
        snap = await active_orchestrator.memory_store.get_operator_settings()
        return {
            "version": get_app_version(),
            "needsOnboarding": total_keys == 0,
            "keys": {
                "totalKeys": total_keys,
                "healthyKeys": healthy_keys,
                "envKeys": env_masked,
                "vaultKeys": vault_entries,
                "vaultBackend": vault.backend if vault is not None else default_vault_backend(),
            },
            "audio": {
                "audioAvailable": audio_probe.audio_available,
                "inputCount": len(audio_probe.input_devices),
                "outputCount": len(audio_probe.output_devices),
                "defaultInput": audio_probe.default_input,
                "defaultOutput": audio_probe.default_output,
                "inputDevices": list(audio_probe.input_devices),
                "outputDevices": list(audio_probe.output_devices),
                "selectedInput": (
                    selected_devices["input"]
                    or snap.audio_defaults.input_device
                    or audio_probe.default_input
                ),
                "selectedOutput": (
                    selected_devices["output"]
                    or snap.audio_defaults.output_device
                    or audio_probe.default_output
                ),
                "error": audio_probe.error,
            },
            "localAi": {
                "ollamaAvailable": len(ollama_models) > 0,
                "ollamaBaseUrl": cfg.ollama_base_url,
                "ollamaModels": list(ollama_models),
                "selectedOllamaModel": active_orchestrator.model_router.select_ollama_model(),
                **local_models,
            },
            "hostSpoke": {
                "platform": cfg.host_platform.value,
                "registered": cfg.host_platform
                in active_orchestrator.mcp_router.registered_platforms(),
                "toolCount": len(TOOL_REGISTRY),
            },
            "accessibility": {
                "highContrast": snap.accessibility.high_contrast,
                "fontScale": snap.accessibility.font_scale,
                "verboseAudioReadback": snap.accessibility.verbose_audio_readback,
                "hotkeys": dict(snap.accessibility.hotkeys),
            },
            "hotkeyStatus": _hotkey_status_snapshot(),
        }

    def _emit_settings_updated_event(updated_utc: str) -> None:
        active_orchestrator._emit_ui_event(
            {"type": "settings_updated", "updatedUtc": updated_utc}
        )

    async def _serialize_routines() -> dict[str, Any]:
        store = active_orchestrator.memory_store
        if not store.is_initialized:
            await store.initialize()
        await store.seed_default_routines_if_unseeded(DEFAULT_STARTER_ROUTINES)
        items = await store.list_routines(enabled_only=False)
        return {
            "routines": [serialize_routine_record(r, quarantine_for_llm=False) for r in items],
            "catalog": routine_tool_catalog(),
        }

    async def _serialize_memories() -> list[dict[str, str]]:
        store = active_orchestrator.memory_store
        if not store.is_initialized:
            await store.initialize()
        items = await store.list_memories(limit=100)
        return [
            {
                "key": m.memory_key,
                "category": m.category,
                "value": m.value_text,
                "updatedUtc": m.updated_utc,
            }
            for m in items
        ]

    @app.post("/admin/reload-keys")
    async def admin_reload_keys(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/reload-keys")
        if denied is not None:
            return denied
        snapshots = await active_orchestrator.reload_keys(dotenv_path=dotenv_path)
        return JSONResponse(
            status_code=200,
            content={
                "reloaded": True,
                "circuitState": active_orchestrator.circuit_breaker.state.value,
                "activeModel": active_orchestrator.live_client.active_model,
                "keys": [
                    {
                        "maskedKey": s.masked_key,
                        "state": s.state.value,
                        "repairedFromOcr": s.repaired_from_ocr,
                        "cooldownRemainingS": s.cooldown_remaining_s,
                    }
                    for s in snapshots
                ],
            },
        )

    @app.post("/admin/control")
    async def admin_control(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/control")
        if denied is not None:
            return denied
        try:
            body = _AdminControlRequest.model_validate(await request.json())
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        act = body.action
        if act == "toggle_listen":
            next_paused = (
                bool(body.value) if body.value is not None else not active_orchestrator.paused
            )
            active_orchestrator.set_paused(next_paused)
        elif act == "toggle_mute":
            next_muted = (
                bool(body.value) if body.value is not None else not active_orchestrator.muted
            )
            active_orchestrator.set_muted(next_muted)
        elif act == "set_listening_mode":
            try:
                active_orchestrator.set_listening_mode(str(body.value or "direct_talk"))
            except ValueError as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        elif act == "set_audio_profile":
            try:
                active_orchestrator.set_audio_profile(str(body.value or "laptop_echo_safe"))
            except ValueError as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        elif act == "set_local_only":
            await active_orchestrator.set_local_only(bool(body.value))
        elif act == "barge_in":
            await active_orchestrator.trigger_manual_barge_in()
        elif act == "set_vision_mode":
            try:
                await active_orchestrator.set_vision_mode(str(body.value or "off"), source="admin")
            except ValueError as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        elif act == "toggle_screen_share":
            await active_orchestrator.toggle_screen_share(source="admin")
        elif act == "enable_pairing":
            ttl = int(body.value) if isinstance(body.value, (int, float)) else 300
            pairing_manager.enable(ttl_seconds=ttl)
            active_orchestrator.emit_state_snapshot()
        elif act == "disable_pairing":
            pairing_manager.disable()
            active_orchestrator.emit_state_snapshot()
        else:
            return JSONResponse(
                status_code=400,
                content={"detail": f"Unknown control action: {act}"},
            )

        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "action": act,
                "paused": active_orchestrator.paused,
                "muted": active_orchestrator.muted,
                "audioProfile": active_orchestrator.audio_profile.value,
                "listeningMode": active_orchestrator.listening_mode.value,
                "circuitState": active_orchestrator.circuit_breaker.state.value,
                **active_orchestrator.vision_status_dict(),
                **pairing_manager.status(),
            },
        )

    @app.get("/admin/diagnostics/export")
    async def admin_export_diagnostics(request: Request) -> JSONResponse:
        await _ensure_store_ready()
        bearer_tok = _extract_bearer_token(request.headers)
        bearer_ok = bearer_tok is not None and await _is_authorized_token(
            bearer_tok, cfg, active_orchestrator
        )
        ui_tok = request.headers.get("x-omni-ui-token")
        sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
        ui_ok = (
            _is_loopback_client(request)
            and sec_fetch_site != "cross-site"
            and _is_valid_ui_token(ui_tok)
        )
        if not (bearer_ok or ui_ok):
            return JSONResponse(
                status_code=401 if _is_loopback_client(request) else 403,
                content={"detail": "Valid X-Omni-UI-Token or Bearer token required"},
            )

        secret_literals: list[str] = [
            s
            for s in (
                cfg.streamable_http_bearer_token,
                ui_session_token,
                cfg.gemini_api_key or "",
                *cfg.gemini_api_keys,
            )
            if s
        ]
        with contextlib.suppress(Exception):
            vault_obj = active_orchestrator.key_manager.vault
            if vault_obj is not None:
                secret_literals.extend(k for k in vault_obj.get_raw_keys() if k)
        secret_tuple = tuple(dict.fromkeys(secret_literals))

        def _scrub(val: Any) -> Any:
            if isinstance(val, str):
                cleaned = val
                for lit in secret_tuple:
                    if len(lit) >= 6 and lit in cleaned:
                        cleaned = cleaned.replace(lit, "[REDACTED_SECRET]")
                return redact_secrets(cleaned)
            if isinstance(val, Mapping):
                return {str(k): _scrub(v) for k, v in val.items()}
            if isinstance(val, list):
                return [_scrub(item) for item in val]
            if isinstance(val, tuple):
                return [_scrub(item) for item in val]
            return val

        schema_ver = await active_orchestrator.memory_store.get_schema_version()
        journal_mode = await active_orchestrator.memory_store.get_journal_mode()
        table_counts = await active_orchestrator.memory_store.get_table_row_counts()
        probe = cached_audio_probe[0]
        engine = desktop_audio_holder[0]
        key_snaps = active_orchestrator.key_manager.status_snapshot()
        healthy_keys = sum(1 for s in key_snaps if s.state.value == "HEALTHY")
        cooldown_keys = sum(1 for s in key_snaps if s.state.value == "COOLDOWN")
        exhausted_keys = sum(1 for s in key_snaps if s.state.value == "EXHAUSTED")

        audit_logger = active_orchestrator.policy_engine.audit_logger
        chain_valid = True
        chain_error: str | None = None
        recent_audit: list[dict[str, Any]] = []
        audit_checked = 0
        if audit_logger is not None and audit_logger.path.is_file():
            try:
                chain_valid = await asyncio.to_thread(
                    audit_logger.verify_chain, audit_logger.path
                )
            except (OSError, ValueError, RuntimeError) as exc:
                chain_valid = False
                chain_error = f"{type(exc).__name__}: {exc}"
            try:
                raw_lines = (
                    await asyncio.to_thread(
                        audit_logger.path.read_text, encoding="utf-8", errors="replace"
                    )
                ).splitlines()
                audit_checked = len(raw_lines)
                for ln in raw_lines[-100:]:
                    if not ln.strip():
                        continue
                    with contextlib.suppress(json.JSONDecodeError, ValueError):
                        parsed_entry = json.loads(ln)
                        if isinstance(parsed_entry, dict):
                            recent_audit.append(parsed_entry)
            except OSError:
                recent_audit = []

        bundle: dict[str, Any] = {
            "appVersion": get_app_version(),
            "generatedUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "platform": {
                "system": platform.system(),
                "release": platform.release(),
                "hostPlatform": cfg.host_platform.value,
                "pythonVersion": sys.version.split()[0],
            },
            "sqlite": {
                "schemaVersion": schema_ver,
                "journalMode": journal_mode,
                "tableCounts": table_counts,
            },
            "audio": {
                "profile": active_orchestrator.audio_profile.value,
                "listeningMode": active_orchestrator.listening_mode.value,
                "desktopAudioRunning": bool(engine is not None and engine.running),
                "available": bool(probe.audio_available) if probe is not None else False,
                "inputCount": len(probe.input_devices) if probe is not None else 0,
                "outputCount": len(probe.output_devices) if probe is not None else 0,
                "inputDevice": cfg.input_device,
                "outputDevice": cfg.output_device,
            },
            "spokes": active_orchestrator.mcp_router.spoke_metadata(),
            "androidTelemetry": active_orchestrator.android_telemetry,
            "runtime": {
                "fsmState": active_orchestrator.fsm.state.value,
                "circuitState": active_orchestrator.circuit_breaker.state.value,
                "activeModel": active_orchestrator.live_client.active_model,
                "localOnlyMode": bool(
                    active_orchestrator.build_ui_snapshot().get(
                        "localOnlyMode", cfg.local_only_mode
                    )
                ),
                "enableTls": _is_tls_ready(),
                "enableMdns": bool(cfg.enable_mdns_discovery),
                "enableHotkeys": bool(cfg.enable_hotkeys),
                "keyPool": {
                    "total": len(key_snaps),
                    "healthy": healthy_keys,
                    "cooldown": cooldown_keys,
                    "exhausted": exhausted_keys,
                    "keys": [
                        {
                            "maskedKey": s.masked_key,
                            "state": s.state.value,
                            "cooldownRemainingS": s.cooldown_remaining_s,
                        }
                        for s in key_snaps
                    ],
                },
            },
            "features": {
                "defaultBrowser": cfg.default_browser,
                "visionStreamFps": cfg.vision_stream_fps,
                "visionAutoStopSeconds": cfg.vision_auto_stop_seconds,
                "allowDynamicAppLaunch": cfg.allow_safe_unlisted_app_launch,
                "enableHinglishTier2Confirm": cfg.enable_hinglish_tier2_voice_confirm,
                "enableRateLimiting": cfg.enable_rate_limiting,
            },
            "audit": {
                "chainValid": chain_valid,
                "chainError": chain_error,
                "entriesChecked": audit_checked,
                "recentEntries": recent_audit,
            },
        }
        redacted_bundle = _scrub(bundle)
        return JSONResponse(
            status_code=200,
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": 'attachment; filename="omni-voice-diagnostics.json"',
            },
            content=redacted_bundle,
        )

    @app.post("/admin/shutdown")
    async def admin_shutdown(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/shutdown")
        if denied is not None:
            return denied
        loop = asyncio.get_running_loop()
        loop.call_later(0.15, shutdown_fn)
        return JSONResponse(status_code=200, content={"shuttingDown": True})

    @app.get("/admin/memories")
    async def admin_list_memories(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/memories")
        if denied is not None:
            return denied
        memories = await _serialize_memories()
        return JSONResponse(status_code=200, content={"memories": memories})

    @app.post("/admin/memories")
    async def admin_upsert_memory(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/memories")
        if denied is not None:
            return denied
        try:
            body = _MemoryUpsertRequest.model_validate(await request.json())
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        rec = await active_orchestrator.memory_store.upsert_memory(
            body.key,
            body.value,
            category=body.category,
        )
        await active_orchestrator.refresh_system_context()
        memories = await _serialize_memories()
        active_orchestrator._emit_ui_event({"type": "memories_list", "memories": memories})
        return JSONResponse(
            status_code=200,
            content={
                "saved": True,
                "memory": {
                    "key": rec.memory_key,
                    "category": rec.category,
                    "value": rec.value_text,
                    "updatedUtc": rec.updated_utc,
                },
            },
        )

    @app.delete("/admin/memories/{memory_key}")
    async def admin_delete_memory(memory_key: str, request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/memories/{key}")
        if denied is not None:
            return denied
        deleted = await active_orchestrator.memory_store.delete_memory(memory_key)
        await active_orchestrator.refresh_system_context()
        memories = await _serialize_memories()
        active_orchestrator._emit_ui_event({"type": "memories_list", "memories": memories})
        return JSONResponse(status_code=200, content={"deleted": deleted, "key": memory_key})

    @app.delete("/admin/memories")
    async def admin_clear_memories(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/memories")
        if denied is not None:
            return denied
        removed = await active_orchestrator.memory_store.clear_memories()
        await active_orchestrator.refresh_system_context()
        active_orchestrator._emit_ui_event({"type": "memories_list", "memories": []})
        return JSONResponse(status_code=200, content={"clearedCount": removed})

    @app.post("/admin/pairing/enable")
    async def admin_pairing_enable(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/pairing/enable")
        if denied is not None:
            return denied
        pairing_manager.enable(ttl_seconds=300)
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(status_code=200, content=pairing_manager.status())

    @app.post("/admin/pairing/disable")
    async def admin_pairing_disable(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/admin/pairing/disable")
        if denied is not None:
            return denied
        pairing_manager.disable()
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(status_code=200, content=pairing_manager.status())

    @app.get("/pairing/payload")
    async def pairing_payload(request: Request) -> JSONResponse:
        denied = await _require_loopback_bearer(request, "/pairing/payload")
        if denied is not None:
            return denied
        host_override = request.query_params.get("host")
        port_override = request.url.port or 8765
        try:
            bundle = await asyncio.to_thread(
                build_pairing_qr_bundle,
                port=port_override,
                bearer_token=cfg.streamable_http_bearer_token,
                ca_cert_path=_resolve_ca_cert_path(),
                selected_ip=host_override,
                tls_enabled=_is_tls_ready(),
            )
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})
        return JSONResponse(
            status_code=200,
            content={**pairing_manager.status(), **bundle},
        )

    @app.post("/api/pairing/ensure-certs")
    async def api_pairing_ensure_certs(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/pairing/ensure-certs", require_json=True
        )
        if denied is not None:
            return denied
        certs_dir = cfg.ca_cert_path.parent if cfg.ca_cert_path is not None else Path("certs")
        ensure_result = await asyncio.to_thread(ensure_pairing_tls_certs, certs_dir)
        ca_crt = _resolve_ca_cert_path() or (certs_dir / "ca.crt")
        port_override = request.url.port or 8765
        host_override = request.query_params.get("host")
        bundle = await asyncio.to_thread(
            build_pairing_qr_bundle,
            port=port_override,
            bearer_token=cfg.streamable_http_bearer_token,
            ca_cert_path=ca_crt if ca_crt.is_file() else None,
            selected_ip=host_override,
            tls_enabled=_is_tls_ready(),
        )
        return JSONResponse(
            status_code=200,
            content={"ensureResult": ensure_result, **pairing_manager.status(), **bundle},
        )

    @app.get("/api/onboarding/status")
    async def api_onboarding_status(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/onboarding/status")
        if denied is not None:
            return denied
        payload = await _serialize_onboarding_status()
        return JSONResponse(status_code=200, content=payload)

    @app.get("/api/onboarding/tour")
    async def api_onboarding_tour_get(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/onboarding/tour")
        if denied is not None:
            return denied
        raw_state = await active_orchestrator.memory_store.get_onboarding_tour_state()
        record = load_tour_state_from_raw(raw_state)
        return JSONResponse(status_code=200, content=serialize_tour_payload(record))

    @app.put("/api/onboarding/tour")
    async def api_onboarding_tour_put(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/onboarding/tour", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = TourStateUpdateRequest.model_validate(await request.json())
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        raw_current = await active_orchestrator.memory_store.get_onboarding_tour_state()
        current = load_tour_state_from_raw(raw_current)
        updated = apply_tour_state_update(current, body)
        await active_orchestrator.memory_store.save_onboarding_tour_state(
            updated.model_dump(by_alias=True)
        )
        return JSONResponse(status_code=200, content=serialize_tour_payload(updated))

    @app.post("/api/onboarding/keys/validate-and-save")
    async def api_onboarding_save_key(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/onboarding/keys/validate-and-save", require_json=True
        )
        if denied is not None:
            return denied
        vault = _resolve_active_vault()
        if vault is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Encrypted secret vault path is unavailable"},
            )
        try:
            body = _OnboardingKeySaveRequest.model_validate(await request.json())
            repaired, _ = normalize_and_repair_key(body.apiKey)
            if len(repaired) < 10 or any(ch.isspace() or ord(ch) < 32 for ch in repaired):
                raise ValueError("Invalid Gemini API key format")
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        outcome = await active_orchestrator.key_manager.probe_candidate_key(repaired)
        if not outcome.ok:
            return JSONResponse(
                status_code=422,
                content={
                    "detail": (
                        "API key probe failed "
                        f"({outcome.error_code or outcome.message or 'INVALID'})."
                    ),
                    "probe": {
                        "ok": False,
                        "statusCode": outcome.status_code,
                        "errorCode": outcome.error_code,
                        "message": outcome.message,
                    },
                },
            )

        try:
            saved_preview = vault.add_key(repaired, label=body.label)
        except ValueError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        await active_orchestrator.reload_keys(dotenv_path=dotenv_path)
        if (
            cfg.auto_connect_live
            and not active_orchestrator.is_offline_active()
            and not active_orchestrator.live_client.connected
        ):
            with contextlib.suppress(Exception):
                await active_orchestrator.ensure_live_connected()
        active_orchestrator.emit_state_snapshot()
        status_payload = await _serialize_onboarding_status()
        return JSONResponse(
            status_code=200,
            content={
                "saved": True,
                "key": {
                    "keyId": saved_preview.key_id,
                    "maskedKey": saved_preview.masked_key,
                    "label": saved_preview.label,
                    "createdUtc": saved_preview.created_utc,
                    "backend": saved_preview.backend,
                },
                "status": status_payload,
            },
        )

    @app.delete("/api/onboarding/keys/{key_id}")
    async def api_onboarding_delete_key(key_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/onboarding/keys/{key_id}"
        )
        if denied is not None:
            return denied
        vault = _resolve_active_vault()
        if vault is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Encrypted secret vault is unavailable"},
            )
        removed = vault.delete_key(key_id)
        if not removed:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Unknown vault key ID: {key_id}"},
            )
        await active_orchestrator.reload_keys(dotenv_path=dotenv_path)
        active_orchestrator.emit_state_snapshot()
        payload = await _serialize_onboarding_status()
        return JSONResponse(status_code=200, content=payload)

    @app.get("/api/onboarding/audio/probe")
    async def api_onboarding_audio_probe(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/onboarding/audio/probe")
        if denied is not None:
            return denied
        audio_probe = await asyncio.to_thread(probe_audio_devices)
        cached_audio_probe[0] = audio_probe
        snap = await active_orchestrator.memory_store.get_operator_settings()
        return JSONResponse(
            status_code=200,
            content={
                "audioAvailable": audio_probe.audio_available,
                "inputDevices": list(audio_probe.input_devices),
                "outputDevices": list(audio_probe.output_devices),
                "defaultInput": audio_probe.default_input,
                "defaultOutput": audio_probe.default_output,
                "selectedInput": (
                    selected_devices["input"]
                    or snap.audio_defaults.input_device
                    or audio_probe.default_input
                ),
                "selectedOutput": (
                    selected_devices["output"]
                    or snap.audio_defaults.output_device
                    or audio_probe.default_output
                ),
                "error": audio_probe.error,
            },
        )

    @app.put("/api/onboarding/audio/defaults")
    async def api_onboarding_audio_defaults(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/onboarding/audio/defaults", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _OnboardingAudioDefaultsRequest.model_validate(await request.json())
            existing_ops = await active_orchestrator.memory_store.get_operator_settings()
            next_policy = (
                body.autoSwitchPolicy
                if body.autoSwitchPolicy is not None
                else existing_ops.audio_defaults.auto_switch_policy
            )
            saved = await active_orchestrator.memory_store.update_audio_defaults(
                input_device=body.inputDevice,
                output_device=body.outputDevice,
                auto_switch_policy=next_policy,
            )
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        if saved.auto_switch_policy is not None:
            active_orchestrator.set_audio_auto_switch_policy(
                AudioAutoSwitchPolicy(saved.auto_switch_policy)
            )
        async with audio_handoff_lock:
            await _apply_selected_desktop_devices_locked(
                saved.input_device,
                saved.output_device,
            )
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={
                "saved": True,
                "inputDevice": saved.input_device,
                "outputDevice": saved.output_device,
                "autoSwitchPolicy": active_orchestrator.audio_auto_switch_policy.value,
            },
        )

    @app.put("/api/settings/audio-routing")
    async def api_settings_audio_routing(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/audio-routing", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _AudioRoutingPolicyRequest.model_validate(await request.json())
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        existing_ops = await active_orchestrator.memory_store.get_operator_settings()
        saved = await active_orchestrator.memory_store.update_audio_defaults(
            input_device=existing_ops.audio_defaults.input_device,
            output_device=existing_ops.audio_defaults.output_device,
            auto_switch_policy=body.autoSwitchPolicy,
        )
        active_orchestrator.set_audio_auto_switch_policy(
            AudioAutoSwitchPolicy(body.autoSwitchPolicy)
        )
        return JSONResponse(
            status_code=200,
            content={
                "saved": True,
                "autoSwitchPolicy": saved.auto_switch_policy,
            },
        )

    @app.post("/api/settings/audio-routing/revert")
    async def api_settings_audio_routing_revert(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/audio-routing/revert"
        )
        if denied is not None:
            return denied
        res = await active_orchestrator.revert_last_audio_switch()
        status_code = 200 if res.get("ok") else 409
        return JSONResponse(status_code=status_code, content=res)

    @app.get("/api/updater/status")
    async def api_updater_status(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/updater/status")
        if denied is not None:
            return denied
        return JSONResponse(
            status_code=200,
            content=app_state_updater_ref[0].status_snapshot().model_dump(),
        )

    @app.post("/api/updater/check")
    async def api_updater_check(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/updater/check")
        if denied is not None:
            return denied
        force = True
        raw_body = await request.body()
        if raw_body.strip():
            try:
                parsed = UpdateCheckRequest.model_validate_json(raw_body)
                force = parsed.force
            except Exception as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        status_snap = await app_state_updater_ref[0].check_for_updates(force=force)
        return JSONResponse(status_code=200, content=status_snap.model_dump())

    @app.post("/api/updater/install")
    async def api_updater_install(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/updater/install")
        if denied is not None:
            return denied
        raw_body = await request.body()
        target_ver: str | None = None
        if raw_body.strip():
            try:
                parsed_inst = UpdateInstallRequest.model_validate_json(raw_body)
                target_ver = parsed_inst.targetVersion
            except Exception as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        svc = app_state_updater_ref[0]
        cur_snap = svc.status_snapshot()
        if cur_snap.installMode in {"git_dev", "unix_source"}:
            res_snap = await svc.run_install_pipeline(target_version=target_ver)
            return JSONResponse(status_code=409, content=res_snap.model_dump())
        if cur_snap.state == "idle" or (
            not cur_snap.updateAvailable and cur_snap.state != "applying"
        ):
            cur_snap = await svc.check_for_updates(force=True)
        if target_ver and cur_snap.latestVersion and (
            target_ver.strip().lstrip("vV") != cur_snap.latestVersion
        ):
            res_snap = await svc.run_install_pipeline(target_version=target_ver)
            return JSONResponse(status_code=422, content=res_snap.model_dump())
        snap_out = svc.schedule_install()
        return JSONResponse(status_code=202, content=snap_out.model_dump())

    @app.get("/pairing/ca.crt")
    async def pairing_ca_cert() -> Response:
        if not pairing_manager.is_active():
            return JSONResponse(
                status_code=403,
                content={
                    "detail": (
                        "Android pairing mode is disabled or expired. "
                        "Enable the 5-minute pairing window in Operator Console first."
                    )
                },
            )
        ca_path = _resolve_ca_cert_path()
        if ca_path is None or not ca_path.is_file():
            return JSONResponse(
                status_code=404,
                content={"detail": "CA certificate not found on Core Hub"},
            )
        cert_bytes = await asyncio.to_thread(ca_path.read_bytes)
        return Response(
            content=cert_bytes,
            media_type="application/x-x509-ca-cert",
            headers={
                "Content-Disposition": 'attachment; filename="omni-voice-ca.crt"',
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/settings")
    async def api_get_settings(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/settings")
        if denied is not None:
            return denied
        payload = await _serialize_operator_settings()
        return JSONResponse(status_code=200, content=payload)

    @app.put("/api/settings/weather")
    async def api_update_weather(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/weather", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _WeatherSettingsRequest.model_validate(await request.json())
            await active_orchestrator.memory_store.update_weather_settings(
                city=body.city,
                latitude=body.latitude,
                longitude=body.longitude,
                units=body.units,
            )
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.get("/api/settings/weather/geocode")
    async def api_geocode_weather_city(request: Request, q: str = "") -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/weather/geocode"
        )
        if denied is not None:
            return denied
        query = " ".join(q.strip().split())
        if len(query) < 2 or len(query) > 80:
            return JSONResponse(
                status_code=422,
                content={"detail": "City query must be between 2 and 80 characters"},
            )
        variants, qualifiers = _normalize_city_search_variants(query)
        matches: list[dict[str, Any]] = []
        seen_coords: set[tuple[str, float, float]] = set()
        had_success = False
        last_exc: Exception | None = None

        for variant in variants:
            lookup_url = (
                "https://geocoding-api.open-meteo.com/v1/search"
                f"?name={quote(variant)}&count=8&language=en&format=json"
            )
            try:
                raw_json = await _geocode_fetch_json(lookup_url)
                had_success = True
                parsed = json.loads(raw_json)
                raw_results = parsed.get("results") if isinstance(parsed, dict) else []
                if isinstance(raw_results, list):
                    ranked = sorted(
                        (it for it in raw_results if isinstance(it, dict)),
                        key=lambda it: _score_geocode_match(it, qualifiers),
                        reverse=True,
                    )
                    for item in ranked:
                        lat_v = item.get("latitude")
                        lon_v = item.get("longitude")
                        name_v = item.get("name")
                        if (
                            isinstance(name_v, str)
                            and isinstance(lat_v, (int, float))
                            and isinstance(lon_v, (int, float))
                        ):
                            rlat = round(float(lat_v), 4)
                            rlon = round(float(lon_v), 4)
                            key = (name_v.lower(), rlat, rlon)
                            if key in seen_coords:
                                continue
                            seen_coords.add(key)
                            matches.append(
                                {
                                    "name": name_v,
                                    "admin1": str(item.get("admin1") or ""),
                                    "country": str(item.get("country") or ""),
                                    "latitude": rlat,
                                    "longitude": rlon,
                                }
                            )
                            if len(matches) >= 5:
                                break
                if matches:
                    break
            except Exception as exc:
                last_exc = exc

        if not matches and variants:
            nom_url = (
                "https://nominatim.openstreetmap.org/search"
                f"?q={quote(variants[0])}&format=jsonv2&addressdetails=1&limit=5"
            )
            try:
                nom_raw = await _geocode_fetch_json(nom_url)
                had_success = True
                nom_list = json.loads(nom_raw)
                if isinstance(nom_list, list):
                    for item in nom_list[:5]:
                        if not isinstance(item, dict):
                            continue
                        try:
                            rlat = round(float(item.get("lat", "")), 4)
                            rlon = round(float(item.get("lon", "")), 4)
                        except (TypeError, ValueError):
                            continue
                        raw_addr = item.get("address")
                        addr: dict[str, Any] = (
                            raw_addr if isinstance(raw_addr, dict) else {}
                        )
                        city_name = str(
                            addr.get("city")
                            or addr.get("town")
                            or addr.get("village")
                            or addr.get("county")
                            or item.get("name")
                            or str(item.get("display_name") or "").split(",", 1)[0]
                        ).strip()
                        if not city_name:
                            continue
                        key = (city_name.lower(), rlat, rlon)
                        if key in seen_coords:
                            continue
                        seen_coords.add(key)
                        matches.append(
                            {
                                "name": city_name,
                                "admin1": str(addr.get("state") or ""),
                                "country": str(addr.get("country") or ""),
                                "latitude": rlat,
                                "longitude": rlon,
                            }
                        )
            except Exception as exc:
                last_exc = exc

        if matches or had_success:
            return JSONResponse(
                status_code=200,
                content={"results": matches[:5], "offlineFallback": False},
            )
        _LOGGER.debug(
            "settings.geocode_unreachable",
            error=type(last_exc).__name__ if last_exc is not None else "unknown",
        )
        return JSONResponse(
            status_code=200,
            content={
                "results": [],
                "offlineFallback": True,
                "error": (
                    "Geocoding service unreachable (offline or timed out); "
                    "enter latitude and longitude manually."
                ),
            },
        )

    @app.get("/api/settings/weather/reverse")
    async def api_reverse_weather_coords(
        request: Request, lat: float, lon: float
    ) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/weather/reverse"
        )
        if denied is not None:
            return denied
        if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
            return JSONResponse(
                status_code=422,
                content={"detail": "Latitude must be [-90, 90] and longitude [-180, 180]."},
            )
        rlat = round(float(lat), 4)
        rlon = round(float(lon), 4)
        rev_url = (
            "https://nominatim.openstreetmap.org/reverse"
            f"?lat={rlat}&lon={rlon}&format=jsonv2&addressdetails=1"
        )
        try:
            raw = await _geocode_fetch_json(rev_url)
            parsed = json.loads(raw)
            raw_addr = parsed.get("address") if isinstance(parsed, dict) else None
            addr: dict[str, Any] = raw_addr if isinstance(raw_addr, dict) else {}
            city_name = str(
                addr.get("city")
                or addr.get("town")
                or addr.get("village")
                or addr.get("state_district")
                or addr.get("state")
                or (parsed.get("name") if isinstance(parsed, dict) else "")
                or "Current Location"
            ).strip()
            country = str(addr.get("country") or "").strip()
            return JSONResponse(
                status_code=200,
                content={
                    "city": city_name,
                    "admin1": str(addr.get("state") or "").strip(),
                    "country": country,
                    "latitude": rlat,
                    "longitude": rlon,
                },
            )
        except Exception:
            return JSONResponse(
                status_code=200,
                content={
                    "city": "Current Location",
                    "admin1": "",
                    "country": "",
                    "latitude": rlat,
                    "longitude": rlon,
                },
            )

    @app.get("/api/settings/weather/detect")
    async def api_detect_weather_location(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/weather/detect"
        )
        if denied is not None:
            return denied
        providers = (
            "https://ipwho.is/",
            "https://ipapi.co/json/",
        )
        for url in providers:
            try:
                raw = await _geocode_fetch_json(url)
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    continue
                if parsed.get("success") is False or parsed.get("error"):
                    continue
                lat_v = parsed.get("latitude")
                lon_v = parsed.get("longitude")
                if not isinstance(lat_v, (int, float)) or not isinstance(lon_v, (int, float)):
                    continue
                city_v = str(parsed.get("city") or parsed.get("region") or "").strip()
                country_v = str(
                    parsed.get("country_name") or parsed.get("country") or ""
                ).strip()
                if not city_v and country_v:
                    city_v = country_v
                if not city_v:
                    city_v = "Current Location"
                return JSONResponse(
                    status_code=200,
                    content={
                        "detected": True,
                        "city": city_v,
                        "admin1": str(parsed.get("region") or "").strip(),
                        "country": country_v,
                        "latitude": round(float(lat_v), 4),
                        "longitude": round(float(lon_v), 4),
                    },
                )
            except Exception as exc:
                _LOGGER.debug("settings.detect_provider_failed", error=type(exc).__name__)
                continue
        return JSONResponse(
            status_code=200,
            content={
                "detected": False,
                "error": (
                    "Could not auto-detect location (offline or blocked). "
                    "Type a city name or enter latitude/longitude manually."
                ),
            },
        )

    @app.post("/api/settings/rss")
    async def api_add_rss_feed(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/rss", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _RssFeedCreateRequest.model_validate(await request.json())
            valid_url = validate_custom_rss_feed_url(body.url)
        except (SsrfBlockedError, ValueError) as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        snap = await active_orchestrator.memory_store.get_operator_settings()
        new_feed = CustomRssFeedRecord(
            id=f"rss_{secrets.token_hex(4)}",
            name=body.name.strip(),
            url=valid_url,
            category=body.category.strip().lower(),
            enabled=body.enabled,
        )
        try:
            await active_orchestrator.memory_store.set_custom_rss_feeds([*snap.rss_feeds, new_feed])
        except (SsrfBlockedError, ValueError) as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.post("/api/settings/rss/{feed_id}/toggle")
    async def api_toggle_rss_feed(feed_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/rss/toggle"
        )
        if denied is not None:
            return denied
        snap = await active_orchestrator.memory_store.get_operator_settings()
        updated_feeds: list[CustomRssFeedRecord] = []
        found = False
        for f in snap.rss_feeds:
            if f.id == feed_id:
                found = True
                updated_feeds.append(
                    CustomRssFeedRecord(
                        id=f.id,
                        name=f.name,
                        url=f.url,
                        category=f.category,
                        enabled=not f.enabled,
                    )
                )
            else:
                updated_feeds.append(f)
        if not found:
            return JSONResponse(status_code=404, content={"detail": f"Unknown feed: {feed_id}"})
        await active_orchestrator.memory_store.set_custom_rss_feeds(updated_feeds)
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.delete("/api/settings/rss/{feed_id}")
    async def api_delete_rss_feed(feed_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/rss/{feed_id}"
        )
        if denied is not None:
            return denied
        snap = await active_orchestrator.memory_store.get_operator_settings()
        remaining = [f for f in snap.rss_feeds if f.id != feed_id]
        if len(remaining) == len(snap.rss_feeds):
            return JSONResponse(status_code=404, content={"detail": f"Unknown feed: {feed_id}"})
        await active_orchestrator.memory_store.set_custom_rss_feeds(remaining)
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.post("/api/settings/allowlist")
    async def api_add_allowlist_app(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/allowlist", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _AllowlistAppRequest.model_validate(await request.json())
            stem = validate_custom_tier1_app_name(body.appName)
        except ValueError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        snap = await active_orchestrator.memory_store.get_operator_settings()
        if stem not in snap.custom_tier1_apps:
            try:
                await active_orchestrator.memory_store.set_custom_tier1_apps(
                    [*snap.custom_tier1_apps, stem]
                )
            except ValueError as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.delete("/api/settings/allowlist/{app_name}")
    async def api_delete_allowlist_app(app_name: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/allowlist/{app_name}"
        )
        if denied is not None:
            return denied
        target_norm = app_name.strip().lower()
        snap = await active_orchestrator.memory_store.get_operator_settings()
        remaining = [a for a in snap.custom_tier1_apps if a.lower() != target_norm]
        if len(remaining) == len(snap.custom_tier1_apps):
            return JSONResponse(
                status_code=404,
                content={"detail": f"Custom allowlist app not found: {app_name}"},
            )
        await active_orchestrator.memory_store.set_custom_tier1_apps(remaining)
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.post("/api/settings/privacy")
    async def api_add_privacy_rule(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/privacy", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _PrivacyRuleCreateRequest.model_validate(await request.json())
            pat_clean, kind_clean = validate_custom_privacy_rule(body.pattern, body.kind)
        except ValueError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        snap = await active_orchestrator.memory_store.get_operator_settings()
        new_rule = CustomPrivacyRuleRecord(
            id=f"priv_{secrets.token_hex(4)}",
            pattern=pat_clean,
            kind=kind_clean,
        )
        try:
            await active_orchestrator.memory_store.set_custom_privacy_rules(
                [*snap.custom_privacy_rules, new_rule]
            )
        except ValueError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.delete("/api/settings/privacy/{rule_id}")
    async def api_delete_privacy_rule(rule_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/privacy/{rule_id}"
        )
        if denied is not None:
            return denied
        snap = await active_orchestrator.memory_store.get_operator_settings()
        remaining = [r for r in snap.custom_privacy_rules if r.id != rule_id]
        if len(remaining) == len(snap.custom_privacy_rules):
            return JSONResponse(
                status_code=404,
                content={"detail": f"Unknown privacy rule: {rule_id}"},
            )
        await active_orchestrator.memory_store.set_custom_privacy_rules(remaining)
        await active_orchestrator.reload_operator_settings()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.put("/api/settings/accessibility")
    async def api_update_accessibility(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/accessibility", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _AccessibilitySettingsRequest.model_validate(await request.json())
            validate_hotkey_map(body.hotkeys)
            saved_a11y = await active_orchestrator.memory_store.update_accessibility_settings(
                high_contrast=body.highContrast,
                font_scale=body.fontScale,
                verbose_audio_readback=body.verboseAudioReadback,
                hotkeys=body.hotkeys,
            )
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        await active_orchestrator.reload_operator_settings()
        if hotkey_holder[0] is not None:
            with contextlib.suppress(Exception):
                hotkey_holder[0].reconfigure(saved_a11y.hotkeys)
        active_orchestrator.emit_state_snapshot()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.post("/api/settings/reset")
    async def api_reset_settings(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/settings/reset", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _SettingsResetRequest.model_validate(await request.json())
            await active_orchestrator.memory_store.reset_operator_settings(body.section)
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        await active_orchestrator.reload_operator_settings()
        if body.section in {"accessibility", "all"} and hotkey_holder[0] is not None:
            with contextlib.suppress(Exception):
                hotkey_holder[0].reconfigure(HOTKEY_ACTION_DEFAULTS)
        active_orchestrator.emit_state_snapshot()
        payload = await _serialize_operator_settings()
        _emit_settings_updated_event(str(payload["updatedUtc"]))
        return JSONResponse(status_code=200, content=payload)

    @app.get("/api/routines")
    async def api_list_routines(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/routines")
        if denied is not None:
            return denied
        return JSONResponse(status_code=200, content=await _serialize_routines())

    @app.post("/api/routines")
    async def api_upsert_routine(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/routines", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = RoutineUpsertPayload.model_validate(await request.json())
            validated_steps = validate_routine_steps(
                body.steps,
                platform=cfg.host_platform,
                policy_engine=active_orchestrator.policy_engine,
            )
        except Exception as exc:
            err_txt = str(exc)
            status = 403 if "Tier-3" in err_txt else 422
            return JSONResponse(status_code=status, content={"detail": err_txt})

        existing = (
            await active_orchestrator.memory_store.get_routine(body.routine_id)
            if body.routine_id
            else None
        )
        saved = await active_orchestrator.memory_store.upsert_routine(
            name=body.name,
            trigger_phrases=body.trigger_phrases,
            description=body.description,
            steps=validated_steps,
            enabled=body.enabled,
            routine_id=existing.routine_id if existing is not None else body.routine_id,
            is_builtin=existing.is_builtin if existing is not None else False,
        )
        await active_orchestrator.refresh_system_context()
        active_orchestrator._emit_ui_event({"type": "routines_updated"})
        return JSONResponse(
            status_code=200,
            content={
                "saved": True,
                "routine": serialize_routine_record(saved, quarantine_for_llm=False),
                **(await _serialize_routines()),
            },
        )

    @app.post("/api/routines/{routine_id}/toggle")
    async def api_toggle_routine(routine_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/routines/{id}/toggle"
        )
        if denied is not None:
            return denied
        target = await active_orchestrator.memory_store.get_routine(routine_id)
        if target is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Routine '{routine_id}' not found"},
            )
        desired: bool | None = None
        raw_body = await request.body()
        if raw_body.strip():
            try:
                parsed_json = json.loads(raw_body.decode("utf-8"))
                if isinstance(parsed_json, dict) and isinstance(parsed_json.get("enabled"), bool):
                    desired = bool(parsed_json["enabled"])
            except Exception as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        next_enabled = (not target.enabled) if desired is None else desired
        updated = await active_orchestrator.memory_store.set_routine_enabled(
            target.routine_id, next_enabled
        )
        await active_orchestrator.refresh_system_context()
        active_orchestrator._emit_ui_event({"type": "routines_updated"})
        return JSONResponse(
            status_code=200,
            content={
                "routine": serialize_routine_record(
                    updated if updated is not None else target, quarantine_for_llm=False
                ),
                **(await _serialize_routines()),
            },
        )

    @app.delete("/api/routines/{routine_id}")
    async def api_delete_routine(routine_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/routines/{id}")
        if denied is not None:
            return denied
        deleted = await active_orchestrator.memory_store.delete_routine(routine_id)
        if not deleted:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Routine '{routine_id}' not found"},
            )
        await active_orchestrator.refresh_system_context()
        active_orchestrator._emit_ui_event({"type": "routines_updated"})
        return JSONResponse(
            status_code=200,
            content={"deleted": True, "routineId": routine_id, **(await _serialize_routines())},
        )

    @app.post("/api/routines/{routine_id}/run")
    async def api_run_routine(routine_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/routines/{id}/run")
        if denied is not None:
            return denied
        target = await active_orchestrator.memory_store.get_routine(routine_id)
        if target is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Routine '{routine_id}' not found"},
            )
        if not target.enabled:
            return JSONResponse(
                status_code=409,
                content={
                    "detail": (
                        f"Routine '{target.name}' is currently disabled. Enable it first."
                    )
                },
            )
        env = await active_orchestrator.run_saved_routine(target, source_mode="ui")
        data_dict = dict(env.data) if isinstance(env.data, dict) else {}
        summary = str(
            data_dict.get("summary")
            or (env.error.message if env.error is not None else f"Executed routine {target.name}.")
        )
        return JSONResponse(
            status_code=200,
            content={
                "ok": env.ok,
                "routineId": target.routine_id,
                "routineName": target.name,
                "summary": summary,
                "pausedTier2": env.confirmation_challenge is not None,
                "challenge": (
                    env.confirmation_challenge.model_dump(by_alias=True)
                    if env.confirmation_challenge is not None
                    else None
                ),
                "data": data_dict,
                "error": env.error.model_dump(by_alias=True) if env.error is not None else None,
                **(await _serialize_routines()),
            },
        )

    async def _serialize_reminders_payload() -> dict[str, Any]:
        rems = await active_orchestrator.refresh_reminders_cache()
        snap = active_orchestrator.build_ui_snapshot()
        return {
            "count": len(rems),
            "reminders": rems,
            "ringingReminder": snap.get("ringingReminder"),
        }

    @app.get("/api/reminders")
    async def api_list_reminders(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/reminders", require_ui_read=True
        )
        if denied is not None:
            return denied
        return JSONResponse(status_code=200, content=await _serialize_reminders_payload())

    @app.post("/api/reminders")
    async def api_create_reminder(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/reminders", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _ReminderCreateRequest.model_validate(await request.json())
            parsed = parse_reminder_schedule(
                duration_seconds=body.durationSeconds,
                when_text=body.whenText,
                trigger_at_iso=body.triggerAtIso,
                rrule=body.rrule,
            )
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        if body.routineId:
            attached = await active_orchestrator.memory_store.get_routine(body.routineId)
            if attached is None:
                return JSONResponse(
                    status_code=404,
                    content={"detail": f"Routine '{body.routineId}' not found"},
                )
            try:
                validate_routine_steps(
                    [
                        {
                            "toolName": st.tool_name,
                            "arguments": dict(st.arguments),
                            "delayMs": st.delay_ms,
                            "onError": st.on_error,
                            "label": st.label,
                            "targetPlatform": st.target_platform,
                        }
                        for st in attached.steps
                    ],
                    platform=cfg.host_platform,
                    policy_engine=active_orchestrator.policy_engine,
                    require_tier1_only=True,
                )
            except ValueError as exc:
                return JSONResponse(status_code=403, content={"detail": str(exc)})

        clean_title = body.title.strip() or body.kind.title()
        created = await active_orchestrator.memory_store.create_reminder(
            kind=body.kind,
            title=clean_title,
            due_epoch_ms=parsed.due_epoch_ms,
            local_time_hhmm=parsed.local_time_hhmm,
            tz_name=parsed.tz_name,
            rrule=parsed.rrule,
            target_device=body.targetDevice.strip().lower(),
            routine_id=body.routineId,
        )
        payload = await _serialize_reminders_payload()
        active_orchestrator._emit_ui_event({"type": "reminders_updated"})
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={
                "saved": True,
                "scheduleSummary": parsed.normalized_summary,
                "reminder": serialize_reminder_record(created, quarantine_title=False),
                **payload,
            },
        )

    @app.post("/api/reminders/{reminder_id}/snooze")
    async def api_snooze_reminder(reminder_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/reminders/{id}/snooze", require_json=True
        )
        if denied is not None:
            return denied
        minutes = 5
        raw_body = await request.body()
        if raw_body.strip():
            try:
                body = _ReminderSnoozeRequest.model_validate(json.loads(raw_body.decode("utf-8")))
                minutes = body.minutes
            except Exception as exc:
                return JSONResponse(status_code=422, content={"detail": str(exc)})
        target = await active_orchestrator.memory_store.get_reminder(reminder_id)
        if target is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Reminder '{reminder_id}' not found"},
            )
        updated = await active_orchestrator.snooze_active_reminder(
            target.reminder_id, minutes=minutes
        )
        payload = await _serialize_reminders_payload()
        return JSONResponse(
            status_code=200,
            content={
                "snoozed": True,
                "reminder": updated
                or serialize_reminder_record(target, quarantine_title=False),
                **payload,
            },
        )

    @app.post("/api/reminders/{reminder_id}/dismiss")
    async def api_dismiss_reminder(reminder_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/reminders/{id}/dismiss"
        )
        if denied is not None:
            return denied
        target = await active_orchestrator.memory_store.get_reminder(reminder_id)
        if target is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Reminder '{reminder_id}' not found"},
            )
        updated = await active_orchestrator.dismiss_active_reminder(target.reminder_id)
        payload = await _serialize_reminders_payload()
        return JSONResponse(
            status_code=200,
            content={
                "dismissed": True,
                "reminder": updated
                or serialize_reminder_record(target, quarantine_title=False),
                **payload,
            },
        )

    @app.post("/api/reminders/{reminder_id}/toggle")
    async def api_toggle_reminder(reminder_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/reminders/{id}/toggle"
        )
        if denied is not None:
            return denied
        target = await active_orchestrator.memory_store.get_reminder(reminder_id)
        if target is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Reminder '{reminder_id}' not found"},
            )
        if target.status in {"dismissed", "fired"}:
            return JSONResponse(
                status_code=409,
                content={"detail": f"Reminder '{reminder_id}' is already {target.status}."},
            )
        new_status = "scheduled" if target.status == "paused" else "paused"
        updated = await active_orchestrator.memory_store.update_reminder_state(
            target.reminder_id, status=new_status
        )
        payload = await _serialize_reminders_payload()
        active_orchestrator._emit_ui_event({"type": "reminders_updated"})
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={
                "reminder": serialize_reminder_record(
                    updated or target, quarantine_title=False
                ),
                **payload,
            },
        )

    @app.delete("/api/reminders/{reminder_id}")
    async def api_delete_reminder(reminder_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/reminders/{id}")
        if denied is not None:
            return denied
        target = await active_orchestrator.memory_store.get_reminder(reminder_id)
        if target is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Reminder '{reminder_id}' not found"},
            )
        if target.status == "ringing":
            await active_orchestrator.dismiss_active_reminder(target.reminder_id)
        deleted = await active_orchestrator.memory_store.delete_reminder(target.reminder_id)
        payload = await _serialize_reminders_payload()
        active_orchestrator._emit_ui_event({"type": "reminders_updated"})
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={"deleted": deleted, "reminderId": reminder_id, **payload},
        )

    @app.get("/api/knowledge/status")
    async def api_knowledge_status(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/knowledge/status", require_ui_read=True
        )
        if denied is not None:
            return denied
        snap_dict = await active_orchestrator.refresh_knowledge_status_cache()
        return JSONResponse(status_code=200, content=snap_dict)

    @app.post("/api/knowledge/sources")
    async def api_knowledge_add_source(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/knowledge/sources", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _KnowledgeSourceRequest.model_validate(await request.json())
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        try:
            added = await active_orchestrator.knowledge_store.add_source(
                body.scope, body.relativeSubdir
            )
            reidx = await active_orchestrator.knowledge_store.reindex_source(added.source_id)
        except PathSecurityError as exc:
            return JSONResponse(status_code=403, content={"detail": str(exc)})
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        status_dict = await active_orchestrator.refresh_knowledge_status_cache()
        active_orchestrator._emit_ui_event({"type": "knowledge_updated"})
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={
                "added": True,
                "source": {
                    "sourceId": added.source_id,
                    "scope": added.scope,
                    "rootRelPath": added.root_rel_path,
                },
                "filesIndexed": reidx.files_indexed,
                "chunksWritten": reidx.chunks_written,
                "status": status_dict,
            },
        )

    @app.delete("/api/knowledge/sources/{source_id}")
    async def api_knowledge_remove_source(source_id: str, request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/knowledge/sources/{source_id}"
        )
        if denied is not None:
            return denied
        removed = await active_orchestrator.knowledge_store.remove_source(source_id)
        if not removed:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Knowledge source '{source_id}' not found"},
            )
        status_dict = await active_orchestrator.refresh_knowledge_status_cache()
        active_orchestrator._emit_ui_event({"type": "knowledge_updated"})
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={"removed": True, "sourceId": source_id, "status": status_dict},
        )

    @app.post("/api/knowledge/reindex")
    async def api_knowledge_reindex(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(request, "/api/knowledge/reindex")
        if denied is not None:
            return denied
        with contextlib.suppress(Exception):
            await active_orchestrator.knowledge_store.ensure_default_documents_source()
        reidx = await active_orchestrator.knowledge_store.reindex_all()
        status_dict = await active_orchestrator.refresh_knowledge_status_cache()
        active_orchestrator._emit_ui_event({"type": "knowledge_updated"})
        active_orchestrator.emit_state_snapshot()
        return JSONResponse(
            status_code=200,
            content={
                "sourcesScanned": reidx.sources_scanned,
                "filesSeen": reidx.files_seen,
                "filesIndexed": reidx.files_indexed,
                "filesSkippedUnchanged": reidx.files_skipped_unchanged,
                "filesSkippedUnsafeOrError": reidx.files_skipped_unsafe_or_error,
                "chunksWritten": reidx.chunks_written,
                "filesPruned": reidx.files_pruned,
                "status": status_dict,
            },
        )

    @app.post("/api/knowledge/query")
    async def api_knowledge_query(request: Request) -> JSONResponse:
        denied = await _require_same_origin_loopback(
            request, "/api/knowledge/query", require_json=True
        )
        if denied is not None:
            return denied
        try:
            body = _KnowledgeQueryRequest.model_validate(await request.json())
        except Exception as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
        matches = await active_orchestrator.knowledge_store.query(
            body.query, scope=body.scope, top_k=body.topK
        )
        return JSONResponse(
            status_code=200,
            content={
                "query": sanitize_plain_text(body.query, max_chars=240),
                "scope": body.scope,
                "count": len(matches),
                "matches": [
                    {
                        "relPath": m.rel_path,
                        "scope": m.scope,
                        "chunkIndex": m.chunk_index,
                        "score": round(m.score, 4),
                        "quarantinedSnippet": m.quarantined_snippet,
                    }
                    for m in matches
                ],
            },
        )

    @app.api_route(
        "/sse",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    )
    @app.api_route(
        "/sse/{subpath:path}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    )
    async def banned_legacy_sse(subpath: str = "") -> JSONResponse:
        _LOGGER.warning("security.banned_legacy_sse_attempt", subpath=subpath)
        return JSONResponse(
            status_code=410,
            content={
                "detail": "Legacy HTTP+SSE transport is banned per OMNI-VOICE security policy"
            },
        )

    @app.post("/mcp")
    async def mcp_post(request: Request) -> Response:
        header_err = await _validate_mcp_headers(request)
        if header_err is not None:
            return header_err

        content_type = request.headers.get("content-type", "").lower()
        if "application/json" not in content_type:
            return JSONResponse(
                status_code=415,
                content={"detail": "Content-Type must be application/json"},
            )

        accept = request.headers.get("accept", "*/*").lower()
        if (
            "*/*" not in accept
            and "application/json" not in accept
            and "text/event-stream" not in accept
        ):
            return JSONResponse(
                status_code=406,
                content={"detail": "Accept must support application/json or text/event-stream"},
            )

        try:
            payload = await request.json()
        except Exception:
            return _jsonrpc_error_response(
                status_code=400,
                req_id=None,
                code=-32700,
                message="Invalid JSON-RPC payload",
            )

        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return _jsonrpc_error_response(
                status_code=400,
                req_id=payload.get("id") if isinstance(payload, dict) else None,
                code=-32600,
                message="Invalid JSON-RPC 2.0 request object",
            )

        if (
            "method" not in payload
            and "id" in payload
            and ("result" in payload or "error" in payload)
        ):
            session_id = request.headers.get("mcp-session-id")
            if not session_id:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Missing required Mcp-Session-Id header"},
                )
            session_state = mcp_sessions.get(session_id)
            req_id = payload.get("id")
            if session_state is None:
                return _jsonrpc_error_response(
                    status_code=404,
                    req_id=req_id,
                    code=-32001,
                    message="Unknown or expired Mcp-Session-Id",
                )
            resp_headers = {
                "Mcp-Session-Id": session_id,
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            }
            if ("result" in payload) == ("error" in payload):
                return _jsonrpc_error_response(
                    status_code=400,
                    req_id=req_id,
                    code=-32600,
                    message="JsonRpcResponse must contain exclusive result or error",
                    headers=resp_headers,
                )
            if not isinstance(req_id, str) or not req_id:
                return _jsonrpc_error_response(
                    status_code=404,
                    req_id=req_id,
                    code=-32001,
                    message="Unknown or expired outbound request id",
                    headers=resp_headers,
                )
            fut = session_state.pending_outbound.pop(req_id, None)
            if fut is None or fut.done():
                return _jsonrpc_error_response(
                    status_code=404,
                    req_id=req_id,
                    code=-32001,
                    message="Unknown or expired outbound request id",
                    headers=resp_headers,
                )
            fut.set_result(dict(payload))
            return Response(status_code=202, headers=resp_headers)

        method = payload.get("method")
        if not isinstance(method, str) or not method.strip():
            return _jsonrpc_error_response(
                status_code=400,
                req_id=payload.get("id"),
                code=-32600,
                message="Missing JSON-RPC method",
            )

        req_id = payload.get("id")
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            return _jsonrpc_error_response(
                status_code=400,
                req_id=req_id,
                code=-32602,
                message="JSON-RPC params must be an object",
            )

        if method == "initialize":
            try:
                spoke_platform, device_id, device_label = _detect_spoke_identity(request, params)
            except ValueError as exc:
                return _jsonrpc_error_response(
                    status_code=400,
                    req_id=req_id,
                    code=-32602,
                    message=f"Unsupported X-Omni-Spoke-Platform: {exc}",
                )
            session = mcp_sessions.mint(
                spoke_platform=spoke_platform,
                device_id=device_id,
                device_label=device_label,
            )
            resp_headers = {
                "Mcp-Session-Id": session.session_id,
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            }
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {
                            "name": "omni-voice-core-hub",
                            "version": get_app_version(),
                        },
                    },
                },
            )

        session_id = request.headers.get("mcp-session-id")
        if not session_id:
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Session-Id header"},
            )

        session_state = mcp_sessions.get(session_id)
        if session_state is None:
            return _jsonrpc_error_response(
                status_code=404,
                req_id=req_id,
                code=-32001,
                message="Unknown or expired Mcp-Session-Id",
            )

        resp_headers = {
            "Mcp-Session-Id": session_id,
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        }

        if "id" not in payload:
            return Response(status_code=202, headers=resp_headers)

        if method == "ping":
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={"jsonrpc": "2.0", "id": req_id, "result": {}},
            )

        if method == "tools/list":
            tools_payload = [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": _inline_schema_defs(
                        spec.input_model.model_json_schema(by_alias=True)
                    ),
                    "outputSchema": _build_mcp_tool_output_schema(
                        spec.output_model.model_json_schema(by_alias=True)
                    ),
                }
                for spec in TOOL_REGISTRY.values()
            ]
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": tools_payload},
                },
            )

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _jsonrpc_error_response(
                    status_code=400,
                    req_id=req_id,
                    code=-32602,
                    message="Missing required tool name",
                    headers=resp_headers,
                )
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error_response(
                    status_code=400,
                    req_id=req_id,
                    code=-32602,
                    message="Tool arguments must be a JSON object",
                    headers=resp_headers,
                )

            raw_meta = params.get("_meta")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            raw_platform = meta.get("platform") or params.get("platform")
            target_platform = cfg.host_platform
            if isinstance(raw_platform, str):
                try:
                    target_platform = OsPlatform(raw_platform)
                except ValueError:
                    return _jsonrpc_error_response(
                        status_code=400,
                        req_id=req_id,
                        code=-32602,
                        message=f"Unsupported platform identifier: {raw_platform!r}",
                        headers=resp_headers,
                    )

            nonce_val = arguments.get("confirmationNonce") or arguments.get("confirmation_nonce")
            nonce_str = nonce_val if isinstance(nonce_val, str) else None

            envelope = await active_orchestrator.evaluate_and_dispatch(
                tool_name=tool_name,
                args=arguments,
                platform=target_platform,
                actor="mcp_streamable_http",
                session_id=session_id,
                confirmation_nonce=nonce_str,
                confirmation_origin=ConfirmationOrigin.SYSTEM,
            )
            envelope_dict = envelope.model_dump(by_alias=True, mode="json")
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(envelope_dict, separators=(",", ":")),
                            }
                        ],
                        "structuredContent": envelope_dict,
                        "isError": not envelope.ok,
                    },
                },
            )

        return _jsonrpc_error_response(
            status_code=200,
            req_id=req_id,
            code=-32601,
            message=f"Method not found: {method}",
            headers=resp_headers,
        )

    @app.get("/mcp")
    async def mcp_get(request: Request) -> Response:
        header_err = await _validate_mcp_headers(request)
        if header_err is not None:
            return header_err

        session_id = request.headers.get("mcp-session-id")
        if not session_id:
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Session-Id header"},
            )
        session_state = mcp_sessions.get(session_id)
        if session_state is None:
            return JSONResponse(
                status_code=404,
                content={"detail": "Unknown or expired Mcp-Session-Id"},
            )

        session_state.sse_generation += 1
        my_gen = session_state.sse_generation
        prev_abort = session_state.sse_abort_event
        prev_started = session_state.sse_started_event
        prev_finished = session_state.sse_finished_event
        my_abort = asyncio.Event()
        my_started = asyncio.Event()
        my_finished = asyncio.Event()
        session_state.sse_abort_event = my_abort
        session_state.sse_started_event = my_started
        session_state.sse_finished_event = my_finished
        session_state.active_sse_streams += 1
        if prev_abort is not None:
            prev_abort.set()
        if (
            prev_started is not None
            and prev_started.is_set()
            and prev_finished is not None
            and not prev_finished.is_set()
        ):
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(prev_finished.wait(), timeout=0.5)
        if session_state.closed_event.is_set() or session_state.sse_generation != my_gen:
            session_state.active_sse_streams = max(0, session_state.active_sse_streams - 1)
            my_finished.set()
            return JSONResponse(
                status_code=404,
                content={"detail": "Unknown or expired Mcp-Session-Id"},
            )
        session_state.sse_ready_event.set()
        session_state.last_seen = time.monotonic()
        attached_transport: ReverseMcpSessionTransport | None = None
        if session_state.spoke_platform is not None:
            if session_state.reverse_transport is None:
                session_state.reverse_transport = ReverseMcpSessionTransport(
                    platform=session_state.spoke_platform,
                    session_id=session_id,
                    outbound_queue=session_state.outbound_queue,
                    pending_outbound=session_state.pending_outbound,
                    sse_ready_event=session_state.sse_ready_event,
                    closed_event=session_state.closed_event,
                    cancelled_outbound_ids=session_state.cancelled_outbound_ids,
                    device_id=session_state.device_id,
                    device_label=session_state.device_label,
                )
            attached_transport = session_state.reverse_transport
            prev_spoke = active_orchestrator.mcp_router.get_spoke(session_state.spoke_platform)
            if prev_spoke is not None and prev_spoke is not attached_transport:
                fail_fn = getattr(prev_spoke, "fail_pending", None)
                if callable(fail_fn):
                    fail_fn("Superseded by newer spoke SSE connection")
            active_orchestrator.mcp_router.register_spoke(
                session_state.spoke_platform,
                attached_transport,
            )
            active_orchestrator.on_spoke_topology_changed()

        async def _wait_http_disconnect() -> None:
            try:
                while not session_state.closed_event.is_set() and not my_abort.is_set():
                    msg = await request.receive()
                    if msg.get("type") == "http.disconnect":
                        return
            except BaseException:
                return

        async def _event_stream() -> AsyncIterator[str]:
            my_started.set()
            disconnect_task = asyncio.create_task(_wait_http_disconnect())
            closed_task = asyncio.create_task(session_state.closed_event.wait())
            abort_task = asyncio.create_task(my_abort.wait())
            try:
                if (
                    my_abort.is_set()
                    or session_state.sse_generation != my_gen
                    or session_state.closed_event.is_set()
                ):
                    return
                session_state.last_seen = time.monotonic()
                yield ": connected\n\n"
                while (
                    not session_state.closed_event.is_set()
                    and not my_abort.is_set()
                    and session_state.sse_generation == my_gen
                    and not disconnect_task.done()
                ):
                    if await request.is_disconnected():
                        break
                    queue_task = asyncio.create_task(session_state.outbound_queue.get())
                    try:
                        done, _ = await asyncio.wait(
                            {queue_task, closed_task, disconnect_task, abort_task},
                            timeout=15.0,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                    finally:
                        if not queue_task.done():
                            queue_task.cancel()
                            with contextlib.suppress(BaseException):
                                await queue_task
                    if (
                        abort_task in done
                        or my_abort.is_set()
                        or session_state.sse_generation != my_gen
                    ):
                        if (
                            queue_task in done
                            and not queue_task.cancelled()
                            and queue_task.exception() is None
                            and not session_state.closed_event.is_set()
                        ):
                            with contextlib.suppress(asyncio.QueueFull):
                                session_state.outbound_queue.put_nowait(queue_task.result())
                        break
                    if closed_task in done or disconnect_task in done:
                        break
                    if not done:
                        session_state.last_seen = time.monotonic()
                        yield ": keepalive\n\n"
                        continue
                    if queue_task in done:
                        payload = queue_task.result()
                        if _should_drop_cancelled_outbound_payload(payload, session_state):
                            _LOGGER.debug(
                                "mcp.sse_dropped_cancelled_outbound",
                                session_id=session_id,
                            )
                            continue
                        session_state.last_seen = time.monotonic()
                        yield f"event: message\ndata: {payload}\n\n"
            finally:
                for bg_task in (disconnect_task, closed_task, abort_task):
                    if not bg_task.done():
                        bg_task.cancel()
                        with contextlib.suppress(BaseException):
                            await bg_task
                session_state.active_sse_streams = max(0, session_state.active_sse_streams - 1)
                if session_state.sse_generation == my_gen:
                    session_state.sse_ready_event.clear()
                    if attached_transport is not None and session_state.spoke_platform is not None:
                        attached_transport.fail_pending("Spoke SSE stream disconnected")
                        if (
                            active_orchestrator.mcp_router.get_spoke(
                                session_state.spoke_platform
                            )
                            is attached_transport
                        ):
                            active_orchestrator.mcp_router.unregister_spoke(
                                session_state.spoke_platform
                            )
                            active_orchestrator.on_spoke_topology_changed()
                my_finished.set()

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Mcp-Session-Id": session_id,
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
                "Cache-Control": "no-cache",
            },
        )

    @app.delete("/mcp")
    async def mcp_delete(request: Request) -> Response:
        header_err = await _validate_mcp_headers(request)
        if header_err is not None:
            return header_err

        session_id = request.headers.get("mcp-session-id")
        if not session_id:
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Session-Id header"},
            )
        if not mcp_sessions.terminate(session_id):
            return JSONResponse(
                status_code=404,
                content={"detail": "Unknown or expired Mcp-Session-Id"},
            )
        return Response(status_code=204)

    @app.websocket("/ws/audio")
    async def ws_audio(websocket: WebSocket) -> None:
        await _ensure_store_ready()
        client_ip = websocket.client.host.strip() if websocket.client else "unknown"
        is_lb_ws = _is_loopback_websocket(websocket)
        if cfg.enable_rate_limiting and not rate_limiter.check_request(
            client_ip, is_loopback=is_lb_ws
        ).allowed:
            await websocket.close(code=1008, reason="Too many requests")
            return
        token = _extract_bearer_token(websocket.headers)
        if not await _is_authorized_token(token, cfg, active_orchestrator):
            if cfg.enable_rate_limiting:
                rate_limiter.record_auth_failure(client_ip, is_loopback=is_lb_ws)
            await websocket.close(code=1008, reason="Unauthorized")
            return

        await websocket.accept()
        conn_id = f"android_ws_{secrets.token_hex(6)}"
        ws_loop = asyncio.get_running_loop()
        ws_shared_secret = token or cfg.streamable_http_bearer_token
        await _acquire_android_audio_route(conn_id)
        audio_remainder = b""
        output_ready_event = asyncio.Event()
        vision_control_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=32)
        hub_control_queue: asyncio.Queue[str] = asyncio.Queue()
        pending_control_futures: dict[str, asyncio.Future[dict[str, Any]]] = {}
        ws_closed = False

        def _signal_downlink_ready() -> None:
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is ws_loop:
                output_ready_event.set()
            else:
                with contextlib.suppress(RuntimeError):
                    ws_loop.call_soon_threadsafe(output_ready_event.set)

        def _enqueue_vision_cmd(cmd_text: str) -> None:
            if vision_control_queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    vision_control_queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                vision_control_queue.put_nowait(cmd_text)
            _signal_downlink_ready()

        async def _ws_send_android_control(
            action: str, payload: dict[str, Any], timeout_s: float = 3.0
        ) -> dict[str, Any]:
            if ws_closed:
                return {
                    "ok": False,
                    "errorCode": "TARGET_NOT_FOUND",
                    "message": "Android phone disconnected.",
                }
            req_id = f"ctrl_{secrets.token_hex(8)}"
            frame: dict[str, Any] = {
                "type": "hub_control",
                "requestId": req_id,
                "action": action,
                "payload": payload,
            }
            if ws_shared_secret:
                frame["authGrant"] = issue_hub_paired_grant(
                    f"hub_control:{action}",
                    payload,
                    shared_secret=ws_shared_secret,
                    ttl_seconds=15,
                )
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[dict[str, Any]] = loop.create_future()
            pending_control_futures[req_id] = fut
            hub_control_queue.put_nowait(json.dumps(frame))
            _signal_downlink_ready()
            try:
                return await asyncio.wait_for(fut, timeout=max(0.5, min(float(timeout_s), 3.0)))
            except TimeoutError:
                pending_control_futures.pop(req_id, None)
                return {
                    "ok": False,
                    "errorCode": "TIMEOUT",
                    "message": "Android phone did not confirm the action within 3 seconds.",
                }

        register_ctrl = getattr(active_orchestrator, "register_android_control_sender", None)
        unregister_ctrl = getattr(active_orchestrator, "unregister_android_control_sender", None)
        if callable(register_ctrl):
            register_ctrl(_ws_send_android_control)

        register_waiter = getattr(active_orchestrator, "register_output_audio_waiter", None)
        unregister_waiter = getattr(active_orchestrator, "unregister_output_audio_waiter", None)
        register_vision_dl = getattr(active_orchestrator, "register_vision_downlink", None)
        unregister_vision_dl = getattr(active_orchestrator, "unregister_vision_downlink", None)
        has_output_waiter = False
        if callable(register_waiter):
            register_waiter(output_ready_event)
            has_output_waiter = True
        if callable(register_vision_dl):
            register_vision_dl(_enqueue_vision_cmd)

        def _on_ws_audio_ui_event(ev: dict[str, Any]) -> None:
            if (
                ev.get("type") == "reminder_fired"
                and not ev.get("focusSuppressed")
                and latest_android_audio_id[0] in {None, conn_id}
            ):
                _enqueue_vision_cmd(
                    json.dumps(
                        {
                            "type": "alarm_ring",
                            "reminder": ev.get("reminder"),
                            "missedCount": int(ev.get("missedCount") or 0),
                        }
                    )
                )

        subscribe_ui = getattr(active_orchestrator, "subscribe_ui_events", None)
        unsubscribe_ui = getattr(active_orchestrator, "unsubscribe_ui_events", None)
        if callable(subscribe_ui):
            subscribe_ui(_on_ws_audio_ui_event)

        async def _flush_ws_downlink(max_chunks: int | None = None) -> None:
            while not hub_control_queue.empty():
                with contextlib.suppress(asyncio.QueueEmpty):
                    hub_ctrl_text = hub_control_queue.get_nowait()
                    await websocket.send_text(hub_ctrl_text)
            while not vision_control_queue.empty():
                with contextlib.suppress(asyncio.QueueEmpty):
                    ctrl_text = vision_control_queue.get_nowait()
                    await websocket.send_text(ctrl_text)
            if latest_android_audio_id[0] not in {None, conn_id}:
                return
            eng_cur = desktop_audio_holder[0]
            if eng_cur is not None and eng_cur.running:
                return
            sent = 0
            while max_chunks is None or sent < max_chunks:
                out_pcm = active_orchestrator.consume_output_chunk(OUTPUT_FRAME_BYTES * 5)
                if not out_pcm:
                    break
                await websocket.send_bytes(out_pcm)
                sent += 1

        recv_task: asyncio.Task[MutableMapping[str, Any]] | None = asyncio.create_task(
            websocket.receive()
        )
        wake_task: asyncio.Task[Any] | None = (
            asyncio.create_task(output_ready_event.wait()) if has_output_waiter else None
        )
        try:
            while True:
                wait_set: set[asyncio.Task[Any]] = set()
                if recv_task is not None:
                    wait_set.add(recv_task)
                if wake_task is not None:
                    wait_set.add(wake_task)
                done, _ = await asyncio.wait(wait_set, return_when=asyncio.FIRST_COMPLETED)

                if recv_task is not None and recv_task in done:
                    message = recv_task.result()
                    recv_task = None
                    msg_type = message.get("type")
                    if msg_type == "websocket.disconnect":
                        break

                    raw_bytes = message.get("bytes")
                    if raw_bytes is not None:
                        combined = audio_remainder + bytes(raw_bytes)
                        frames, audio_remainder = slice_pcm_frames(combined, INPUT_FRAME_BYTES)
                        for frame in frames:
                            await active_orchestrator.handle_user_audio_frame(
                                frame,
                                origin=ConfirmationOrigin.ANDROID_MIC,
                            )
                        await _flush_ws_downlink(max_chunks=1)
                    else:
                        raw_text = message.get("text")
                        if raw_text is not None:
                            try:
                                event = json.loads(raw_text)
                            except json.JSONDecodeError:
                                await websocket.send_text(
                                    json.dumps(
                                        {"type": "error", "message": "Invalid JSON control frame"}
                                    )
                                )
                                recv_task = asyncio.create_task(websocket.receive())
                                continue
                            if isinstance(event, dict):
                                ev_type = event.get("type")
                                if ev_type == "barge_in":
                                    await active_orchestrator.trigger_manual_barge_in()
                                    await websocket.send_text(
                                        json.dumps(
                                            {
                                                "type": "barge_in_ack",
                                                "generationId": (
                                                    active_orchestrator.fsm.generation_id
                                                ),
                                            }
                                        )
                                    )
                                elif ev_type == "context_update":
                                    await active_orchestrator.push_context_update(
                                        foreground_process=event.get("foregroundProcess"),
                                        foreground_window_title=event.get(
                                            "foregroundWindowTitle"
                                        ),
                                        focus_mode_active=bool(
                                            event.get("focusModeActive", False)
                                        ),
                                    )
                                    await websocket.send_text(
                                        json.dumps({"type": "context_update_ack"})
                                    )
                                elif ev_type == "transcript":
                                    text_val = str(event.get("text") or "")
                                    handled = await active_orchestrator.handle_user_transcript(
                                        text_val,
                                        origin=ConfirmationOrigin.ANDROID_MIC,
                                    )
                                    await websocket.send_text(
                                        json.dumps({"type": "transcript_ack", "handled": handled})
                                    )
                                elif ev_type == "ping":
                                    await websocket.send_text(
                                        json.dumps({"type": "pong", "ts": time.time()})
                                    )
                                elif ev_type == "device_telemetry":
                                    try:
                                        tel = _DeviceTelemetryPayload.model_validate(event)
                                    except ValidationError:
                                        await websocket.send_text(
                                            json.dumps(
                                                {
                                                    "type": "device_telemetry_ack",
                                                    "ok": False,
                                                    "error": "Invalid telemetry payload",
                                                }
                                            )
                                        )
                                    else:
                                        updater = getattr(
                                            active_orchestrator, "update_android_telemetry", None
                                        )
                                        accepted, rate_limited = (
                                            updater(
                                                battery_percent=tel.battery_percent,
                                                is_charging=tel.is_charging,
                                                network_type=tel.network_type,
                                            )
                                            if callable(updater)
                                            else (False, False)
                                        )
                                        await websocket.send_text(
                                            json.dumps(
                                                {
                                                    "type": "device_telemetry_ack",
                                                    "ok": accepted,
                                                    "rateLimited": rate_limited,
                                                }
                                            )
                                        )
                                elif ev_type == "control_ack":
                                    ack_req_id = str(event.get("requestId") or "").strip()
                                    fut = pending_control_futures.pop(ack_req_id, None)
                                    if fut is not None and not fut.done():
                                        fut.set_result(
                                            {
                                                "ok": bool(event.get("ok", False)),
                                                "data": event.get("data"),
                                                "errorCode": event.get("errorCode"),
                                                "message": str(event.get("message") or ""),
                                            }
                                        )
                                elif ev_type == "notification_targets_sync":
                                    try:
                                        sync_msg = _NotificationTargetsSyncPayload.model_validate(
                                            event
                                        )
                                    except ValidationError:
                                        await websocket.send_text(
                                            json.dumps(
                                                {
                                                    "type": "notification_targets_sync_ack",
                                                    "ok": False,
                                                    "error": "Invalid notification targets payload",
                                                }
                                            )
                                        )
                                    else:
                                        updater = getattr(
                                            active_orchestrator,
                                            "update_android_reply_targets",
                                            None,
                                        )
                                        cnt = (
                                            updater(
                                                [
                                                    item.model_dump(by_alias=True)
                                                    for item in sync_msg.targets
                                                ]
                                            )
                                            if callable(updater)
                                            else 0
                                        )
                                        await websocket.send_text(
                                            json.dumps(
                                                {
                                                    "type": "notification_targets_sync_ack",
                                                    "ok": True,
                                                    "count": cnt,
                                                }
                                            )
                                        )
                                elif ev_type == "vision_control":
                                    req_mode = str(event.get("mode") or "off").strip().lower()
                                    if req_mode not in {"camera", "off"}:
                                        err_ack = {
                                            "type": "vision_control_ack",
                                            "ok": False,
                                            "reason": (
                                                "Android /ws/audio only toggles "
                                                "camera or off"
                                            ),
                                        }
                                        await websocket.send_text(json.dumps(err_ack))
                                    else:
                                        status = await active_orchestrator.set_vision_mode(
                                            req_mode,
                                            source="android_ws",
                                        )
                                        await websocket.send_text(
                                            json.dumps(
                                                {
                                                    "type": "vision_control_ack",
                                                    "ok": True,
                                                    **status,
                                                }
                                            )
                                        )
                                elif ev_type == "video_frame":
                                    raw_b64 = event.get("dataBase64")
                                    max_b64_len = (
                                        (cfg.vision_max_payload_bytes * 4) // 3 + 16
                                    )
                                    facing = str(event.get("facing") or "back").strip()[:16]
                                    label = f"Phone Camera ({facing})"
                                    if not isinstance(raw_b64, str) or not raw_b64.strip():
                                        frame_res: dict[str, Any] = {
                                            "ok": False,
                                            "reason": "Missing dataBase64 JPEG payload",
                                        }
                                    elif len(raw_b64) > max_b64_len:
                                        frame_res = {
                                            "ok": False,
                                            "reason": "Encoded JPEG frame exceeds size ceiling",
                                        }
                                    else:
                                        try:
                                            jpeg_bytes = base64.b64decode(
                                                raw_b64.strip(), validate=True
                                            )
                                            ingest = active_orchestrator.ingest_live_video_frame
                                            frame_res = await ingest(
                                                jpeg_bytes,
                                                source="camera",
                                                metadata_label=label,
                                            )
                                        except (binascii.Error, ValueError) as exc:
                                            err_name = type(exc).__name__
                                            frame_res = {
                                                "ok": False,
                                                "reason": (
                                                    f"Invalid base64 image frame: {err_name}"
                                                ),
                                            }
                                    if (
                                        not frame_res.get("ok")
                                        or frame_res.get("framesSent") == 1
                                        or int(frame_res.get("framesSent") or 0) % 5 == 0
                                    ):
                                        await websocket.send_text(
                                            json.dumps({"type": "video_frame_ack", **frame_res})
                                        )
                    recv_task = asyncio.create_task(websocket.receive())

                if wake_task is not None and wake_task in done:
                    wake_task.result()
                    output_ready_event.clear()
                    await _flush_ws_downlink()
                    wake_task = asyncio.create_task(output_ready_event.wait())
        except WebSocketDisconnect:
            _LOGGER.info("ws_audio.disconnected")
        except Exception as exc:
            _LOGGER.warning("ws_audio.error", error=str(exc))
        finally:
            ws_closed = True
            if callable(unregister_ctrl):
                unregister_ctrl(_ws_send_android_control)
            for req_id, fut in list(pending_control_futures.items()):
                pending_control_futures.pop(req_id, None)
                if not fut.done():
                    fut.set_result(
                        {
                            "ok": False,
                            "errorCode": "TARGET_NOT_FOUND",
                            "message": "Android phone disconnected.",
                        }
                    )
            if callable(unsubscribe_ui):
                unsubscribe_ui(_on_ws_audio_ui_event)
            if has_output_waiter and callable(unregister_waiter):
                unregister_waiter(output_ready_event)
            if callable(unregister_vision_dl):
                unregister_vision_dl(_enqueue_vision_cmd)
            for pending_task in (recv_task, wake_task):
                if pending_task is not None and not pending_task.done():
                    pending_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await pending_task
            await _release_android_audio_route(conn_id)
            if not active_android_audio_ids:
                clear_tel = getattr(active_orchestrator, "clear_android_telemetry", None)
                if callable(clear_tel):
                    clear_tel()
            if (
                not active_android_audio_ids
                and getattr(active_orchestrator, "vision_mode", "off") == "camera"
            ):
                with contextlib.suppress(Exception):
                    await active_orchestrator.set_vision_mode("off", source="android_disconnect")

    @app.websocket("/ws/ui")
    async def ws_ui(websocket: WebSocket) -> None:
        await _ensure_store_ready()
        client_ip = websocket.client.host.strip() if websocket.client else "unknown"
        is_lb_ws = _is_loopback_websocket(websocket)
        if cfg.enable_rate_limiting and not rate_limiter.check_request(
            client_ip, is_loopback=is_lb_ws
        ).allowed:
            await websocket.close(code=1008, reason="Too many requests")
            return
        ws_bearer = _extract_bearer_token(websocket.headers)
        ws_has_bearer = ws_bearer is not None and await _is_authorized_token(
            ws_bearer, cfg, active_orchestrator
        )
        has_ui_param = "ui_token" in websocket.query_params
        has_ui_hdr = "x-omni-ui-token" in websocket.headers
        ws_ui_tok = (
            websocket.query_params.get("ui_token")
            if has_ui_param
            else websocket.headers.get("x-omni-ui-token")
        )
        ws_has_ui_tok = _is_valid_ui_token(ws_ui_tok)

        if ws_has_bearer:
            pass
        elif not is_lb_ws:
            if cfg.enable_rate_limiting:
                rate_limiter.record_auth_failure(client_ip, is_loopback=False)
            await websocket.close(code=1008, reason="Unauthorized")
            return
        elif (
            (has_ui_param or has_ui_hdr) and not ws_has_ui_tok
        ) or (ws_bearer is not None and not ws_has_ui_tok):
            await websocket.close(code=1008, reason="Unauthorized")
            return
        elif _should_require_ui_token(client_ip) and not ws_has_ui_tok:
            await websocket.close(code=1008, reason="UI capability token required")
            return

        await websocket.accept()
        if cached_audio_probe[0] is None:
            cached_audio_probe[0] = await asyncio.to_thread(probe_audio_devices)

        outbound_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=128)
        bg_tasks: set[asyncio.Task[Any]] = set()

        def _on_bg_task_done(done_task: asyncio.Task[Any]) -> None:
            bg_tasks.discard(done_task)
            if done_task.cancelled():
                return
            exc = done_task.exception()
            if exc is not None:
                _LOGGER.warning(
                    "ws_ui.bg_task_failed",
                    error=f"{type(exc).__name__}: {exc}",
                )

        def _enqueue_event(ev: dict[str, Any]) -> None:
            payload = _build_enriched_ui_snapshot() if ev.get("type") == "state_snapshot" else ev
            if outbound_queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    outbound_queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                outbound_queue.put_nowait(payload)

        active_orchestrator.subscribe_ui_events(_enqueue_event)

        async def _sender_loop() -> None:
            try:
                while True:
                    item = await outbound_queue.get()
                    await websocket.send_text(json.dumps(item))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("ws_ui.sender_stopped", error=type(exc).__name__)
                return

        sender_task = asyncio.create_task(_sender_loop())
        try:
            initial_snap = _build_enriched_ui_snapshot()
            initial_snap["memories"] = await _serialize_memories()
            await websocket.send_text(json.dumps(initial_snap))
            while True:
                raw_text = await websocket.receive_text()
                try:
                    event = json.loads(raw_text)
                except json.JSONDecodeError:
                    await websocket.send_text(
                        json.dumps({"type": "error", "message": "Invalid JSON control payload"})
                    )
                    continue
                if not isinstance(event, dict):
                    continue
                ev_type = event.get("type") or event.get("action")
                if ev_type in {"get_snapshot", "refresh_devices"}:
                    cached_audio_probe[0] = await asyncio.to_thread(probe_audio_devices)
                    _enqueue_event({"type": "state_snapshot"})
                elif ev_type == "toggle_listen":
                    next_paused = (
                        bool(event["paused"])
                        if "paused" in event
                        else not active_orchestrator.paused
                    )
                    active_orchestrator.set_paused(next_paused)
                elif ev_type == "toggle_mute":
                    next_muted = (
                        bool(event["muted"])
                        if "muted" in event
                        else not active_orchestrator.muted
                    )
                    active_orchestrator.set_muted(next_muted)
                elif ev_type == "barge_in":
                    await active_orchestrator.trigger_manual_barge_in()
                elif ev_type == "set_listening_mode":
                    mode_val = str(event.get("mode") or "")
                    try:
                        active_orchestrator.set_listening_mode(mode_val)
                    except ValueError as exc:
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": str(exc)})
                        )
                elif ev_type == "set_audio_profile":
                    prof_val = str(event.get("profile") or "")
                    try:
                        parsed_prof = active_orchestrator.set_audio_profile(prof_val)
                        eng_prof = desktop_audio_holder[0]
                        if eng_prof is not None:
                            eng_prof.set_audio_profile(parsed_prof.value)
                    except ValueError as exc:
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": str(exc)})
                        )
                elif ev_type == "set_local_only":
                    await active_orchestrator.set_local_only(bool(event.get("localOnly", False)))
                elif ev_type == "set_vision_mode":
                    try:
                        await active_orchestrator.set_vision_mode(
                            str(event.get("mode") or "off"),
                            source="ws_ui",
                        )
                    except ValueError as exc:
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": str(exc)})
                        )
                elif ev_type == "toggle_screen_share":
                    await active_orchestrator.toggle_screen_share(source="ws_ui")
                elif ev_type == "set_devices":
                    in_dev = str(event.get("inputDevice") or "").strip() or None
                    out_dev = str(event.get("outputDevice") or "").strip() or None
                    async with audio_handoff_lock:
                        await _apply_selected_desktop_devices_locked(in_dev, out_dev)
                    _enqueue_event({"type": "state_snapshot"})
                elif ev_type == "text_command":
                    cmd_text = str(event.get("text") or "")
                    if not cmd_text.strip():
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": "Empty command ignored"})
                        )
                        continue

                    async def _run_cmd(text_arg: str = cmd_text) -> None:
                        try:
                            res = await active_orchestrator.handle_text_command(text_arg)
                            if not res.get("ok"):
                                _enqueue_event(
                                    {
                                        "type": "error",
                                        "message": str(res.get("error") or "Command failed"),
                                    }
                                )
                        except Exception as exc:  # noqa: BLE001
                            _enqueue_event({"type": "error", "message": str(exc)})

                    task = asyncio.create_task(_run_cmd())
                    bg_tasks.add(task)
                    task.add_done_callback(_on_bg_task_done)
                elif ev_type == "tier2_response":
                    await active_orchestrator.resolve_tier2_from_ui(bool(event.get("approved")))
                elif ev_type == "headphone_response":
                    raw_approved = event.get("approved")
                    raw_req_id = event.get("requestId")
                    if not isinstance(raw_approved, bool):
                        await websocket.send_text(
                            json.dumps(
                                {
                                    "type": "error",
                                    "message": "headphone_response requires boolean 'approved'",
                                }
                            )
                        )
                    else:
                        req_id_str = (
                            str(raw_req_id).strip()
                            if isinstance(raw_req_id, str)
                            else ""
                        )
                        res = await active_orchestrator.handle_headphone_response(
                            approved=raw_approved,
                            request_id=req_id_str or None,
                        )
                        if not res.get("ok"):
                            await websocket.send_text(
                                json.dumps(
                                    {
                                        "type": "error",
                                        "message": str(
                                            res.get("error") or "Invalid headphone response"
                                        ),
                                    }
                                )
                            )
                elif ev_type == "set_audio_auto_switch":
                    raw_pol = str(event.get("policy") or "").strip().lower()
                    if raw_pol in {"auto", "ask"}:
                        pol_lit: Literal["auto", "ask"] = "auto" if raw_pol == "auto" else "ask"
                        existing_ops = (
                            await active_orchestrator.memory_store.get_operator_settings()
                        )
                        await active_orchestrator.memory_store.update_audio_defaults(
                            input_device=existing_ops.audio_defaults.input_device,
                            output_device=existing_ops.audio_defaults.output_device,
                            auto_switch_policy=pol_lit,
                        )
                        active_orchestrator.set_audio_auto_switch_policy(
                            AudioAutoSwitchPolicy(pol_lit)
                        )
                elif ev_type == "revert_audio_switch":
                    await active_orchestrator.revert_last_audio_switch()
                elif ev_type == "reload_keys":
                    await active_orchestrator.reload_keys(dotenv_path=dotenv_path)
                    _enqueue_event({"type": "state_snapshot"})
                elif ev_type == "list_memories":
                    mem_items = await _serialize_memories()
                    await websocket.send_text(
                        json.dumps({"type": "memories_list", "memories": mem_items})
                    )
                elif ev_type == "remember_memory":
                    m_key = str(event.get("key") or "").strip()
                    m_val = str(event.get("value") or "").strip()
                    m_cat = str(event.get("category") or "preference").strip() or "preference"
                    if m_key and m_val:
                        try:
                            await active_orchestrator.memory_store.upsert_memory(
                                m_key, m_val, category=m_cat
                            )
                            await active_orchestrator.refresh_system_context()
                            active_orchestrator._emit_ui_event(
                                {"type": "memories_list", "memories": await _serialize_memories()}
                            )
                        except ValueError as exc:
                            await websocket.send_text(
                                json.dumps({"type": "error", "message": str(exc)})
                            )
                elif ev_type == "delete_memory":
                    m_key = str(event.get("key") or "").strip()
                    if m_key:
                        await active_orchestrator.memory_store.delete_memory(m_key)
                        await active_orchestrator.refresh_system_context()
                        active_orchestrator._emit_ui_event(
                            {"type": "memories_list", "memories": await _serialize_memories()}
                        )
                elif ev_type == "clear_memories":
                    await active_orchestrator.memory_store.clear_memories()
                    await active_orchestrator.refresh_system_context()
                    active_orchestrator._emit_ui_event({"type": "memories_list", "memories": []})
                elif ev_type == "list_routines":
                    await websocket.send_text(
                        json.dumps({"type": "routines_list", **(await _serialize_routines())})
                    )
                elif ev_type == "run_routine":
                    rid = str(event.get("routineId") or "").strip()
                    rt_target = (
                        await active_orchestrator.memory_store.get_routine(rid) if rid else None
                    )
                    if rt_target is None:
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": f"Routine '{rid}' not found"})
                        )
                    elif not rt_target.enabled:
                        await websocket.send_text(
                            json.dumps(
                                {
                                    "type": "error",
                                    "message": f"Routine '{rt_target.name}' is disabled.",
                                }
                            )
                        )
                    else:
                        rt_task = asyncio.create_task(
                            active_orchestrator.run_saved_routine(rt_target, source_mode="ui")
                        )
                        bg_tasks.add(rt_task)
                        rt_task.add_done_callback(_on_bg_task_done)
                elif ev_type in {"enable_pairing", "disable_pairing", "get_pairing_payload"}:
                    try:
                        if ev_type == "enable_pairing":
                            raw_ttl = event.get("ttlSeconds") or 300
                            ttl = max(30, min(900, int(raw_ttl)))
                            pairing_manager.enable(ttl_seconds=ttl)
                            active_orchestrator.emit_state_snapshot()
                        elif ev_type == "disable_pairing":
                            pairing_manager.disable()
                            active_orchestrator.emit_state_snapshot()
                        elif ev_type == "get_pairing_payload" and (
                            not pairing_manager.is_active() and not ws_has_bearer
                        ):
                            await websocket.send_text(
                                json.dumps(
                                    {
                                        "type": "error",
                                        "message": (
                                            "Enable QR pairing or present Bearer token first."
                                        ),
                                    }
                                )
                            )
                            continue
                        if not pairing_manager.is_active() and not ws_has_bearer:
                            await websocket.send_text(
                                json.dumps(
                                    {
                                        "type": "pairing_bundle",
                                        **pairing_manager.status(),
                                        "payloadJson": "",
                                        "qr": None,
                                    }
                                )
                            )
                            continue
                        req_port = int(websocket.url.port or 8765)
                        host_ip = str(event.get("hostIp") or "").strip() or None
                        bundle = await asyncio.to_thread(
                            build_pairing_qr_bundle,
                            port=req_port,
                            bearer_token=cfg.streamable_http_bearer_token,
                            ca_cert_path=_resolve_ca_cert_path(),
                            selected_ip=host_ip,
                            tls_enabled=_is_tls_ready(),
                        )
                        await websocket.send_text(
                            json.dumps(
                                {"type": "pairing_bundle", **pairing_manager.status(), **bundle}
                            )
                        )
                    except (ValueError, TypeError) as exc:
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": str(exc)})
                        )
                elif ev_type == "snooze_reminder":
                    raw_rid = str(event.get("reminderId") or "").strip() or None
                    try:
                        mins = max(1, min(60, int(event.get("minutes") or 5)))
                    except (TypeError, ValueError):
                        mins = 5
                    await active_orchestrator.snooze_active_reminder(raw_rid, minutes=mins)
                elif ev_type == "dismiss_reminder":
                    raw_rid = str(event.get("reminderId") or "").strip() or None
                    await active_orchestrator.dismiss_active_reminder(raw_rid)
                elif ev_type == "reindex_knowledge":
                    async def _run_kb_reindex() -> None:
                        kb = active_orchestrator.knowledge_store
                        with contextlib.suppress(Exception):
                            await kb.ensure_default_documents_source()
                        await kb.reindex_all()
                        await active_orchestrator.refresh_knowledge_status_cache()
                        active_orchestrator._emit_ui_event({"type": "knowledge_updated"})
                        active_orchestrator.emit_state_snapshot()

                    kb_task = asyncio.create_task(_run_kb_reindex())
                    bg_tasks.add(kb_task)
                    kb_task.add_done_callback(_on_bg_task_done)
                elif ev_type == "ping":
                    await websocket.send_text(json.dumps({"type": "pong", "ts": time.time()}))
        except WebSocketDisconnect:
            _LOGGER.info("ws_ui.disconnected")
        except Exception as exc:
            _LOGGER.warning("ws_ui.error", error=str(exc))
        finally:
            active_orchestrator.unsubscribe_ui_events(_enqueue_event)
            sender_task.cancel()
            with contextlib.suppress(BaseException):
                await sender_task
            for t in list(bg_tasks):
                t.cancel()
                with contextlib.suppress(BaseException):
                    await t

    return app
