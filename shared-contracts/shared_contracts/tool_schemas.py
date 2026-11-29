"""Strict Pydantic v2 input/output schemas and registry for all 14 universal OMNI-VOICE tools."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field, field_validator

from shared_contracts.security_types import (
    SchedulingPolicy,
    SecurityTier,
    StrictBaseModel,
    strict_enum_validator,
)


class AppFocusAction(StrEnum):
    FOCUS = "focus"
    MINIMIZE = "minimize"
    MAXIMIZE = "maximize"
    CLOSE = "close"


class MediaCommand(StrEnum):
    PLAY = "play"
    PAUSE = "pause"
    TOGGLE = "toggle"
    NEXT = "next"
    PREVIOUS = "previous"
    STOP = "stop"


class PowerAction(StrEnum):
    STATUS = "status"
    LOCK = "lock"
    SLEEP = "sleep"
    DISPLAY_OFF = "display_off"
    RESTART = "restart"
    SHUTDOWN = "shutdown"


class VolumeBrightnessTarget(StrEnum):
    VOLUME = "volume"
    BRIGHTNESS = "brightness"
    BOTH = "both"


class VolumeBrightnessMode(StrEnum):
    GET = "get"
    SET = "set"
    DELTA = "delta"
    MUTE = "mute"
    UNMUTE = "unmute"


class ClickType(StrEnum):
    SINGLE = "single"
    DOUBLE = "double"
    RIGHT = "right"


class UiClickMethod(StrEnum):
    ACCESSIBILITY_NODE = "accessibility_node"
    COORDINATE_FALLBACK = "coordinate_fallback"


class ClipboardAction(StrEnum):
    READ = "read"
    WRITE = "write"
    CLEAR = "clear"


class ListenerState(StrEnum):
    ACTIVE_WINRT = "active_winrt"
    ACTIVE_UIA_FALLBACK = "active_uia_fallback"
    ACTIVE_NATIVE = "active_native"
    DEGRADED = "degraded"


class NotificationUrgency(StrEnum):
    CRITICAL = "CRITICAL"
    DIGEST = "DIGEST"
    SILENT = "SILENT"


class TriageMode(StrEnum):
    GET_DIGEST = "get_digest"
    ACK_DIGEST = "ack_digest"
    SET_FOCUS_OVERRIDE = "set_focus_override"


class FocusOverride(StrEnum):
    AUTO = "auto"
    DND = "dnd"
    ALLOW_ALL = "allow_all"


class NewsCategory(StrEnum):
    ALL = "all"
    TECH = "tech"
    WORLD = "world"
    SPORTS = "sports"
    WEATHER = "weather"


class FileScope(StrEnum):
    DOCUMENTS = "documents"
    DOWNLOADS = "downloads"
    DESKTOP = "desktop"
    MUSIC = "music"
    WORKSPACE = "workspace"


class AllowedShellCommandId(StrEnum):
    SYSTEM_UPTIME = "system_uptime"
    NETWORK_PING_GATEWAY = "network_ping_gateway"
    DISK_FREE_SUMMARY = "disk_free_summary"
    AUDIO_DEVICES_LIST = "audio_devices_list"
    ACTIVE_PROCESSES_SUMMARY = "active_processes_summary"


class AppLaunchInput(StrictBaseModel):
    app_identifier: str = Field(alias="appIdentifier", min_length=1, max_length=128)
    launch_args: list[Annotated[str, Field(max_length=256)]] = Field(
        alias="launchArgs", max_length=8, default_factory=list
    )
    focus_after_launch: bool = Field(alias="focusAfterLaunch", default=True)
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)


class AppLaunchOutput(StrictBaseModel):
    launched: bool
    app_identifier: str = Field(alias="appIdentifier")
    pid_or_package: int | str | None = Field(alias="pidOrPackage")
    window_title: str | None = Field(alias="windowTitle")


class AppFocusInput(StrictBaseModel):
    target_query: str = Field(alias="targetQuery", min_length=1, max_length=128)
    action: Annotated[AppFocusAction, BeforeValidator(strict_enum_validator(AppFocusAction))]
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)


class AppFocusOutput(StrictBaseModel):
    applied: bool
    action: str
    matched_window_title: str | None = Field(alias="matchedWindowTitle")
    matched_process: str | None = Field(alias="matchedProcess")


class SystemMediaInput(StrictBaseModel):
    command: Annotated[MediaCommand, BeforeValidator(strict_enum_validator(MediaCommand))]
    target_player: str | None = Field(alias="targetPlayer", default=None, max_length=64)


class SystemMediaOutput(StrictBaseModel):
    executed: bool
    command: str
    active_track: str | None = Field(alias="activeTrack")


class SystemPowerInput(StrictBaseModel):
    action: Annotated[PowerAction, BeforeValidator(strict_enum_validator(PowerAction))]
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)


class SystemPowerOutput(StrictBaseModel):
    executed: bool
    action: str
    battery_percent: int | None = Field(alias="batteryPercent", ge=0, le=100)
    on_ac_power: bool | None = Field(alias="onAcPower")


class SystemVolumeBrightnessInput(StrictBaseModel):
    target: Annotated[
        VolumeBrightnessTarget,
        BeforeValidator(strict_enum_validator(VolumeBrightnessTarget)),
    ]
    mode: Annotated[
        VolumeBrightnessMode,
        BeforeValidator(strict_enum_validator(VolumeBrightnessMode)),
    ]
    value: int | None = Field(default=None, ge=-100, le=100)
    display_index: int = Field(alias="displayIndex", default=0, ge=0, le=8)


class SystemVolumeBrightnessOutput(StrictBaseModel):
    volume_percent: int | None = Field(alias="volumePercent", ge=0, le=100)
    muted: bool | None
    brightness_percent: int | None = Field(alias="brightnessPercent", ge=0, le=100)


class UiInspectInput(StrictBaseModel):
    max_depth: int = Field(alias="maxDepth", default=4, ge=1, le=8)
    max_nodes: int = Field(alias="maxNodes", default=60, ge=1, le=150)
    role_filter: str | None = Field(alias="roleFilter", default=None, max_length=64)


class UiElementNode(StrictBaseModel):
    node_id: str = Field(alias="nodeId")
    role: str
    label: str
    enabled: bool
    bounds: list[int] = Field(min_length=4, max_length=4)


class UiInspectOutput(StrictBaseModel):
    window_title: str = Field(alias="windowTitle")
    process_name: str = Field(alias="processName")
    elements: list[UiElementNode]


class UiClickInput(StrictBaseModel):
    node_id: str | None = Field(alias="nodeId", default=None, max_length=128)
    label_query: str | None = Field(alias="labelQuery", default=None, max_length=128)
    coordinates: list[Annotated[int, Field(ge=0)]] | None = Field(
        default=None, min_length=2, max_length=2
    )
    click_type: Annotated[ClickType, BeforeValidator(strict_enum_validator(ClickType))] = Field(
        alias="clickType",
        default=ClickType.SINGLE,
    )
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)


class UiClickOutput(StrictBaseModel):
    clicked: bool
    resolved_label: str | None = Field(alias="resolvedLabel")
    method_used: Annotated[
        UiClickMethod, BeforeValidator(strict_enum_validator(UiClickMethod))
    ] = Field(alias="methodUsed")


class ClipboardManageInput(StrictBaseModel):
    action: Annotated[ClipboardAction, BeforeValidator(strict_enum_validator(ClipboardAction))]
    text: str | None = Field(default=None, max_length=4096)
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)


class ClipboardManageOutput(StrictBaseModel):
    action: str
    quarantined_content: str | None = Field(alias="quarantinedContent")
    truncated: bool


class NotificationsReadInput(StrictBaseModel):
    limit: int = Field(default=15, ge=1, le=50)
    app_filter: str | None = Field(alias="appFilter", default=None, max_length=64)
    include_silent: bool = Field(alias="includeSilent", default=False)


class NotificationItem(StrictBaseModel):
    id: str
    app_name: str = Field(alias="appName")
    timestamp_utc: str = Field(alias="timestampUtc")
    urgency: Annotated[
        NotificationUrgency,
        BeforeValidator(strict_enum_validator(NotificationUrgency)),
    ]
    quarantined_payload: str = Field(alias="quarantinedPayload")


class NotificationsReadOutput(StrictBaseModel):
    listener_state: Annotated[
        ListenerState, BeforeValidator(strict_enum_validator(ListenerState))
    ] = Field(alias="listenerState")
    notifications: list[NotificationItem]


class NotificationsTriageInput(StrictBaseModel):
    mode: Annotated[TriageMode, BeforeValidator(strict_enum_validator(TriageMode))]
    focus_override: (
        Annotated[FocusOverride, BeforeValidator(strict_enum_validator(FocusOverride))] | None
    ) = Field(alias="focusOverride", default=None)
    ack_ids: list[str] = Field(alias="ackIds", default_factory=list, max_length=50)

    @field_validator("ack_ids")
    @classmethod
    def _validate_ack_ids_items(cls, items: list[str]) -> list[str]:
        for item in items:
            if not item or len(item) > 128:
                raise ValueError("Each ackIds entry must be 1..128 characters")
        return items


class NotificationsTriageOutput(StrictBaseModel):
    focus_mode_active: bool = Field(alias="focusModeActive")
    focus_reason: str | None = Field(alias="focusReason")
    critical_count: int = Field(alias="criticalCount", ge=0)
    digest_count: int = Field(alias="digestCount", ge=0)
    items: list[dict[str, Any]]


class NewsBriefingInput(StrictBaseModel):
    category: Annotated[NewsCategory, BeforeValidator(strict_enum_validator(NewsCategory))] = Field(
        default=NewsCategory.ALL
    )
    max_items: int = Field(alias="maxItems", default=5, ge=1, le=15)
    force_refresh: bool = Field(alias="forceRefresh", default=False)


class NewsItem(StrictBaseModel):
    source: str
    category: str
    published_utc: str = Field(alias="publishedUtc")
    quarantined_headline: str = Field(alias="quarantinedHeadline")


class NewsBriefingOutput(StrictBaseModel):
    cache_hit: bool = Field(alias="cacheHit")
    generated_at_utc: str = Field(alias="generatedAtUtc")
    weather_summary: str | None = Field(alias="weatherSummary")
    items: list[NewsItem]


class FileSearchInput(StrictBaseModel):
    query: str = Field(min_length=1, max_length=128)
    scope: Annotated[FileScope, BeforeValidator(strict_enum_validator(FileScope))] = Field(
        default=FileScope.DOCUMENTS
    )
    max_results: int = Field(alias="maxResults", default=10, ge=1, le=25)


class FileMatch(StrictBaseModel):
    relative_path: str = Field(alias="relativePath")
    size_bytes: int = Field(alias="sizeBytes", ge=0)
    modified_utc: str = Field(alias="modifiedUtc")


class FileSearchOutput(StrictBaseModel):
    scope_root: str = Field(alias="scopeRoot")
    matches: list[FileMatch]


class ScreenCaptureSafeInput(StrictBaseModel):
    reason: str = Field(default="accessibility_target_unresolved", min_length=3, max_length=200)
    max_dimension_px: int = Field(alias="maxDimensionPx", default=1024, ge=256, le=1024)
    jpeg_quality: int = Field(alias="jpegQuality", default=75, ge=40, le=85)


class ScreenCaptureSafeOutput(StrictBaseModel):
    captured: bool
    mime_type: Literal["image/jpeg"] = Field(alias="mimeType")
    width: int = Field(ge=1, le=1024)
    height: int = Field(ge=1, le=1024)
    window_title: str = Field(alias="windowTitle")
    image_base64: str = Field(alias="imageBase64")


class ShellSafeRunInput(StrictBaseModel):
    command_id: Annotated[
        AllowedShellCommandId,
        BeforeValidator(strict_enum_validator(AllowedShellCommandId)),
    ] = Field(alias="commandId")
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)


class ShellSafeRunOutput(StrictBaseModel):
    command_id: str = Field(alias="commandId")
    exit_code: int = Field(alias="exitCode")
    quarantined_stdout: str = Field(alias="quarantinedStdout")
    truncated: bool


@dataclass(frozen=True)
class ToolSpec:
    """Canonical specification entry for a universal OMNI-VOICE MCP tool."""

    name: str
    description: str
    security_tier: SecurityTier
    default_scheduling: SchedulingPolicy
    timeout_ms: int
    idempotent: bool
    input_model: type[StrictBaseModel]
    output_model: type[StrictBaseModel]
    conditional_tier_rules: str | None = None
    non_blocking: bool = True


_TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="app.launch",
        description=(
            "Launch an allowlisted desktop or mobile application by canonical app ID "
            "or executable/package alias."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "TIER_2 if appId is not on the local signed allowlist; TIER_3 if targeting "
            "credential tools or admin/elevated shells."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=5000,
        idempotent=False,
        input_model=AppLaunchInput,
        output_model=AppLaunchOutput,
    ),
    ToolSpec(
        name="app.focus",
        description=(
            "Focus, minimize, maximize, or request graceful close of an existing "
            "application window."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "TIER_2 when action == 'close' and target app may have unsaved state "
            "(editors, browsers, IDEs)."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=3000,
        idempotent=True,
        input_model=AppFocusInput,
        output_model=AppFocusOutput,
    ),
    ToolSpec(
        name="system.media",
        description=(
            "Control active OS media playback sessions "
            "(play, pause, toggle, next, previous, stop)."
        ),
        security_tier=SecurityTier.TIER_1,
        default_scheduling=SchedulingPolicy.SILENT,
        timeout_ms=1500,
        idempotent=False,
        input_model=SystemMediaInput,
        output_model=SystemMediaOutput,
    ),
    ToolSpec(
        name="system.power",
        description=(
            "Query power/battery state or perform safe OS power transitions "
            "(lock, sleep, display_off, restart, shutdown)."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "status/lock/sleep/display_off are TIER_1; restart/shutdown are TIER_2 "
            "requiring cryptographic voice nonce confirmation."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=3000,
        idempotent=False,
        input_model=SystemPowerInput,
        output_model=SystemPowerOutput,
    ),
    ToolSpec(
        name="system.volume_brightness",
        description=(
            "Read or adjust system master volume, mute state, or primary display brightness."
        ),
        security_tier=SecurityTier.TIER_1,
        default_scheduling=SchedulingPolicy.SILENT,
        timeout_ms=2000,
        idempotent=True,
        input_model=SystemVolumeBrightnessInput,
        output_model=SystemVolumeBrightnessOutput,
    ),
    ToolSpec(
        name="ui.inspect",
        description=(
            "Inspect the active window's accessibility UI tree "
            "(UIA/AccessibilityService/AXUIElement/AT-SPI) with privacy redaction."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "Privacy-redacted windows abort before node extraction; password/secret input "
            "fields are always masked as '[REDACTED_PASSWORD]'."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=3000,
        idempotent=True,
        input_model=UiInspectInput,
        output_model=UiInspectOutput,
    ),
    ToolSpec(
        name="ui.click",
        description=(
            "Invoke or click an accessibility UI element (or fallback coordinate) "
            "with Tier-2 safeguard for submit/send/purchase targets."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "TIER_2 if matched element label contains send/submit/pay/buy/checkout/"
            "delete/transfer/confirm; TIER_3 if window matches banking/payment/admin "
            "security prompt."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=3000,
        idempotent=False,
        input_model=UiClickInput,
        output_model=UiClickOutput,
    ),
    ToolSpec(
        name="clipboard.manage",
        description="Read quarantined clipboard text or write/clear clipboard contents safely.",
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "read is TIER_1 (quarantined in <untrusted_os_data> and secret-redacted); "
            "write/clear is TIER_2 requiring nonce confirmation."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=1500,
        idempotent=True,
        input_model=ClipboardManageInput,
        output_model=ClipboardManageOutput,
    ),
    ToolSpec(
        name="notifications.read",
        description=(
            "Read recent quarantined OS notifications from the active spoke listener "
            "or Action Center."
        ),
        security_tier=SecurityTier.TIER_1,
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=2500,
        idempotent=True,
        input_model=NotificationsReadInput,
        output_model=NotificationsReadOutput,
    ),
    ToolSpec(
        name="notifications.triage",
        description=(
            "Evaluate, deduplicate, and apply Focus Guard triage rules or acknowledge "
            "buffered digest notifications."
        ),
        security_tier=SecurityTier.TIER_1,
        default_scheduling=SchedulingPolicy.SILENT,
        timeout_ms=2000,
        idempotent=True,
        input_model=NotificationsTriageInput,
        output_model=NotificationsTriageOutput,
    ),
    ToolSpec(
        name="news.briefing",
        description=(
            "Fetch zero-lag SQLite-cached RSS/Atom news briefings and Open-Meteo "
            "weather updates (quarantined)."
        ),
        security_tier=SecurityTier.TIER_1,
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=3000,
        idempotent=True,
        input_model=NewsBriefingInput,
        output_model=NewsBriefingOutput,
    ),
    ToolSpec(
        name="file.search",
        description=(
            "Search filenames inside strictly allowlisted user directories "
            "(canonical path-guarded, never exposes secrets/keychains)."
        ),
        security_tier=SecurityTier.TIER_1,
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=4000,
        idempotent=True,
        input_model=FileSearchInput,
        output_model=FileSearchOutput,
    ),
    ToolSpec(
        name="screen.capture_safe",
        description=(
            "On-demand visual GUI fallback capturing active window JPEG "
            "(<=1024px, <=1 FPS) ONLY after privacy redaction passes."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "Hard-aborted BEFORE capture (PRIVACY_REDACTED) on banking, password "
            "manager, incognito, or blocked window titles."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=2500,
        idempotent=True,
        input_model=ScreenCaptureSafeInput,
        output_model=ScreenCaptureSafeOutput,
    ),
    ToolSpec(
        name="shell.safe_run",
        description=(
            "Execute a strictly allowlisted, parameterized read-only diagnostic command "
            "without shell=True or metacharacters."
        ),
        security_tier=SecurityTier.TIER_1,
        conditional_tier_rules=(
            "TIER_3 HARD-BLOCKED for any command outside the exact allowlisted enum "
            "(never accepts raw shell strings, pipes, redirects, or encoded commands)."
        ),
        default_scheduling=SchedulingPolicy.WHEN_IDLE,
        timeout_ms=4000,
        idempotent=True,
        input_model=ShellSafeRunInput,
        output_model=ShellSafeRunOutput,
    ),
)

TOOL_REGISTRY: dict[str, ToolSpec] = {spec.name: spec for spec in _TOOL_SPECS}
