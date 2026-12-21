"""Hub-built-in Tier-1 SQLite memory and multi-step voice routine tools.

Kept separate from the 21 universal OS MCP tools in TOOL_REGISTRY so OS spokes
(Windows/macOS/Linux/Android) preserve 100% schema parity while Core Hub exposes
persistent conversational memory and saved multi-step voice routines cleanly
to Gemini Live and local Ollama.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import re
import socket
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlparse

from google.genai import types
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from security_policy import (
    ExternalToolPolicySpec,
    PolicyEngine,
    PrivacyFilter,
    is_forbidden_ip,
    quarantine_untrusted_text,
    sanitize_plain_text,
    try_parse_nonstandard_ip,
    unwrap_untrusted_clipboard_text,
    validate_public_https_url,
)
from security_policy.audit_log import HashChainedAuditLogger
from security_policy.path_guard import PathSecurityError
from shared_contracts import (
    AuditRecordInput,
    OsPlatform,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
    inline_schema_defs,
)

from core_hub.memory_store import (
    AsyncSQLiteMemoryStore,
    ScheduledReminderRecord,
    UserMemoryRecord,
    VoiceRoutineRecord,
)
from core_hub.routines import (
    match_routine,
    serialize_routine_record,
    validate_routine_steps,
)
from core_hub.time_parser import compute_next_occurrence_epoch_ms, parse_reminder_schedule

if TYPE_CHECKING:
    from workers.scheduler import ReminderRecordProtocol

    from core_hub.vector_index import HybridKnowledgeStore


class RememberMemoryInput(BaseModel):
    """Strict schema for persisting a user preference or remembered fact."""

    model_config = ConfigDict(strict=True, extra="forbid")

    key: str = Field(
        min_length=1,
        max_length=80,
        description="Short canonical key (e.g. 'city', 'favorite_editor', 'vip_contact_mom').",
    )
    value: str = Field(
        min_length=1,
        max_length=500,
        description="Concise fact or preference to remember across restarts.",
    )
    category: str = Field(
        default="preference",
        min_length=1,
        max_length=40,
        description="Category label such as preference, contact, app, city, or profile.",
    )


class RecallMemoryInput(BaseModel):
    """Strict schema for searching remembered preferences and facts."""

    model_config = ConfigDict(strict=True, extra="forbid")

    query: str = Field(
        default="",
        max_length=120,
        description="Search substring matching memory key or value; empty returns recent memories.",
    )
    category: str | None = Field(
        default=None,
        max_length=40,
        description="Optional category filter such as preference, city, app, or contact.",
    )


class RoutineManageStepInput(BaseModel):
    """Gemini-Live-safe step schema for routine.manage (zero bare Type.OBJECT nodes)."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    tool_name: str = Field(
        alias="toolName",
        min_length=1,
        max_length=64,
        description="Universal OMNI-VOICE MCP tool name from TOOL_REGISTRY (e.g. 'app.launch').",
    )
    arguments_json: str = Field(
        default="{}",
        alias="argumentsJson",
        max_length=4000,
        description=(
            "JSON object string of arguments for toolName "
            "(for example '{\"appIdentifier\": \"vscode\"}')."
        ),
    )
    delay_ms: int = Field(
        default=0,
        alias="delayMs",
        ge=0,
        le=10_000,
        description="Optional delay in milliseconds before executing this step (0-10000).",
    )
    on_error: Literal["stop", "continue"] = Field(
        default="continue",
        alias="onError",
        description="Whether to continue remaining steps or stop if this step fails.",
    )
    label: str | None = Field(
        default=None,
        max_length=120,
        description="Optional concise human-readable label for this step.",
    )
    target_platform: Literal["host", "windows", "android", "macos", "linux"] = Field(
        default="host",
        alias="targetPlatform",
        description="Optional target device OS ('android' for paired phone; default 'host').",
    )

    @model_validator(mode="before")
    @classmethod
    def _coerce_dict_arguments(cls, raw: Any) -> Any:
        if not isinstance(raw, dict):
            return raw
        data = dict(raw)
        if "arguments" in data:
            arg_val = data.pop("arguments")
            if "argumentsJson" not in data and "arguments_json" not in data:
                if isinstance(arg_val, dict):
                    data["argumentsJson"] = json.dumps(arg_val, ensure_ascii=False)
                elif isinstance(arg_val, str):
                    data["argumentsJson"] = arg_val
        return data


class RunRoutineInput(BaseModel):
    """Strict schema for running a saved multi-step voice routine."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    routine: str = Field(
        min_length=1,
        max_length=120,
        description=(
            "Saved routine name, spoken trigger phrase (for example 'Coding Mode', "
            "'Morning Briefing', 'Focus Mode'), slug, or routineId."
        ),
    )


class ManageRoutineInput(BaseModel):
    """Strict schema for listing, creating, updating, enabling, or deleting voice routines."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    action: Literal["list", "save", "delete", "enable", "disable"] = Field(
        description="Routine management operation: list, save, delete, enable, or disable."
    )
    routine_id: str | None = Field(
        default=None,
        alias="routineId",
        max_length=80,
        description="Optional routineId or slug for save, delete, enable, or disable.",
    )
    name: str | None = Field(
        default=None,
        max_length=80,
        description="Routine display name (required when action='save').",
    )
    trigger_phrases: list[str] = Field(
        default_factory=list,
        alias="triggerPhrases",
        max_length=12,
        description="Spoken Hinglish or English trigger phrases for this routine.",
    )
    description: str = Field(
        default="",
        max_length=240,
        description="Brief human summary of what the routine does.",
    )
    steps: list[RoutineManageStepInput] = Field(
        default_factory=list,
        max_length=12,
        description="Ordered list of MCP action steps (1-12 required when action='save').",
    )
    enabled: bool = Field(
        default=True,
        description="Whether this routine is enabled for execution.",
    )


class ListSpokesInput(BaseModel):
    """Strict schema for listing connected OMNI-VOICE device spokes."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    include_offline: bool = Field(
        default=False,
        alias="includeOffline",
        description=(
            "When true, include supported offline OS platforms in addition to connected spokes."
        ),
    )


class ManageReminderInput(BaseModel):
    """Strict schema for creating, listing, snoozing, dismissing, or canceling reminders."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    action: Literal["create", "list", "snooze", "dismiss", "cancel", "pause", "resume"] = Field(
        description="Operation: create, list, snooze, dismiss, cancel, pause, or resume."
    )
    kind: Literal["timer", "alarm", "reminder"] = Field(
        default="reminder",
        description="Reminder type: 'timer', 'alarm', or 'reminder'.",
    )
    reminder_id: str | None = Field(
        default=None,
        alias="reminderId",
        max_length=64,
        description="Target reminderId (optional when ringing or matching by title).",
    )
    title: str | None = Field(
        default=None,
        max_length=160,
        description="Human title/label (e.g. 'Stretch break', 'Standup meeting').",
    )
    duration_seconds: int | None = Field(
        default=None,
        alias="durationSeconds",
        ge=1,
        le=604800,
        description="Countdown duration in seconds (1-604800).",
    )
    when_text: str | None = Field(
        default=None,
        alias="whenText",
        max_length=120,
        description="Bilingual Hinglish/English time phrase (e.g. '10 min baad', 'subah 7 baje').",
    )
    trigger_at_iso: str | None = Field(
        default=None,
        alias="triggerAtIso",
        max_length=64,
        description="Optional explicit ISO-8601 datetime when due.",
    )
    rrule: str | None = Field(
        default=None,
        max_length=120,
        description="Optional recurrence rule: DAILY, WEEKDAYS, or WEEKLY:MON,WED,FRI.",
    )
    snooze_minutes: int = Field(
        default=5,
        alias="snoozeMinutes",
        ge=1,
        le=60,
        description="Minutes to snooze when action='snooze' (1-60, default 5).",
    )
    target_device: Literal["host", "android", "both"] = Field(
        default="host",
        alias="targetDevice",
        description="Device alert target: 'host', 'android', or 'both'.",
    )
    routine_id: str | None = Field(
        default=None,
        alias="routineId",
        max_length=80,
        description="Optional saved Tier-1-only routineId to run automatically when due.",
    )

    @field_validator("duration_seconds", "snooze_minutes", mode="before")
    @classmethod
    def _coerce_strict_int(cls, v: Any) -> Any:
        if v is None:
            return v
        if isinstance(v, bool):
            raise ValueError("Boolean is not a valid integer duration")
        if isinstance(v, int):
            return v
        if isinstance(v, float) and math.isfinite(v) and v.is_integer():
            return int(v)
        if isinstance(v, str) and v.strip().isdigit():
            return int(v.strip())
        raise ValueError(f"Expected integer duration, got {v!r}")


class QueryKnowledgeInput(BaseModel):
    """Strict schema for hybrid local document and notes semantic search."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    query: str = Field(
        min_length=1,
        max_length=240,
        description="Search question or keywords across indexed local Documents/Workspace notes.",
    )
    scope: Literal["all", "documents", "workspace", "desktop"] = Field(
        default="all",
        description="Search scope: 'all', 'documents', 'workspace', or 'desktop'.",
    )
    top_k: int = Field(
        default=3,
        alias="topK",
        ge=1,
        le=5,
        description="Maximum number of matching snippets to return (1-5).",
    )


class ManageKnowledgeInput(BaseModel):
    """Strict schema for managing local knowledge folder indexing and status."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    action: Literal["status", "reindex", "add_source", "remove_source"] = Field(
        description="Knowledge index action: 'status', 'reindex', 'add_source', or 'remove_source'."
    )
    scope: Literal["documents", "workspace", "desktop"] = Field(
        default="documents",
        description="Safe scope folder: 'documents', 'workspace', or 'desktop'.",
    )
    relative_subdir: str = Field(
        default="",
        alias="relativeSubdir",
        max_length=160,
        description="Optional relative subdirectory inside scope (no '..' or drive paths).",
    )


class DeviceHandoffInput(BaseModel):
    """Strict schema for PC <-> Android handoff actions (ring phone, send URL, send clipboard)."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    action: Literal["ring_phone", "stop_ringing", "send_url", "send_clipboard"] = Field(
        description="Handoff action: 'ring_phone', 'stop_ringing', 'send_url', or 'send_clipboard'."
    )
    url: str | None = Field(
        default=None,
        max_length=1024,
        description="Public HTTPS URL to hand off cleanly to Android when action='send_url'.",
    )
    text: str | None = Field(
        default=None,
        max_length=1000,
        description="Text payload to copy onto Android clipboard when action='send_clipboard'.",
    )
    reason: str | None = Field(
        default=None,
        max_length=160,
        description="Optional brief note describing why the handoff was initiated.",
    )
    confirmation_nonce: str | None = Field(
        default=None,
        alias="confirmationNonce",
        max_length=160,
        description="Single-use 15s Tier-2 confirmation nonce when action='send_clipboard'.",
    )


class NotificationsReplyInput(BaseModel):
    """Strict schema for Tier-2 voice confirmation reply to a cached Android notification."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    reply_text: str = Field(
        alias="replyText",
        min_length=1,
        max_length=320,
        description="Exact message reply text (1-320 chars) to send back via Android notification.",
    )
    app_name: str | None = Field(
        default=None,
        alias="appName",
        max_length=48,
        description="Optional app name filter (e.g. 'WhatsApp', 'Telegram', 'Messages').",
    )
    sender: str | None = Field(
        default=None,
        max_length=64,
        description="Optional sender or conversation/group name to disambiguate the notification.",
    )
    confirmation_nonce: str | None = Field(
        default=None,
        alias="confirmationNonce",
        max_length=160,
        description="Single-use 15s Tier-2 confirmation nonce required before sending.",
    )


@dataclass(frozen=True, slots=True)
class HubToolSpec:
    """Specification for a Core Hub built-in memory or routine tool."""

    name: str
    description: str
    input_model: type[BaseModel]
    security_tier: SecurityTier = SecurityTier.TIER_1
    default_scheduling: SchedulingPolicy = SchedulingPolicy.WHEN_IDLE


HUB_TOOL_SPECS: dict[str, HubToolSpec] = {
    "memory.remember": HubToolSpec(
        name="memory.remember",
        description=(
            "Save a user preference, favorite app, city for weather, VIP contact, or "
            "voice setting persistently in SQLite across restarts (Tier-1 safe)."
        ),
        input_model=RememberMemoryInput,
    ),
    "memory.recall": HubToolSpec(
        name="memory.recall",
        description=(
            "Recall remembered user preferences, favorite apps, city, contacts, or "
            "stored facts from persistent SQLite memory."
        ),
        input_model=RecallMemoryInput,
    ),
    "routine.run": HubToolSpec(
        name="routine.run",
        description=(
            "Execute a saved multi-step voice routine by name, Hinglish/English trigger "
            "phrase (for example 'Coding Mode', 'Morning Briefing', 'Focus Mode'), or ID. "
            "Runs each configured MCP step sequentially through PolicyEngine."
        ),
        input_model=RunRoutineInput,
    ),
    "routine.manage": HubToolSpec(
        name="routine.manage",
        description=(
            "List, save/create/update, enable, disable, or delete persistent multi-step "
            "voice routines stored in SQLite."
        ),
        input_model=ManageRoutineInput,
    ),
    "device.list_spokes": HubToolSpec(
        name="device.list_spokes",
        description=(
            "Inspect live connected OMNI-VOICE OS spokes (such as Windows host and paired "
            "Android companion) and whether each device is ready for cross-device commands."
        ),
        input_model=ListSpokesInput,
    ),
    "reminder.manage": HubToolSpec(
        name="reminder.manage",
        description=(
            "Create, list, snooze, dismiss, pause, resume, or cancel persistent Hinglish/English "
            "alarms, countdown timers, and recurring reminders stored in SQLite."
        ),
        input_model=ManageReminderInput,
    ),
    "knowledge.query": HubToolSpec(
        name="knowledge.query",
        description=(
            "Search opted-in local Documents, notes, and PDFs using hybrid full-text and "
            "semantic vector search, returning redacted <untrusted_os_data> snippets."
        ),
        input_model=QueryKnowledgeInput,
    ),
    "knowledge.manage": HubToolSpec(
        name="knowledge.manage",
        description=(
            "Inspect local knowledge index status, trigger incremental reindexing, or add/remove "
            "safe Documents, Workspace, or Desktop directories."
        ),
        input_model=ManageKnowledgeInput,
    ),
    "device.handoff": HubToolSpec(
        name="device.handoff",
        description=(
            "Ring or silence your paired Android phone immediately (Tier-1) or hand off a public "
            "HTTPS link (Tier-1) or clipboard text (Tier-2) between PC and Android."
        ),
        input_model=DeviceHandoffInput,
    ),
    "notifications.reply": HubToolSpec(
        name="notifications.reply",
        description=(
            "Send a concise reply to an active Android messaging notification (strict Tier-2 "
            "15s confirmation required before sending)."
        ),
        input_model=NotificationsReplyInput,
        security_tier=SecurityTier.TIER_2,
    ),
}

HUB_TOOL_NAMES: frozenset[str] = frozenset(HUB_TOOL_SPECS.keys())

_PRIVACY_GUARD_SINGLETON = PrivacyFilter()


def _device_handoff_tier3_hook(request: PolicyEvaluationRequest) -> str | None:
    raw_action = str(request.args.get("action") or "").strip()
    raw_url = request.args.get("url")
    if isinstance(raw_url, str) and raw_url.strip():
        try:
            validate_public_https_url(raw_url)
        except ValueError as exc:
            return f"Blocked Tier-3 unsafe handoff URL: {exc}"
    elif raw_action == "send_url" and raw_url is not None and not str(raw_url).strip():
        return "Blocked Tier-3 empty handoff URL for send_url"
    return None


def _device_handoff_tier2_hook(
    request: PolicyEvaluationRequest, parsed_input: Any
) -> tuple[bool, str]:
    _ = request
    if isinstance(parsed_input, DeviceHandoffInput) and parsed_input.action == "send_clipboard":
        preview = sanitize_plain_text(parsed_input.text or "", max_chars=80)
        if preview:
            return True, f"Copy '{preview}' to your Android phone clipboard?"
        return True, "Copy current clipboard text to your Android phone?"
    return False, ""


def _notifications_reply_tier3_hook(request: PolicyEvaluationRequest) -> str | None:
    raw_app = request.args.get("appName") or request.args.get("app_name")
    raw_sender = request.args.get("sender")
    for candidate in (raw_app, raw_sender):
        if isinstance(candidate, str) and candidate.strip():
            priv = _PRIVACY_GUARD_SINGLETON.check_partial_metadata(candidate, candidate)
            if not priv.allowed:
                return (
                    "Blocked Tier-3 reply to sensitive authentication or banking app: "
                    f"{priv.reason}"
                )
    return None


def _notifications_reply_tier2_hook(
    request: PolicyEvaluationRequest, parsed_input: Any
) -> tuple[bool, str]:
    _ = request
    if not isinstance(parsed_input, NotificationsReplyInput):
        return True, "Send notification reply?"
    app_clean = sanitize_plain_text(parsed_input.app_name or "", max_chars=48)
    sender_clean = sanitize_plain_text(parsed_input.sender or "", max_chars=64)
    msg_clean = sanitize_plain_text(parsed_input.reply_text, max_chars=320)
    if sender_clean and app_clean:
        target_label = f"{sender_clean} on {app_clean}"
    elif sender_clean:
        target_label = sender_clean
    elif app_clean:
        target_label = f"notification on {app_clean}"
    else:
        target_label = "your active Android notification"
    return True, f"Send reply to {target_label}: '{msg_clean}'?"[:512]


def build_hub_policy_specs() -> tuple[ExternalToolPolicySpec, ...]:
    """Build PolicyEngine descriptors for all Core Hub built-in tools."""
    specs: list[ExternalToolPolicySpec] = []
    for hub_spec in HUB_TOOL_SPECS.values():
        tier3_hook = None
        tier2_hook = None
        if hub_spec.name == "device.handoff":
            tier3_hook = _device_handoff_tier3_hook
            tier2_hook = _device_handoff_tier2_hook
        elif hub_spec.name == "notifications.reply":
            tier3_hook = _notifications_reply_tier3_hook
            tier2_hook = _notifications_reply_tier2_hook
        specs.append(
            ExternalToolPolicySpec(
                name=hub_spec.name,
                input_model=hub_spec.input_model,
                security_tier=hub_spec.security_tier,
                default_scheduling=hub_spec.default_scheduling,
                timeout_ms=6000,
                idempotent=hub_spec.name
                in {"memory.recall", "device.list_spokes", "knowledge.query"},
                tier3_hook=tier3_hook,
                tier2_hook=tier2_hook,
            )
        )
    return tuple(specs)


def register_hub_policies(policy_engine: PolicyEngine | None) -> None:
    """Idempotently register all Core Hub tool policies onto a PolicyEngine instance."""
    if policy_engine is None:
        return
    resolver = getattr(policy_engine, "resolve_tool_spec", None)
    if callable(resolver) and all(resolver(name) is not None for name in HUB_TOOL_NAMES):
        return
    policy_engine.register_external_tool_policies(build_hub_policy_specs())


def is_hub_tool(tool_name: str) -> bool:
    """Return True if tool_name belongs to Hub built-in memory tools."""
    return tool_name in HUB_TOOL_SPECS


def clean_gemini_json_schema(raw_schema: dict[str, Any]) -> dict[str, Any]:
    """Inline Pydantic JSON schema and normalize nullable unions/keywords for Gemini Live."""
    inlined = inline_schema_defs(raw_schema)

    def _strip(node: Any) -> Any:
        if isinstance(node, dict):
            cleaned: dict[str, Any] = {}
            any_of_raw = node.get("anyOf")
            for k, v in node.items():
                if k in {"additionalProperties", "$defs", "title", "default", "anyOf"}:
                    continue
                cleaned[k] = _strip(v)
            if isinstance(any_of_raw, list):
                non_null = [
                    _strip(item)
                    for item in any_of_raw
                    if not (isinstance(item, dict) and item.get("type") == "null")
                ]
                has_null = any(
                    isinstance(item, dict) and item.get("type") == "null"
                    for item in any_of_raw
                )
                if len(non_null) == 1 and isinstance(non_null[0], dict):
                    merged = dict(non_null[0])
                    if has_null and "nullable" not in merged:
                        merged["nullable"] = True
                    cleaned.update(merged)
                elif non_null:
                    first = next((item for item in non_null if isinstance(item, dict)), None)
                    if first is not None:
                        cleaned.update(first)
                    if has_null and "nullable" not in cleaned:
                        cleaned["nullable"] = True
            return cleaned
        if isinstance(node, list):
            return [_strip(item) for item in node]
        return node

    res = _strip(inlined)
    return res if isinstance(res, dict) else {}


_clean_gemini_schema = clean_gemini_json_schema


def build_live_function_declaration(
    name: str,
    description: str,
    raw_parameters: dict[str, Any],
) -> types.FunctionDeclaration:
    """Compile a NON_BLOCKING Gemini Live FunctionDeclaration using sanitized Schema."""
    cleaned = clean_gemini_json_schema(raw_parameters)
    return types.FunctionDeclaration(
        name=name,
        description=description,
        behavior=types.Behavior.NON_BLOCKING,
        parameters=types.Schema.model_validate(cleaned),
    )


def compile_hub_live_declarations() -> list[dict[str, Any]]:
    """Compile Gemini Live FunctionDeclaration dicts for Core Hub built-in memory tools."""
    decls: list[dict[str, Any]] = []
    for spec in HUB_TOOL_SPECS.values():
        raw_schema = spec.input_model.model_json_schema(by_alias=True)
        decls.append(
            {
                "name": spec.name,
                "description": spec.description,
                "parameters": _clean_gemini_schema(raw_schema),
            }
        )
    return decls


def build_hub_ollama_tools() -> list[dict[str, Any]]:
    """Build Ollama /api/chat tool schema objects for Core Hub built-in memory tools."""
    tools: list[dict[str, Any]] = []
    for spec in HUB_TOOL_SPECS.values():
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": inline_schema_defs(
                        spec.input_model.model_json_schema(by_alias=True)
                    ),
                },
            }
        )
    return tools


def serialize_reminder_record(
    rec: ScheduledReminderRecord | ReminderRecordProtocol,
    *,
    quarantine_title: bool = False,
) -> dict[str, Any]:
    """Serialize ScheduledReminderRecord into JSON-friendly camelCase dict."""
    safe_title = sanitize_plain_text(rec.title, max_chars=160)
    due_dt = datetime.fromtimestamp(rec.due_epoch_ms / 1000.0, tz=UTC)
    return {
        "reminderId": rec.reminder_id,
        "kind": rec.kind,
        "title": (
            quarantine_untrusted_text(f"reminder:{rec.reminder_id}", safe_title)
            if quarantine_title
            else safe_title
        ),
        "dueEpochMs": rec.due_epoch_ms,
        "dueIso": due_dt.isoformat(),
        "localTimeHhmm": rec.local_time_hhmm,
        "tzName": rec.tz_name,
        "rrule": rec.rrule,
        "status": rec.status,
        "targetDevice": rec.target_device,
        "routineId": rec.routine_id,
        "snoozeCount": rec.snooze_count,
        "createdUtc": getattr(rec, "created_utc", ""),
        "updatedUtc": getattr(rec, "updated_utc", ""),
    }


def _resolve_reminder_target(
    candidates: Sequence[ScheduledReminderRecord],
    *,
    reminder_id: str | None,
    title: str | None,
) -> ScheduledReminderRecord | None:
    if reminder_id:
        for item in candidates:
            if item.reminder_id == reminder_id.strip():
                return item
    for item in candidates:
        if item.status == "ringing":
            return item
    if title:
        q = title.strip().lower()
        for item in candidates:
            if q and q in item.title.lower():
                return item
    active = [c for c in candidates if c.status in {"scheduled", "snoozed", "ringing"}]
    return active[0] if len(active) == 1 else (active[0] if active else None)


def _memory_record_to_dict(
    rec: UserMemoryRecord,
    *,
    quarantine_value: bool = False,
) -> dict[str, str]:
    from security_policy import sanitize_plain_text

    safe_key = sanitize_plain_text(rec.memory_key, max_chars=80)
    safe_cat = sanitize_plain_text(rec.category, max_chars=40)
    q_val = quarantine_untrusted_text(f"memory:{safe_key}", rec.value_text)
    if quarantine_value:
        return {
            "key": safe_key,
            "category": safe_cat,
            "value": q_val,
            "updatedUtc": rec.updated_utc,
        }
    return {
        "key": rec.memory_key,
        "category": rec.category,
        "value": rec.value_text,
        "quarantinedValue": q_val,
        "updatedUtc": rec.updated_utc,
    }


def _append_audit(
    audit_logger: HashChainedAuditLogger | None,
    *,
    tool_name: str,
    args: dict[str, Any],
    platform: OsPlatform,
    actor: str,
    session_id: str,
    outcome: str,
    decision_kind: str,
    latency_ms: float = 0.0,
    security_tier: SecurityTier = SecurityTier.TIER_1,
    nonce_id: str | None = None,
) -> None:
    if audit_logger is None:
        return
    canonical_args = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    args_hash = hashlib.sha256(canonical_args.encode("utf-8")).hexdigest()
    audit_logger.append(
        AuditRecordInput(
            session_id=session_id,
            actor=actor,
            platform=platform,
            tool_name=tool_name,
            args_hash=args_hash,
            security_tier=security_tier,
            decision=decision_kind,
            nonce_id=nonce_id,
            outcome=outcome,
            latency_ms=round(max(0.0, latency_ms), 3),
        )
    )


RoutineRunnerFn = Callable[[VoiceRoutineRecord], Awaitable[ToolResultEnvelope]]
SpokesProviderFn = Callable[[], Sequence[Mapping[str, Any]]]
AndroidControlSenderFn = Callable[[str, dict[str, Any], float], Awaitable[dict[str, Any]]]
HostClipboardReaderFn = Callable[[], Awaitable[ToolResultEnvelope]]
ReplyTargetsProviderFn = Callable[[], Sequence[Mapping[str, Any]]]

_HANDOFF_RING_COOLDOWN_S = 15.0
_PUBLIC_HTTPS_INLINE_RE = re.compile(r"https://[^\s<>\"'\]\)]+")


@dataclass
class HandoffRuntimeState:
    """Tracks per-Hub phone ring cooldown across calls."""

    last_ring_monotonic: float = -1e9
    ring_active: bool = False


async def _resolve_handoff_public_ips(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        addr_info = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS lookup failed for {host!r}: {exc}") from exc

    resolved: list[str] = []
    for item in addr_info:
        sockaddr = item[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError(f"DNS returned invalid IP {ip_str!r}") from exc
        if is_forbidden_ip(ip_obj):
            raise ValueError(f"Blocked private or non-public destination IP for {host!r}")
        if ip_str not in resolved:
            resolved.append(ip_str)
    if not resolved:
        raise ValueError(f"No public IP addresses resolved for {host!r}")
    return resolved


async def _validate_handoff_https_url_with_dns(raw_url: str) -> str:
    cleaned = validate_public_https_url(raw_url)
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    ip_lit = try_parse_nonstandard_ip(host)
    if ip_lit is not None:
        if is_forbidden_ip(ip_lit):
            raise ValueError(f"Blocked non-public IP literal: {host!r}")
        return cleaned
    resolved_ips = await _resolve_handoff_public_ips(host, parsed.port or 443)
    for resolved_ip in resolved_ips:
        ip_obj = ipaddress.ip_address(resolved_ip.split("%", 1)[0])
        if is_forbidden_ip(ip_obj):
            raise ValueError(f"Blocked private or non-public destination IP for {host!r}")
    return cleaned


def resolve_reply_target_metadata(
    arguments: Mapping[str, Any],
    targets: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], str | None]:
    """Match optional appName/sender against safe synced Android reply targets.

    Returns (enriched_args, disambiguation_error_message). Never includes raw notification keys.
    """
    enriched = dict(arguments)
    if not targets:
        return enriched, None
    app_q = str(enriched.get("appName") or enriched.get("app_name") or "").strip().lower()
    sender_q = str(enriched.get("sender") or "").strip().lower()
    matched: list[Mapping[str, Any]] = []
    for item in targets:
        app_val = sanitize_plain_text(str(item.get("appName") or ""), max_chars=48)
        sender_val = sanitize_plain_text(str(item.get("sender") or ""), max_chars=64)
        conv_val = sanitize_plain_text(
            str(item.get("conversationTitle") or sender_val), max_chars=64
        )
        if app_q and app_q not in app_val.lower():
            continue
        if sender_q and sender_q not in sender_val.lower() and sender_q not in conv_val.lower():
            continue
        matched.append(item)

    if len(matched) == 1:
        only = matched[0]
        app_clean = sanitize_plain_text(str(only.get("appName") or ""), max_chars=48)
        sender_clean = sanitize_plain_text(
            str(only.get("sender") or only.get("conversationTitle") or ""), max_chars=64
        )
        if app_clean and not enriched.get("appName") and not enriched.get("app_name"):
            enriched["appName"] = app_clean
        if sender_clean and not enriched.get("sender"):
            enriched["sender"] = sender_clean
        return enriched, None

    if len(matched) > 1:
        labels: list[str] = []
        for item in matched[:4]:
            s_lbl = sanitize_plain_text(str(item.get("sender") or "Unknown"), max_chars=40)
            a_lbl = sanitize_plain_text(str(item.get("appName") or "App"), max_chars=32)
            conv_lbl = sanitize_plain_text(
                str(item.get("conversationTitle") or ""), max_chars=40
            )
            if bool(item.get("isGroupChat")) and conv_lbl and conv_lbl.lower() != s_lbl.lower():
                labels.append(f"{s_lbl} in {conv_lbl} on {a_lbl}")
            else:
                labels.append(f"{s_lbl} on {a_lbl}")
        choices = ", ".join(labels)
        return enriched, (
            f"I found {len(matched)} matching conversations ({choices}). "
            "Which one would you like to reply to?"
        )
    return enriched, None


def _extract_clipboard_text(env: ToolResultEnvelope) -> str:
    data = env.data if isinstance(env.data, dict) else {}
    raw = str(data.get("quarantinedContent") or data.get("content") or "")
    return unwrap_untrusted_clipboard_text(raw, max_chars=2000).strip()


def _map_android_control_error(code_raw: Any) -> ToolErrorCode:
    if isinstance(code_raw, str):
        with_code = code_raw.strip().upper()
        try:
            return ToolErrorCode(with_code)
        except ValueError:
            pass
    return ToolErrorCode.UNSUPPORTED_ON_PLATFORM


def _hub_error_envelope(
    tool_name: str,
    *,
    platform: OsPlatform,
    code: ToolErrorCode,
    message: str,
    latency_ms: float,
    security_tier: SecurityTier = SecurityTier.TIER_1,
) -> ToolResultEnvelope:
    return ToolResultEnvelope(
        ok=False,
        tool_name=tool_name,
        platform=platform,
        security_tier=security_tier,
        scheduling=SchedulingPolicy.INTERRUPT,
        latency_ms=round(max(0.0, latency_ms), 2),
        quarantined=False,
        data=None,
        error=ToolError(
            code=code,
            message=message,
            retryable=False,
        ),
    )


async def execute_hub_tool(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    platform: OsPlatform,
    memory_store: AsyncSQLiteMemoryStore | None,
    audit_logger: HashChainedAuditLogger | None = None,
    actor: str = "system",
    session_id: str = "default",
    policy_engine: PolicyEngine | None = None,
    routine_runner: RoutineRunnerFn | None = None,
    spokes_provider: SpokesProviderFn | None = None,
    knowledge_store: HybridKnowledgeStore | None = None,
    reminder_scheduler: Any | None = None,
    security_tier: SecurityTier | None = None,
    nonce_id: str | None = None,
    android_control_sender: AndroidControlSenderFn | None = None,
    host_clipboard_reader: HostClipboardReaderFn | None = None,
    handoff_state: HandoffRuntimeState | None = None,
    clock_fn: Callable[[], float] | None = None,
    foreground_process: str | None = None,
    foreground_window_title: str | None = None,
    reply_targets_provider: ReplyTargetsProviderFn | None = None,
) -> ToolResultEnvelope:
    """Validate, audit, and execute a Hub-built-in tool cleanly."""
    t0 = time.perf_counter()
    register_hub_policies(policy_engine)
    spec = HUB_TOOL_SPECS.get(tool_name)
    if spec is None:
        return ToolResultEnvelope(
            ok=False,
            tool_name=tool_name,
            platform=platform,
            security_tier=SecurityTier.TIER_3,
            scheduling=SchedulingPolicy.INTERRUPT,
            latency_ms=0.0,
            quarantined=False,
            data=None,
            error=ToolError(
                code=ToolErrorCode.VALIDATION_ERROR,
                message=f"Unknown Hub tool: {tool_name!r}",
                retryable=False,
            ),
        )

    validation_args = dict(arguments)
    extracted_nonce = validation_args.pop("confirmationNonce", None) or validation_args.pop(
        "confirmation_nonce", None
    )
    effective_nonce_id = nonce_id or (
        str(extracted_nonce).strip()
        if isinstance(extracted_nonce, str) and extracted_nonce.strip()
        else None
    )
    if tool_name in {"device.handoff", "notifications.reply"} and effective_nonce_id is not None:
        validation_args["confirmationNonce"] = effective_nonce_id

    try:
        validated = spec.input_model.model_validate(validation_args)
    except ValidationError as exc:
        lat = (time.perf_counter() - t0) * 1000.0
        _append_audit(
            audit_logger,
            tool_name=tool_name,
            args=arguments,
            platform=platform,
            actor=actor,
            session_id=session_id,
            outcome="VALIDATION_ERROR",
            decision_kind="DENY_VALIDATION",
            latency_ms=lat,
            security_tier=security_tier or spec.security_tier,
            nonce_id=effective_nonce_id,
        )
        return ToolResultEnvelope(
            ok=False,
            tool_name=tool_name,
            platform=platform,
            security_tier=security_tier or spec.security_tier,
            scheduling=SchedulingPolicy.INTERRUPT,
            latency_ms=round(lat, 2),
            quarantined=False,
            data=None,
            error=ToolError(
                code=ToolErrorCode.VALIDATION_ERROR,
                message=f"Invalid parameters for {tool_name}: {exc}",
                retryable=False,
            ),
        )

    effective_tier = security_tier or (
        SecurityTier.TIER_2
        if isinstance(validated, DeviceHandoffInput) and validated.action == "send_clipboard"
        else spec.security_tier
    )
    effective_decision_kind = "NONCE_CONSUMED_ALLOWED" if effective_nonce_id else "ALLOW"

    if isinstance(validated, DeviceHandoffInput):
        now_fn = clock_fn or time.monotonic
        runtime_handoff = handoff_state if handoff_state is not None else HandoffRuntimeState()
        action = validated.action

        if android_control_sender is None:
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            msg = (
                "Android phone is not connected right now. "
                "Pair or reconnect Android before handing off."
            )
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="EXECUTED_WITH_ERRORS",
                decision_kind=effective_decision_kind,
                latency_ms=lat,
                security_tier=effective_tier,
                nonce_id=effective_nonce_id,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=ToolErrorCode.TARGET_NOT_FOUND,
                message=msg,
                latency_ms=lat,
                security_tier=effective_tier,
            )

        control_payload: dict[str, Any] = {}
        if action == "ring_phone":
            now_mono = float(now_fn())
            elapsed = now_mono - runtime_handoff.last_ring_monotonic
            if elapsed < _HANDOFF_RING_COOLDOWN_S:
                rem_s = max(1, math.ceil(_HANDOFF_RING_COOLDOWN_S - elapsed))
                lat = round((time.perf_counter() - t0) * 1000.0, 2)
                msg = f"Phone ring is cooling down. Please wait {rem_s}s before ringing again."
                _append_audit(
                    audit_logger,
                    tool_name=tool_name,
                    args=arguments,
                    platform=platform,
                    actor=actor,
                    session_id=session_id,
                    outcome="RATE_LIMITED",
                    decision_kind="ALLOW",
                    latency_ms=lat,
                    security_tier=effective_tier,
                    nonce_id=effective_nonce_id,
                )
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.VALIDATION_ERROR,
                    message=msg,
                    latency_ms=lat,
                    security_tier=effective_tier,
                )
            if validated.reason:
                control_payload["reason"] = sanitize_plain_text(validated.reason, max_chars=120)
        elif action == "stop_ringing":
            runtime_handoff.ring_active = False
        elif action == "send_url":
            candidate_url = (validated.url or "").strip()
            if not candidate_url:
                if foreground_process or foreground_window_title:
                    priv = _PRIVACY_GUARD_SINGLETON.check_partial_metadata(
                        foreground_process, foreground_window_title
                    )
                    if not priv.allowed:
                        lat = round((time.perf_counter() - t0) * 1000.0, 2)
                        _append_audit(
                            audit_logger,
                            tool_name=tool_name,
                            args=arguments,
                            platform=platform,
                            actor=actor,
                            session_id=session_id,
                            outcome="PRIVACY_REDACTED",
                            decision_kind="DENY_PRIVACY",
                            latency_ms=lat,
                            security_tier=SecurityTier.TIER_3,
                            nonce_id=effective_nonce_id,
                        )
                        return _hub_error_envelope(
                            tool_name,
                            platform=platform,
                            code=ToolErrorCode.PRIVACY_REDACTED,
                            message=priv.reason,
                            latency_ms=lat,
                            security_tier=SecurityTier.TIER_3,
                        )
                clip_url = ""
                if host_clipboard_reader is not None:
                    clip_env = await host_clipboard_reader()
                    if not clip_env.ok and clip_env.error is not None:
                        if clip_env.error.code == ToolErrorCode.PRIVACY_REDACTED:
                            lat = round((time.perf_counter() - t0) * 1000.0, 2)
                            _append_audit(
                                audit_logger,
                                tool_name=tool_name,
                                args=arguments,
                                platform=platform,
                                actor=actor,
                                session_id=session_id,
                                outcome="PRIVACY_REDACTED",
                                decision_kind="DENY_PRIVACY",
                                latency_ms=lat,
                                security_tier=SecurityTier.TIER_3,
                                nonce_id=effective_nonce_id,
                            )
                            return _hub_error_envelope(
                                tool_name,
                                platform=platform,
                                code=ToolErrorCode.PRIVACY_REDACTED,
                                message=clip_env.error.message,
                                latency_ms=lat,
                                security_tier=SecurityTier.TIER_3,
                            )
                    else:
                        clip_text = _extract_clipboard_text(clip_env)
                        m_url = _PUBLIC_HTTPS_INLINE_RE.search(clip_text)
                        if m_url is not None:
                            clip_url = m_url.group(0).rstrip(".,;)")
                if not clip_url:
                    lat = round((time.perf_counter() - t0) * 1000.0, 2)
                    msg = (
                        "I did not find a link on your PC clipboard yet. "
                        "Press Ctrl+L then Ctrl+C in your browser and try again, or say the link."
                    )
                    _append_audit(
                        audit_logger,
                        tool_name=tool_name,
                        args=arguments,
                        platform=platform,
                        actor=actor,
                        session_id=session_id,
                        outcome="VALIDATION_ERROR",
                        decision_kind="DENY_VALIDATION",
                        latency_ms=lat,
                        security_tier=effective_tier,
                        nonce_id=effective_nonce_id,
                    )
                    return _hub_error_envelope(
                        tool_name,
                        platform=platform,
                        code=ToolErrorCode.VALIDATION_ERROR,
                        message=msg,
                        latency_ms=lat,
                        security_tier=effective_tier,
                    )
                candidate_url = clip_url
            try:
                safe_url = await _validate_handoff_https_url_with_dns(candidate_url)
            except ValueError as exc:
                lat = round((time.perf_counter() - t0) * 1000.0, 2)
                _append_audit(
                    audit_logger,
                    tool_name=tool_name,
                    args=arguments,
                    platform=platform,
                    actor=actor,
                    session_id=session_id,
                    outcome="TIER_3_BLOCKED",
                    decision_kind="DENY_TIER_3",
                    latency_ms=lat,
                    security_tier=SecurityTier.TIER_3,
                    nonce_id=effective_nonce_id,
                )
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    message=f"Blocked unsafe handoff URL: {exc}",
                    latency_ms=lat,
                    security_tier=SecurityTier.TIER_3,
                )
            control_payload["url"] = safe_url
        elif action == "send_clipboard":
            clip_payload = unwrap_untrusted_clipboard_text(validated.text or "", max_chars=1000)
            clip_payload = clip_payload.strip()
            if not clip_payload:
                if foreground_process or foreground_window_title:
                    priv = _PRIVACY_GUARD_SINGLETON.check_partial_metadata(
                        foreground_process, foreground_window_title
                    )
                    if not priv.allowed:
                        lat = round((time.perf_counter() - t0) * 1000.0, 2)
                        return _hub_error_envelope(
                            tool_name,
                            platform=platform,
                            code=ToolErrorCode.PRIVACY_REDACTED,
                            message=priv.reason,
                            latency_ms=lat,
                            security_tier=SecurityTier.TIER_3,
                        )
                if host_clipboard_reader is not None:
                    clip_env = await host_clipboard_reader()
                    if not clip_env.ok and clip_env.error is not None:
                        lat = round((time.perf_counter() - t0) * 1000.0, 2)
                        return _hub_error_envelope(
                            tool_name,
                            platform=platform,
                            code=clip_env.error.code,
                            message=clip_env.error.message,
                            latency_ms=lat,
                            security_tier=effective_tier,
                        )
                    clip_payload = _extract_clipboard_text(clip_env)
            if not clip_payload:
                lat = round((time.perf_counter() - t0) * 1000.0, 2)
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.VALIDATION_ERROR,
                    message="Your PC clipboard is empty; copy text first before sending.",
                    latency_ms=lat,
                    security_tier=effective_tier,
                )
            control_payload["text"] = clip_payload

        ack = await android_control_sender(action, control_payload, 3.0)
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        if not bool(ack.get("ok", False)):
            err_code = _map_android_control_error(ack.get("errorCode"))
            err_msg = sanitize_plain_text(
                str(ack.get("message") or "Android handoff action did not complete."),
                max_chars=240,
            )
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="EXECUTED_WITH_ERRORS",
                decision_kind=effective_decision_kind,
                latency_ms=lat,
                security_tier=effective_tier,
                nonce_id=effective_nonce_id,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=err_code,
                message=err_msg,
                latency_ms=lat,
                security_tier=effective_tier,
            )

        if action == "ring_phone":
            runtime_handoff.last_ring_monotonic = float(now_fn())
            runtime_handoff.ring_active = True

        ack_data = ack.get("data")
        out_data: dict[str, Any] = dict(ack_data) if isinstance(ack_data, dict) else {}
        out_data.setdefault("action", action)
        if "url" in control_payload:
            out_data.setdefault("url", control_payload["url"])
        _append_audit(
            audit_logger,
            tool_name=tool_name,
            args=arguments,
            platform=platform,
            actor=actor,
            session_id=session_id,
            outcome="EXECUTED_ALLOWED",
            decision_kind=effective_decision_kind,
            latency_ms=lat,
            security_tier=effective_tier,
            nonce_id=effective_nonce_id,
        )
        return ToolResultEnvelope(
            ok=True,
            tool_name=tool_name,
            platform=platform,
            security_tier=effective_tier,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=lat,
            quarantined=True,
            data=out_data,
            error=None,
        )

    if isinstance(validated, NotificationsReplyInput):
        if android_control_sender is None:
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            msg = (
                "Android phone is not connected right now. "
                "Pair or reconnect Android before replying to notifications."
            )
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="EXECUTED_WITH_ERRORS",
                decision_kind=effective_decision_kind,
                latency_ms=lat,
                security_tier=effective_tier,
                nonce_id=effective_nonce_id,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=ToolErrorCode.TARGET_NOT_FOUND,
                message=msg,
                latency_ms=lat,
                security_tier=effective_tier,
            )

        sync_targets = list(reply_targets_provider()) if reply_targets_provider else []
        enriched_args, ambig_msg = resolve_reply_target_metadata(
            {
                "appName": validated.app_name,
                "sender": validated.sender,
            },
            sync_targets,
        )
        if ambig_msg is not None:
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="VALIDATION_ERROR",
                decision_kind="DENY_VALIDATION",
                latency_ms=lat,
                security_tier=effective_tier,
                nonce_id=effective_nonce_id,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=ToolErrorCode.VALIDATION_ERROR,
                message=ambig_msg,
                latency_ms=lat,
                security_tier=effective_tier,
            )

        reply_payload: dict[str, Any] = {
            "replyText": sanitize_plain_text(validated.reply_text, max_chars=320),
        }
        resolved_app = sanitize_plain_text(str(enriched_args.get("appName") or ""), max_chars=48)
        resolved_sender = sanitize_plain_text(str(enriched_args.get("sender") or ""), max_chars=64)
        if resolved_app:
            reply_payload["appName"] = resolved_app
        if resolved_sender:
            reply_payload["sender"] = resolved_sender

        ack = await android_control_sender("notifications_reply", reply_payload, 3.0)
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        if not bool(ack.get("ok", False)):
            err_code = _map_android_control_error(ack.get("errorCode"))
            err_msg = sanitize_plain_text(
                str(ack.get("message") or "Could not send notification reply."),
                max_chars=240,
            )
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="EXECUTED_WITH_ERRORS",
                decision_kind=effective_decision_kind,
                latency_ms=lat,
                security_tier=effective_tier,
                nonce_id=effective_nonce_id,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=err_code,
                message=err_msg,
                latency_ms=lat,
                security_tier=effective_tier,
            )
        ack_data = ack.get("data")
        out_data = dict(ack_data) if isinstance(ack_data, dict) else {}
        out_data.setdefault("action", "notifications_reply")
        if resolved_app:
            out_data.setdefault("appName", resolved_app)
        if resolved_sender:
            out_data.setdefault("sender", resolved_sender)
        _append_audit(
            audit_logger,
            tool_name=tool_name,
            args=arguments,
            platform=platform,
            actor=actor,
            session_id=session_id,
            outcome="EXECUTED_ALLOWED",
            decision_kind=effective_decision_kind,
            latency_ms=lat,
            security_tier=effective_tier,
            nonce_id=effective_nonce_id,
        )
        return ToolResultEnvelope(
            ok=True,
            tool_name=tool_name,
            platform=platform,
            security_tier=effective_tier,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=lat,
            quarantined=True,
            data=out_data,
            error=None,
        )

    if isinstance(validated, ListSpokesInput):
        raw_spokes = (
            list(spokes_provider())
            if spokes_provider is not None
            else [
                {
                    "platform": platform.value,
                    "connected": True,
                    "ready": True,
                    "transportType": "host",
                    "deviceId": None,
                    "deviceLabel": None,
                }
            ]
        )
        spokes_out: list[dict[str, Any]] = []
        connected_plats: set[str] = set()
        for entry in raw_spokes:
            plat_str = str(entry.get("platform") or "").strip().lower()
            if not plat_str:
                continue
            connected_plats.add(plat_str)
            item: dict[str, Any] = {
                "platform": plat_str,
                "connected": bool(entry.get("connected", True)),
                "ready": bool(entry.get("ready", True)),
                "transportType": sanitize_plain_text(
                    str(entry.get("transportType") or "unknown"), max_chars=48
                ),
            }
            dev_label = entry.get("deviceLabel")
            if isinstance(dev_label, str) and dev_label.strip():
                item["deviceLabel"] = quarantine_untrusted_text(
                    f"spoke:{plat_str}",
                    sanitize_plain_text(dev_label, max_chars=80),
                )
            spokes_out.append(item)
        if validated.include_offline:
            for plat_enum in OsPlatform:
                if plat_enum.value not in connected_plats:
                    spokes_out.append(
                        {
                            "platform": plat_enum.value,
                            "connected": False,
                            "ready": False,
                            "transportType": None,
                        }
                    )
        connected_count = sum(1 for s in spokes_out if s.get("connected") is True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        _append_audit(
            audit_logger,
            tool_name=tool_name,
            args=arguments,
            platform=platform,
            actor=actor,
            session_id=session_id,
            outcome="EXECUTED_ALLOWED",
            decision_kind="ALLOW",
            latency_ms=latency_ms,
        )
        return ToolResultEnvelope(
            ok=True,
            tool_name=tool_name,
            platform=platform,
            security_tier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=latency_ms,
            quarantined=True,
            data={
                "hostPlatform": platform.value,
                "connectedCount": connected_count,
                "spokes": spokes_out,
            },
            error=None,
        )

    if memory_store is None or not memory_store.is_initialized:
        if memory_store is not None:
            await memory_store.initialize()
        else:
            return ToolResultEnvelope(
                ok=False,
                tool_name=tool_name,
                platform=platform,
                security_tier=SecurityTier.TIER_1,
                scheduling=SchedulingPolicy.INTERRUPT,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                quarantined=False,
                data=None,
                error=ToolError(
                    code=ToolErrorCode.INTERNAL_ERROR,
                    message="Persistent memory store unavailable",
                    retryable=False,
                ),
            )

    if isinstance(validated, RememberMemoryInput):
        rec = await memory_store.upsert_memory(
            validated.key,
            validated.value,
            category=validated.category,
        )
        data: dict[str, Any] = {
            "saved": True,
            "memory": _memory_record_to_dict(rec, quarantine_value=False),
        }
    elif isinstance(validated, RecallMemoryInput):
        matches = await memory_store.recall_memories(
            validated.query,
            category=validated.category,
        )
        data = {
            "count": len(matches),
            "memories": [_memory_record_to_dict(item, quarantine_value=True) for item in matches],
        }
    elif isinstance(validated, RunRoutineInput):
        enabled_routines = await memory_store.list_routines(enabled_only=True)
        matched = match_routine(enabled_routines, validated.routine)
        if matched is None:
            all_routines = await memory_store.list_routines(enabled_only=False)
            disabled_match = match_routine(all_routines, validated.routine)
            lat = (time.perf_counter() - t0) * 1000.0
            if disabled_match is not None and not disabled_match.enabled:
                msg = (
                    f"Routine '{disabled_match.name}' is currently disabled. "
                    f"Enable it first with routine.manage(action='enable', "
                    f"routineId='{disabled_match.routine_id}')."
                )
            else:
                names = ", ".join(r.name for r in enabled_routines) or "none saved yet"
                msg = f"No saved routine matched '{validated.routine}'. Available: {names}."
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="TARGET_NOT_FOUND",
                decision_kind="DENY_VALIDATION",
                latency_ms=lat,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=ToolErrorCode.TARGET_NOT_FOUND,
                message=msg,
                latency_ms=lat,
            )

        if routine_runner is None:
            lat = (time.perf_counter() - t0) * 1000.0
            _append_audit(
                audit_logger,
                tool_name=tool_name,
                args=arguments,
                platform=platform,
                actor=actor,
                session_id=session_id,
                outcome="INTERNAL_ERROR",
                decision_kind="DENY_VALIDATION",
                latency_ms=lat,
            )
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=ToolErrorCode.INTERNAL_ERROR,
                message="Routine runner is not configured in this context.",
                latency_ms=lat,
            )

        run_env = await routine_runner(matched)
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        if run_env.latency_ms <= 0.0:
            run_env = run_env.model_copy(update={"latency_ms": lat})
        outcome_label = (
            "PAUSED_TIER_2"
            if run_env.confirmation_challenge is not None
            else ("EXECUTED_ALLOWED" if run_env.ok else "EXECUTED_WITH_ERRORS")
        )
        _append_audit(
            audit_logger,
            tool_name=tool_name,
            args=arguments,
            platform=platform,
            actor=actor,
            session_id=session_id,
            outcome=outcome_label,
            decision_kind="REQUIRE_NONCE" if run_env.confirmation_challenge else "ALLOW",
            latency_ms=lat,
        )
        return run_env
    elif isinstance(validated, ManageRoutineInput):
        all_routines = await memory_store.list_routines(enabled_only=False)
        if validated.action == "list":
            data = {
                "action": "list",
                "count": len(all_routines),
                "routines": [
                    serialize_routine_record(item, quarantine_for_llm=True)
                    for item in all_routines
                ],
            }
        elif validated.action == "save":
            clean_name = (validated.name or "").strip()
            if not clean_name or not validated.steps:
                lat = (time.perf_counter() - t0) * 1000.0
                msg = "action='save' requires both non-empty 'name' and at least 1 step."
                _append_audit(
                    audit_logger,
                    tool_name=tool_name,
                    args=arguments,
                    platform=platform,
                    actor=actor,
                    session_id=session_id,
                    outcome="VALIDATION_ERROR",
                    decision_kind="DENY_VALIDATION",
                    latency_ms=lat,
                )
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.VALIDATION_ERROR,
                    message=msg,
                    latency_ms=lat,
                )

            raw_steps: list[dict[str, Any]] = []
            try:
                for idx, st in enumerate(validated.steps, start=1):
                    parsed_args = json.loads(st.arguments_json or "{}")
                    if not isinstance(parsed_args, dict):
                        raise ValueError(
                            f"Step {idx}: argumentsJson must decode to a JSON object."
                        )
                    raw_steps.append(
                        {
                            "toolName": st.tool_name,
                            "arguments": parsed_args,
                            "delayMs": st.delay_ms,
                            "onError": st.on_error,
                            "label": st.label,
                            "targetPlatform": st.target_platform,
                        }
                    )
                validated_steps = validate_routine_steps(
                    raw_steps,
                    platform=platform,
                    policy_engine=policy_engine,
                )
            except (json.JSONDecodeError, ValueError) as exc:
                lat = (time.perf_counter() - t0) * 1000.0
                err_txt = str(exc)
                is_t3 = "Tier-3" in err_txt
                _append_audit(
                    audit_logger,
                    tool_name=tool_name,
                    args=arguments,
                    platform=platform,
                    actor=actor,
                    session_id=session_id,
                    outcome="DENY_TIER_3" if is_t3 else "VALIDATION_ERROR",
                    decision_kind="DENY_TIER_3" if is_t3 else "DENY_VALIDATION",
                    latency_ms=lat,
                )
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=(
                        ToolErrorCode.POLICY_TIER_3_BLOCKED
                        if is_t3
                        else ToolErrorCode.VALIDATION_ERROR
                    ),
                    message=err_txt,
                    latency_ms=lat,
                    security_tier=SecurityTier.TIER_3 if is_t3 else SecurityTier.TIER_1,
                )

            existing_match = None
            if validated.routine_id:
                existing_match = await memory_store.get_routine(validated.routine_id)
            if existing_match is None:
                existing_match = match_routine(all_routines, clean_name)

            saved_rec = await memory_store.upsert_routine(
                name=clean_name,
                trigger_phrases=validated.trigger_phrases,
                description=validated.description,
                steps=validated_steps,
                enabled=validated.enabled,
                routine_id=(
                    existing_match.routine_id
                    if existing_match is not None
                    else validated.routine_id
                ),
                is_builtin=existing_match.is_builtin if existing_match is not None else False,
            )
            data = {
                "action": "save",
                "saved": True,
                "routine": serialize_routine_record(saved_rec, quarantine_for_llm=False),
            }
        else:
            lookup_key = (validated.routine_id or validated.name or "").strip()
            target = (
                (await memory_store.get_routine(lookup_key)) if lookup_key else None
            ) or match_routine(all_routines, lookup_key)
            if target is None:
                lat = (time.perf_counter() - t0) * 1000.0
                msg = f"No saved routine matched '{lookup_key}'."
                _append_audit(
                    audit_logger,
                    tool_name=tool_name,
                    args=arguments,
                    platform=platform,
                    actor=actor,
                    session_id=session_id,
                    outcome="TARGET_NOT_FOUND",
                    decision_kind="DENY_VALIDATION",
                    latency_ms=lat,
                )
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.TARGET_NOT_FOUND,
                    message=msg,
                    latency_ms=lat,
                )
            if validated.action == "delete":
                deleted = await memory_store.delete_routine(target.routine_id)
                data = {
                    "action": "delete",
                    "deleted": deleted,
                    "routineId": target.routine_id,
                    "name": target.name,
                }
            else:
                want_enabled = validated.action == "enable"
                updated = await memory_store.set_routine_enabled(target.routine_id, want_enabled)
                data = {
                    "action": validated.action,
                    "routine": (
                        serialize_routine_record(updated, quarantine_for_llm=False)
                        if updated is not None
                        else serialize_routine_record(target, quarantine_for_llm=False)
                    ),
                }
    elif isinstance(validated, ManageReminderInput):
        if validated.action == "list":
            rems = await memory_store.list_reminders(
                statuses=("scheduled", "ringing", "snoozed", "paused"),
                limit=50,
            )
            data = {
                "action": "list",
                "count": len(rems),
                "reminders": [
                    serialize_reminder_record(item, quarantine_title=True) for item in rems
                ],
            }
        elif validated.action == "create":
            try:
                parsed_sched = parse_reminder_schedule(
                    duration_seconds=validated.duration_seconds,
                    when_text=validated.when_text,
                    trigger_at_iso=validated.trigger_at_iso,
                    rrule=validated.rrule,
                )
            except ValueError as exc:
                lat = (time.perf_counter() - t0) * 1000.0
                _append_audit(
                    audit_logger,
                    tool_name=tool_name,
                    args=arguments,
                    platform=platform,
                    actor=actor,
                    session_id=session_id,
                    outcome="VALIDATION_ERROR",
                    decision_kind="DENY_VALIDATION",
                    latency_ms=lat,
                )
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.VALIDATION_ERROR,
                    message=str(exc),
                    latency_ms=lat,
                )

            if validated.routine_id:
                attached_rtn = await memory_store.get_routine(validated.routine_id)
                if attached_rtn is None:
                    lat = (time.perf_counter() - t0) * 1000.0
                    return _hub_error_envelope(
                        tool_name,
                        platform=platform,
                        code=ToolErrorCode.TARGET_NOT_FOUND,
                        message=f"Unknown routineId: {validated.routine_id!r}",
                        latency_ms=lat,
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
                            for st in attached_rtn.steps
                        ],
                        platform=platform,
                        policy_engine=policy_engine,
                        require_tier1_only=True,
                    )
                except ValueError as exc:
                    lat = (time.perf_counter() - t0) * 1000.0
                    _append_audit(
                        audit_logger,
                        tool_name=tool_name,
                        args=arguments,
                        platform=platform,
                        actor=actor,
                        session_id=session_id,
                        outcome="DENY_TIER_3",
                        decision_kind="DENY_TIER_3",
                        latency_ms=lat,
                    )
                    return _hub_error_envelope(
                        tool_name,
                        platform=platform,
                        code=ToolErrorCode.POLICY_TIER_3_BLOCKED,
                        message=str(exc),
                        latency_ms=lat,
                        security_tier=SecurityTier.TIER_3,
                    )

            clean_title = (validated.title or "").strip() or validated.kind.title()
            created_rem = await memory_store.create_reminder(
                kind=validated.kind,
                title=clean_title,
                due_epoch_ms=parsed_sched.due_epoch_ms,
                local_time_hhmm=parsed_sched.local_time_hhmm,
                tz_name=parsed_sched.tz_name,
                rrule=parsed_sched.rrule,
                target_device=validated.target_device,
                routine_id=validated.routine_id,
            )
            data = {
                "action": "create",
                "saved": True,
                "scheduleSummary": parsed_sched.normalized_summary,
                "reminder": serialize_reminder_record(created_rem),
            }
        else:
            all_rems = await memory_store.list_reminders(limit=100)
            target_rem = _resolve_reminder_target(
                all_rems,
                reminder_id=validated.reminder_id,
                title=validated.title,
            )
            if target_rem is None:
                lat = (time.perf_counter() - t0) * 1000.0
                return _hub_error_envelope(
                    tool_name,
                    platform=platform,
                    code=ToolErrorCode.TARGET_NOT_FOUND,
                    message="No matching scheduled or ringing reminder found.",
                    latency_ms=lat,
                )

            if validated.action == "snooze":
                if reminder_scheduler is not None:
                    upd = await reminder_scheduler.snooze_active(
                        target_rem.reminder_id,
                        minutes=validated.snooze_minutes,
                    )
                else:
                    next_ms = int(time.time() * 1000) + (validated.snooze_minutes * 60_000)
                    upd = await memory_store.update_reminder_state(
                        target_rem.reminder_id,
                        status="snoozed",
                        due_epoch_ms=next_ms,
                        snooze_count=target_rem.snooze_count + 1,
                    )
                data = {
                    "action": "snooze",
                    "snoozeMinutes": validated.snooze_minutes,
                    "reminder": serialize_reminder_record(upd or target_rem),
                }
            elif validated.action == "dismiss":
                if reminder_scheduler is not None:
                    upd = await reminder_scheduler.dismiss_active(target_rem.reminder_id)
                else:
                    now_ms = int(time.time() * 1000)
                    next_due_ms: int | None = (
                        compute_next_occurrence_epoch_ms(
                            target_rem.due_epoch_ms,
                            target_rem.rrule,
                            local_time_hhmm=target_rem.local_time_hhmm,
                            tz_name=target_rem.tz_name,
                            now_epoch_ms=now_ms,
                        )
                        if target_rem.rrule
                        else None
                    )
                    if next_due_ms is not None:
                        upd = await memory_store.update_reminder_state(
                            target_rem.reminder_id,
                            status="scheduled",
                            due_epoch_ms=next_due_ms,
                            snooze_count=0,
                        )
                    else:
                        upd = await memory_store.update_reminder_state(
                            target_rem.reminder_id,
                            status="dismissed",
                        )
                data = {
                    "action": "dismiss",
                    "reminder": serialize_reminder_record(upd or target_rem),
                }
            elif validated.action == "cancel":
                if reminder_scheduler is not None and target_rem.status == "ringing":
                    await reminder_scheduler.dismiss_active(target_rem.reminder_id)
                deleted = await memory_store.delete_reminder(target_rem.reminder_id)
                data = {
                    "action": "cancel",
                    "deleted": deleted,
                    "reminderId": target_rem.reminder_id,
                    "title": sanitize_plain_text(target_rem.title, max_chars=160),
                }
            elif validated.action in {"pause", "resume"}:
                new_status = "paused" if validated.action == "pause" else "scheduled"
                upd = await memory_store.update_reminder_state(
                    target_rem.reminder_id,
                    status=new_status,
                )
                data = {
                    "action": validated.action,
                    "reminder": serialize_reminder_record(upd or target_rem),
                }
            else:
                data = {}
    elif isinstance(validated, (QueryKnowledgeInput, ManageKnowledgeInput)):
        if knowledge_store is None:
            lat = (time.perf_counter() - t0) * 1000.0
            return _hub_error_envelope(
                tool_name,
                platform=platform,
                code=ToolErrorCode.INTERNAL_ERROR,
                message="Local knowledge index is not configured in this context.",
                latency_ms=lat,
            )
        if isinstance(validated, QueryKnowledgeInput):
            matches_kb = await knowledge_store.query(
                validated.query,
                scope=validated.scope,
                top_k=validated.top_k,
            )
            data = {
                "query": sanitize_plain_text(validated.query, max_chars=240),
                "scope": validated.scope,
                "count": len(matches_kb),
                "matches": [
                    {
                        "relPath": m.rel_path,
                        "scope": m.scope,
                        "chunkIndex": m.chunk_index,
                        "score": round(m.score, 4),
                        "quarantinedSnippet": m.quarantined_snippet,
                    }
                    for m in matches_kb
                ],
            }
        else:
            if validated.action == "status":
                data = {"action": "status", **asdict(await knowledge_store.status())}
            elif validated.action == "reindex":
                await knowledge_store.ensure_default_documents_source()
                reidx = await knowledge_store.reindex_all()
                snap_kb = await knowledge_store.status()
                data = {
                    "action": "reindex",
                    "sourcesScanned": reidx.sources_scanned,
                    "filesSeen": reidx.files_seen,
                    "filesIndexed": reidx.files_indexed,
                    "filesSkippedUnchanged": reidx.files_skipped_unchanged,
                    "filesSkippedUnsafeOrError": reidx.files_skipped_unsafe_or_error,
                    "chunksWritten": reidx.chunks_written,
                    "filesPruned": reidx.files_pruned,
                    "status": asdict(snap_kb),
                }
            elif validated.action == "add_source":
                try:
                    added_src = await knowledge_store.add_source(
                        validated.scope,
                        validated.relative_subdir,
                    )
                    reidx_src = await knowledge_store.reindex_source(added_src.source_id)
                except PathSecurityError as exc:
                    lat = (time.perf_counter() - t0) * 1000.0
                    _append_audit(
                        audit_logger,
                        tool_name=tool_name,
                        args=arguments,
                        platform=platform,
                        actor=actor,
                        session_id=session_id,
                        outcome="VALIDATION_ERROR",
                        decision_kind="DENY_VALIDATION",
                        latency_ms=lat,
                    )
                    return _hub_error_envelope(
                        tool_name,
                        platform=platform,
                        code=ToolErrorCode.VALIDATION_ERROR,
                        message=str(exc),
                        latency_ms=lat,
                    )
                data = {
                    "action": "add_source",
                    "source": {
                        "sourceId": added_src.source_id,
                        "scope": added_src.scope,
                        "rootRelPath": added_src.root_rel_path,
                    },
                    "filesIndexed": reidx_src.files_indexed,
                    "chunksWritten": reidx_src.chunks_written,
                }
            elif validated.action == "remove_source":
                sources_list = await knowledge_store.list_sources()
                clean_sub = validated.relative_subdir.strip().strip("/\\").replace("\\", "/")
                target_src = next(
                    (
                        s
                        for s in sources_list
                        if s.scope == validated.scope and s.root_rel_path == clean_sub
                    ),
                    None,
                )
                removed = (
                    await knowledge_store.remove_source(target_src.source_id)
                    if target_src is not None
                    else False
                )
                data = {
                    "action": "remove_source",
                    "removed": removed,
                    "scope": validated.scope,
                    "relativeSubdir": clean_sub,
                }
            else:
                data = {}
    else:
        data = {}

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    _append_audit(
        audit_logger,
        tool_name=tool_name,
        args=arguments,
        platform=platform,
        actor=actor,
        session_id=session_id,
        outcome="EXECUTED_ALLOWED",
        decision_kind=effective_decision_kind,
        latency_ms=latency_ms,
        security_tier=effective_tier,
        nonce_id=effective_nonce_id,
    )
    return ToolResultEnvelope(
        ok=True,
        tool_name=tool_name,
        platform=platform,
        security_tier=effective_tier,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latency_ms=latency_ms,
        quarantined=True,
        data=data,
        error=None,
    )
