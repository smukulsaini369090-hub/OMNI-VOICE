"""Hub-built-in Tier-1 SQLite memory and multi-step voice routine tools.

Kept separate from the 21 universal OS MCP tools in TOOL_REGISTRY so OS spokes
(Windows/macOS/Linux/Android) preserve 100% schema parity while Core Hub exposes
persistent conversational memory and saved multi-step voice routines cleanly
to Gemini Live and local Ollama.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from google.genai import types
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from security_policy import PolicyEngine, quarantine_untrusted_text, sanitize_plain_text
from security_policy.audit_log import HashChainedAuditLogger
from shared_contracts import (
    AuditRecordInput,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
    inline_schema_defs,
)

from core_hub.memory_store import AsyncSQLiteMemoryStore, UserMemoryRecord, VoiceRoutineRecord
from core_hub.routines import (
    match_routine,
    serialize_routine_record,
    validate_routine_steps,
)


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
}

HUB_TOOL_NAMES: frozenset[str] = frozenset(HUB_TOOL_SPECS.keys())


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
            security_tier=SecurityTier.TIER_1,
            decision=decision_kind,
            nonce_id=None,
            outcome=outcome,
            latency_ms=round(max(0.0, latency_ms), 3),
        )
    )


RoutineRunnerFn = Callable[[VoiceRoutineRecord], Awaitable[ToolResultEnvelope]]
SpokesProviderFn = Callable[[], Sequence[Mapping[str, Any]]]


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
) -> ToolResultEnvelope:
    """Validate, audit, and execute a Hub-built-in memory or voice routine tool cleanly."""
    t0 = time.perf_counter()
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

    try:
        validated = spec.input_model.model_validate(arguments)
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
        )
        return ToolResultEnvelope(
            ok=False,
            tool_name=tool_name,
            platform=platform,
            security_tier=SecurityTier.TIER_1,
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
        data=data,
        error=None,
    )
