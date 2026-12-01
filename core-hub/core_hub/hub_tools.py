"""Hub-built-in Tier-1 SQLite memory tools (memory.remember & memory.recall).

Kept separate from the 21 universal OS MCP tools in TOOL_REGISTRY so OS spokes
(Windows/macOS/Linux/Android) preserve 100% schema parity while Core Hub exposes
persistent conversational memory seamlessly to Gemini Live and local Ollama.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from google.genai import types
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from security_policy import quarantine_untrusted_text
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

from core_hub.memory_store import AsyncSQLiteMemoryStore, UserMemoryRecord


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


@dataclass(frozen=True, slots=True)
class HubToolSpec:
    """Specification for a Core Hub built-in Tier-1 tool."""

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


async def execute_hub_tool(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    platform: OsPlatform,
    memory_store: AsyncSQLiteMemoryStore | None,
    audit_logger: HashChainedAuditLogger | None = None,
    actor: str = "system",
    session_id: str = "default",
) -> ToolResultEnvelope:
    """Validate, audit, and execute a Hub-built-in memory tool cleanly."""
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
