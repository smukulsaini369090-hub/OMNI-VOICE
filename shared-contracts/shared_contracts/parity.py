"""Schema export, Gemini Live declaration compiler, and SCHEMAS.json parity checker."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from shared_contracts.mcp_types import (
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    McpStreamableHttpHeaders,
    ToolError,
    ToolResultEnvelope,
)
from shared_contracts.security_types import (
    ALLOWED_LIVE_MODELS,
    BANNED_LIVE_MODELS,
    ConfirmationChallenge,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
)
from shared_contracts.tool_schemas import TOOL_REGISTRY, ToolSpec

CONTRACT_VERSION = "1.0.0"
MCP_PROTOCOL_VERSION = "2025-03-26"


def inline_schema_defs(schema: dict[str, Any]) -> dict[str, Any]:
    """Recursively inline Pydantic $defs/$ref nodes, preserving sibling metadata like defaults."""
    defs = schema.get("$defs", {})

    def _resolve(node: Any, seen: frozenset[str] = frozenset()) -> Any:
        if isinstance(node, dict):
            if "$ref" in node:
                ref_name = str(node["$ref"]).rsplit("/", 1)[-1]
                siblings = {
                    k: _resolve(v, seen) for k, v in node.items() if k not in {"$ref", "$defs"}
                }
                if ref_name in defs and ref_name not in seen:
                    target = _resolve(dict(defs[ref_name]), seen | {ref_name})
                    if isinstance(target, dict):
                        return {**target, **siblings}
                    return target
                return siblings
            return {k: _resolve(v, seen) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [_resolve(item, seen) for item in node]
        return node

    resolved = _resolve(schema)
    if isinstance(resolved, dict):
        resolved.pop("$defs", None)
        return resolved
    return {}


_dereference_schema = inline_schema_defs


def _spec_to_json_dict(spec: ToolSpec) -> dict[str, Any]:
    input_schema = _dereference_schema(spec.input_model.model_json_schema(by_alias=True))
    output_schema = _dereference_schema(spec.output_model.model_json_schema(by_alias=True))
    entry: dict[str, Any] = {
        "name": spec.name,
        "description": spec.description,
        "securityTier": spec.security_tier.value,
        "nonBlocking": spec.non_blocking,
        "defaultScheduling": spec.default_scheduling.value,
        "timeoutMs": spec.timeout_ms,
        "idempotent": spec.idempotent,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
    }
    if spec.conditional_tier_rules is not None:
        entry["conditionalTierRules"] = spec.conditional_tier_rules
    return entry


def export_json_schemas() -> dict[str, Any]:
    """Export canonical JSON contracts matching SCHEMAS.json layout."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "OMNI-VOICE Universal MCP Tool & Protocol Contracts",
        "version": CONTRACT_VERSION,
        "mcpProtocolVersion": MCP_PROTOCOL_VERSION,
        "transports": {
            "local": {
                "type": "stdio",
                "framing": "newline-delimited-json-rpc-2.0",
                "stderrForLogs": True,
            },
            "remote": {
                "type": "streamable_http",
                "endpoint": "/mcp",
                "requiredHeaders": [
                    "Content-Type",
                    "Accept",
                    "Authorization",
                    "MCP-Protocol-Version",
                ],
                "sessionHeader": "Mcp-Session-Id",
                "tlsMinVersion": "1.3",
                "legacySseBanned": True,
            },
        },
        "geminiLiveIntegration": {
            "defaultFunctionBehavior": "NON_BLOCKING",
            "schedulingPolicies": [p.value for p in SchedulingPolicy],
            "allowedModels": list(ALLOWED_LIVE_MODELS),
            "bannedModels": list(BANNED_LIVE_MODELS),
        },
        "$defs": {
            "SecurityTier": {"type": "string", "enum": [t.value for t in SecurityTier]},
            "SchedulingPolicy": {"type": "string", "enum": [p.value for p in SchedulingPolicy]},
            "OsPlatform": {"type": "string", "enum": [p.value for p in OsPlatform]},
            "JsonRpcRequest": JsonRpcRequest.model_json_schema(by_alias=True),
            "JsonRpcError": JsonRpcError.model_json_schema(by_alias=True),
            "JsonRpcResponse": JsonRpcResponse.model_json_schema(by_alias=True),
            "ToolError": ToolError.model_json_schema(by_alias=True),
            "ConfirmationChallenge": ConfirmationChallenge.model_json_schema(by_alias=True),
            "ToolResultEnvelope": ToolResultEnvelope.model_json_schema(by_alias=True),
            "McpStreamableHttpHeaders": McpStreamableHttpHeaders.model_json_schema(by_alias=True),
        },
        "tools": [_spec_to_json_dict(spec) for spec in TOOL_REGISTRY.values()],
    }


def resolve_target_platform_and_clean_args(
    args: Mapping[str, Any] | None,
    *,
    default_platform: OsPlatform,
    explicit_platform: OsPlatform | None = None,
) -> tuple[OsPlatform, dict[str, Any]]:
    """Extract optional Hub-level targetPlatform routing hint and strip it from spoke args."""
    clean_args = dict(args) if args is not None else {}
    raw_camel = clean_args.pop("targetPlatform", None)
    raw_snake = clean_args.pop("target_platform", None)
    raw_val = raw_camel if raw_camel is not None else raw_snake

    fallback = explicit_platform if explicit_platform is not None else default_platform
    if raw_val is None:
        return fallback, clean_args
    if not isinstance(raw_val, str):
        raise ValueError(f"Unsupported targetPlatform: {raw_val!r}")
    normalized = raw_val.strip().lower()
    if not normalized or normalized == "host":
        return fallback, clean_args
    try:
        return OsPlatform(normalized), clean_args
    except ValueError as exc:
        raise ValueError(f"Unsupported targetPlatform: {raw_val!r}") from exc


def compile_live_function_declarations(
    *,
    include_target_platform: bool = False,
) -> list[dict[str, Any]]:
    """Compile Gemini Live NON_BLOCKING function declaration payloads for all 21 tools."""
    declarations: list[dict[str, Any]] = []
    for spec in TOOL_REGISTRY.values():
        params = _dereference_schema(spec.input_model.model_json_schema(by_alias=True))
        if include_target_platform:
            props = dict(params.get("properties") or {})
            props["targetPlatform"] = {
                "type": "string",
                "enum": ["host", "windows", "android", "macos", "linux"],
                "description": (
                    "Optional target OS device ('android' for paired phone actions such as "
                    "flashlight or mobile notifications; omit or 'host' for the current computer)."
                ),
            }
            params["properties"] = props
        declarations.append(
            {
                "name": spec.name,
                "description": spec.description,
                "behavior": "NON_BLOCKING" if spec.non_blocking else "BLOCKING",
                "parameters": params,
            }
        )
    return declarations


def load_canonical_schemas_json(schemas_path: Path | None = None) -> dict[str, Any]:
    """Load SCHEMAS.json from repository root or explicit path."""
    target = schemas_path or (Path(__file__).resolve().parents[2] / "SCHEMAS.json")
    loaded: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
    return loaded


_CONSTRAINT_KEYS: tuple[str, ...] = (
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "enum",
    "const",
)


def _compare_schema_node(
    c_node: Any,
    e_node: Any,
    path: str,
    errors: list[str],
) -> None:
    if not isinstance(c_node, dict) or not isinstance(e_node, dict):
        return

    for key in _CONSTRAINT_KEYS:
        if key in c_node:
            # Handle integer|null enums exported via anyOf vs direct property
            e_val = e_node.get(key)
            if e_val is None and "anyOf" in e_node:
                for branch in e_node["anyOf"]:
                    if isinstance(branch, dict) and key in branch:
                        e_val = branch[key]
                        break
            if key == "enum":
                c_vals = [v for v in c_node[key] if v is not None]
                if e_val != c_vals and e_val != c_node[key]:
                    errors.append(f"{path}.{key} mismatch: {c_node[key]} != {e_val}")
            elif e_val != c_node[key]:
                errors.append(f"{path}.{key} mismatch: {c_node[key]} != {e_val}")

    if "items" in c_node:
        e_items = e_node.get("items")
        if e_items is None and "anyOf" in e_node:
            for branch in e_node["anyOf"]:
                if isinstance(branch, dict) and "items" in branch:
                    e_items = branch["items"]
                    break
        if isinstance(c_node["items"], dict) and isinstance(e_items, dict):
            _compare_schema_node(c_node["items"], e_items, f"{path}.items", errors)
        elif c_node["items"] != e_items:
            errors.append(f"{path}.items mismatch: {c_node['items']} != {e_items}")


def verify_registry_against_canonical_json(schemas_path: Path | None = None) -> list[str]:
    """Return a list of schema parity errors against SCHEMAS.json (empty list means exact match)."""
    canonical = load_canonical_schemas_json(schemas_path)
    errors: list[str] = []

    if canonical.get("version") != CONTRACT_VERSION:
        errors.append(f"Version mismatch: {canonical.get('version')} != {CONTRACT_VERSION}")
    if canonical.get("mcpProtocolVersion") != MCP_PROTOCOL_VERSION:
        errors.append(
            "MCP protocol mismatch: "
            f"{canonical.get('mcpProtocolVersion')} != {MCP_PROTOCOL_VERSION}"
        )

    live_cfg = canonical.get("geminiLiveIntegration", {})
    if live_cfg.get("allowedModels") != list(ALLOWED_LIVE_MODELS):
        errors.append("Allowed Live models mismatch canonical SCHEMAS.json")
    if live_cfg.get("bannedModels") != list(BANNED_LIVE_MODELS):
        errors.append("Banned Live models mismatch canonical SCHEMAS.json")

    canonical_tools = {tool["name"]: tool for tool in canonical.get("tools", [])}
    if set(canonical_tools.keys()) != set(TOOL_REGISTRY.keys()):
        errors.append(
            f"Tool key set mismatch: {sorted(canonical_tools)} vs {sorted(TOOL_REGISTRY)}"
        )
        return errors

    for name, c_tool in canonical_tools.items():
        spec = TOOL_REGISTRY[name]
        exported = _spec_to_json_dict(spec)
        for field in (
            "securityTier",
            "nonBlocking",
            "defaultScheduling",
            "timeoutMs",
            "idempotent",
        ):
            if c_tool.get(field) != exported.get(field):
                errors.append(f"{name}.{field}: {c_tool.get(field)} != {exported.get(field)}")

        for io_key in ("inputSchema", "outputSchema"):
            c_io = c_tool[io_key]
            e_io = exported[io_key]
            if (
                c_io.get("additionalProperties") is not False
                or e_io.get("additionalProperties") is not False
            ):
                errors.append(f"{name}.{io_key} must set additionalProperties=false")
            c_req = set(c_io.get("required", []))
            e_req = set(e_io.get("required", []))
            if c_req != e_req:
                errors.append(f"{name}.{io_key}.required mismatch: {c_req} vs {e_req}")
            c_props_dict = c_io.get("properties", {})
            e_props_dict = e_io.get("properties", {})
            c_props = set(c_props_dict.keys())
            e_props = set(e_props_dict.keys())
            if c_props != e_props:
                errors.append(f"{name}.{io_key}.properties mismatch: {c_props} vs {e_props}")
            for prop_name in sorted(c_props & e_props):
                _compare_schema_node(
                    c_props_dict[prop_name],
                    e_props_dict[prop_name],
                    f"{name}.{io_key}.properties.{prop_name}",
                    errors,
                )

    return errors
