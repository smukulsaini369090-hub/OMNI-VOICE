"""Unit tests for canonical OMNI-VOICE shared contracts and SCHEMAS.json parity."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from shared_contracts import (
    ALLOWED_LIVE_MODELS,
    BANNED_LIVE_MODELS,
    TOOL_REGISTRY,
    AppLaunchInput,
    ConfirmationChallenge,
    JsonRpcRequest,
    JsonRpcResponse,
    McpStreamableHttpHeaders,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResult,
    compile_live_function_declarations,
    export_json_schemas,
    verify_registry_against_canonical_json,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_PATH = REPO_ROOT / "SCHEMAS.json"


def test_registry_matches_canonical_schemas_json() -> None:
    raw_schemas: dict[str, Any] = json.loads(SCHEMAS_PATH.read_text(encoding="utf-8"))
    expected_names = {tool["name"] for tool in raw_schemas["tools"]}
    assert set(TOOL_REGISTRY.keys()) == expected_names
    assert len(TOOL_REGISTRY) == 20
    discrepancies = verify_registry_against_canonical_json(SCHEMAS_PATH)
    assert discrepancies == []


def test_strict_extra_forbid_and_type_rejection() -> None:
    with pytest.raises(ValidationError):
        AppLaunchInput.model_validate({"appIdentifier": "notepad", "unexpectedKey": 123})

    with pytest.raises(ValidationError):
        AppLaunchInput.model_validate({"appIdentifier": "notepad", "focusAfterLaunch": "yes"})


def test_streamable_http_headers_enforce_protocol_and_bearer() -> None:
    headers = McpStreamableHttpHeaders.model_validate(
        {
            "Authorization": "Bearer test-token-value",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
            "Mcp-Session-Id": "sess_12345678",
        }
    )
    assert headers.mcp_protocol_version == "2025-03-26"

    with pytest.raises(ValidationError):
        McpStreamableHttpHeaders.model_validate(
            {
                "Authorization": "Basic abc",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "MCP-Protocol-Version": "2024-11-05",
            }
        )


def test_json_rpc_one_of_result_or_error_and_envelope() -> None:
    req = JsonRpcRequest.model_validate(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "system.media", "arguments": {"command": "pause"}},
        }
    )
    assert req.method == "tools/call"

    with pytest.raises(ValidationError):
        JsonRpcResponse.model_validate(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {},
                "error": {"code": -1, "message": "x"},
            }
        )

    challenge = ConfirmationChallenge(
        nonce="n_1234567890abcdef",
        action_digest="a" * 64,
        tool_name="system.power",
        summary="Shut down PC?",
        expires_at_epoch_ms=1_900_000_000_000,
        ttl_seconds=15,
    )
    envelope = ToolResult[dict[str, Any]](
        ok=False,
        tool_name="system.power",
        platform=OsPlatform.WINDOWS,
        security_tier=SecurityTier.TIER_2,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latency_ms=1.25,
        quarantined=False,
        error=ToolError(
            code=ToolErrorCode.POLICY_TIER_2_REQUIRED,
            message="Confirmation needed",
            retryable=True,
            remediation_hint="Speak confirmation within 15s",
        ),
        confirmation_challenge=challenge,
    )
    dumped = envelope.model_dump(by_alias=True)
    assert dumped["securityTier"] == "TIER_2"
    assert dumped["confirmationChallenge"]["ttlSeconds"] == 15


def test_live_function_declarations_and_exported_schemas() -> None:
    declarations = compile_live_function_declarations()
    assert len(declarations) == 20
    for decl in declarations:
        assert decl["behavior"] == "NON_BLOCKING"
        assert "parameters" in decl
        assert decl["parameters"]["additionalProperties"] is False

    exported = export_json_schemas()
    assert exported["version"] == "1.0.0"
    assert exported["mcpProtocolVersion"] == "2025-03-26"
    assert exported["geminiLiveIntegration"]["allowedModels"] == list(ALLOWED_LIVE_MODELS)
    for banned in BANNED_LIVE_MODELS:
        assert banned not in exported["geminiLiveIntegration"]["allowedModels"]
    assert "transports" in exported


def test_schema_item_constraints_and_tool_result_and_headers_parity(tmp_path: Path) -> None:
    from shared_contracts import UiClickInput

    # MED-01: element-level constraints matching SCHEMAS.json
    with pytest.raises(ValidationError):
        UiClickInput.model_validate({"coordinates": [-1, 50]})

    with pytest.raises(ValidationError):
        AppLaunchInput.model_validate({"appIdentifier": "notepad", "launchArgs": ["x" * 257]})

    # MED-03: ToolResult enforces ok vs error mutual consistency
    with pytest.raises(ValidationError):
        ToolResult[dict[str, Any]](
            ok=False,
            tool_name="system.media",
            platform=OsPlatform.WINDOWS,
            security_tier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=1.0,
            quarantined=False,
            error=None,
        )

    with pytest.raises(ValidationError):
        ToolResult[dict[str, Any]](
            ok=True,
            tool_name="system.media",
            platform=OsPlatform.WINDOWS,
            security_tier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latency_ms=1.0,
            quarantined=False,
            error=ToolError(
                code=ToolErrorCode.INTERNAL_ERROR,
                message="Should not coexist with ok=True",
                retryable=False,
            ),
        )

    # MED-05: charset and reversed Accept orderings accepted
    hdr = McpStreamableHttpHeaders.model_validate(
        {
            "Authorization": "Bearer test-token-value",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "text/event-stream, application/json",
            "MCP-Protocol-Version": "2025-03-26",
        }
    )
    assert "application/json" in hdr.content_type

    # MED-02: parity validator detects constraint drift in SCHEMAS.json
    raw = json.loads(SCHEMAS_PATH.read_text(encoding="utf-8"))
    for tool in raw["tools"]:
        if tool["name"] == "ui.click":
            tool["inputSchema"]["properties"]["coordinates"]["items"]["minimum"] = 5
    mutated = tmp_path / "mutated_SCHEMAS.json"
    mutated.write_text(json.dumps(raw), encoding="utf-8")
    drifted = verify_registry_against_canonical_json(mutated)
    assert any("ui.click" in msg and "minimum" in msg for msg in drifted)

