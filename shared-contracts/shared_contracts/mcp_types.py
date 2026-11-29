"""Universal MCP JSON-RPC 2.0, Streamable HTTP, and ToolResult envelope contracts."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import BeforeValidator, Field, field_validator, model_validator

from shared_contracts.security_types import (
    ConfirmationChallenge,
    StrictBaseModel,
    StrictOsPlatform,
    StrictSchedulingPolicy,
    StrictSecurityTier,
    strict_enum_validator,
)

DataT = TypeVar("DataT")


class ToolErrorCode(StrEnum):
    """Canonical error codes shared across all OMNI-VOICE OS spokes."""

    VALIDATION_ERROR = "VALIDATION_ERROR"
    PERMISSION_REQUIRED = "PERMISSION_REQUIRED"
    PRIVACY_REDACTED = "PRIVACY_REDACTED"
    POLICY_TIER_2_REQUIRED = "POLICY_TIER_2_REQUIRED"
    POLICY_TIER_3_BLOCKED = "POLICY_TIER_3_BLOCKED"
    NONCE_INVALID_OR_EXPIRED = "NONCE_INVALID_OR_EXPIRED"
    TARGET_NOT_FOUND = "TARGET_NOT_FOUND"
    TIMEOUT = "TIMEOUT"
    UNSUPPORTED_ON_PLATFORM = "UNSUPPORTED_ON_PLATFORM"
    INTERNAL_ERROR = "INTERNAL_ERROR"


StrictToolErrorCode = Annotated[
    ToolErrorCode, BeforeValidator(strict_enum_validator(ToolErrorCode))
]


class JsonRpcRequest(StrictBaseModel):
    """JSON-RPC 2.0 request envelope for MCP stdio and Streamable HTTP transports."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    method: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)


class JsonRpcError(StrictBaseModel):
    """JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: dict[str, Any] | None = None


class JsonRpcResponse(StrictBaseModel):
    """JSON-RPC 2.0 response enforcing exclusive result OR error (oneOf)."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    result: dict[str, Any] | None = None
    error: JsonRpcError | None = None

    @model_validator(mode="after")
    def _enforce_one_of_result_or_error(self) -> JsonRpcResponse:
        has_result = self.result is not None
        has_error = self.error is not None
        if has_result == has_error:
            raise ValueError("JsonRpcResponse must contain exactly one of 'result' or 'error'")
        return self


class ToolError(StrictBaseModel):
    """Structured diagnostic error returned inside ToolResult."""

    code: StrictToolErrorCode
    message: str = Field(max_length=1000)
    retryable: bool
    remediation_hint: str | None = Field(alias="remediationHint", default=None, max_length=512)


class ToolResult(StrictBaseModel, Generic[DataT]):
    """Canonical universal response envelope for every OMNI-VOICE tool execution."""

    ok: bool
    tool_name: str = Field(alias="toolName")
    platform: StrictOsPlatform
    security_tier: StrictSecurityTier = Field(alias="securityTier")
    scheduling: StrictSchedulingPolicy
    latency_ms: float = Field(alias="latencyMs", ge=0.0)
    quarantined: bool
    data: DataT | None = None
    error: ToolError | None = None
    confirmation_challenge: ConfirmationChallenge | None = Field(
        alias="confirmationChallenge",
        default=None,
    )

    @model_validator(mode="after")
    def _enforce_ok_error_consistency(self) -> ToolResult[DataT]:
        if self.ok and self.error is not None:
            raise ValueError("ToolResult with ok=True must not include an error object")
        if not self.ok and self.error is None:
            raise ValueError("ToolResult with ok=False must include a structured ToolError")
        return self


ToolResultEnvelope = ToolResult[dict[str, Any]]


class McpStreamableHttpHeaders(StrictBaseModel):
    """Required HTTP headers for MCP Streamable HTTP (/mcp) cross-device calls."""

    authorization: str = Field(alias="Authorization", pattern=r"^Bearer .+")
    content_type: str = Field(
        alias="Content-Type",
        default="application/json",
    )
    accept: str = Field(
        alias="Accept",
        default="application/json, text/event-stream",
    )
    mcp_protocol_version: Literal["2025-03-26"] = Field(
        alias="MCP-Protocol-Version",
        default="2025-03-26",
    )
    mcp_session_id: str | None = Field(
        alias="Mcp-Session-Id",
        default=None,
        min_length=8,
        max_length=128,
    )

    @field_validator("content_type")
    @classmethod
    def _validate_content_type(cls, value: str) -> str:
        media = value.split(";", 1)[0].strip().lower()
        if media != "application/json":
            raise ValueError("Content-Type media type must be application/json")
        return value

    @field_validator("accept")
    @classmethod
    def _validate_accept(cls, value: str) -> str:
        tokens = {
            part.split(";", 1)[0].strip().lower() for part in value.split(",") if part.strip()
        }
        if "application/json" not in tokens:
            raise ValueError("Accept header must include application/json")
        unsupported = tokens - {"application/json", "text/event-stream"}
        if unsupported:
            raise ValueError(f"Unsupported Accept media types: {sorted(unsupported)}")
        return value
