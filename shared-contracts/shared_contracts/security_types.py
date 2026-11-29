"""Canonical security, policy, privacy, and audit contracts for OMNI-VOICE."""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from typing import Annotated, Any, TypeVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

E = TypeVar("E", bound=StrEnum)

ALLOWED_LIVE_MODELS: tuple[str, ...] = (
    "gemini-3.8-live",
    "gemini-3.8-live-extended-thinking",
)

BANNED_LIVE_MODELS: tuple[str, ...] = (
    "gemini-2.0-flash-live-001",
    "gemini-2.0-flash-live-preview-04-09",
    "gemini-2.5-flash-native-audio-preview",
    "gemini-2.5-flash-native-audio-preview-09-2025",
    "gemini-3.1-flash-live-preview",
)


def strict_enum_validator(enum_cls: type[E]) -> Callable[[Any], E]:
    """Return a strict Pydantic BeforeValidator accepting Enum instances or exact strings."""

    def _validate(value: Any) -> E:
        if isinstance(value, enum_cls):
            return value
        if isinstance(value, str):
            return enum_cls(value)
        raise TypeError(f"Expected {enum_cls.__name__} or str, got {type(value).__name__}")

    return _validate


class StrictBaseModel(BaseModel):
    """Strict Pydantic v2 base contract rejecting extra keys and implicit coercions."""

    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        populate_by_name=True,
    )


class SecurityTier(StrEnum):
    """Deterministic three-tier security classification."""

    TIER_1 = "TIER_1"
    TIER_2 = "TIER_2"
    TIER_3 = "TIER_3"


class SchedulingPolicy(StrEnum):
    """Gemini Live non-blocking FunctionResponse scheduling modes."""

    INTERRUPT = "INTERRUPT"
    WHEN_IDLE = "WHEN_IDLE"
    SILENT = "SILENT"


class OsPlatform(StrEnum):
    """Supported execution spoke operating systems."""

    WINDOWS = "windows"
    ANDROID = "android"
    MACOS = "macos"
    LINUX = "linux"


class ConfirmationOrigin(StrEnum):
    """Origin classification for Tier-2 cryptographic confirmation checks."""

    USER_MIC = "USER_MIC"
    ANDROID_MIC = "ANDROID_MIC"
    UNTRUSTED_TEXT = "UNTRUSTED_TEXT"
    SYSTEM = "SYSTEM"


class PolicyDecisionKind(StrEnum):
    """Outcome of synchronous PolicyEngine pre-execution evaluation."""

    ALLOW = "ALLOW"
    REQUIRE_NONCE = "REQUIRE_NONCE"
    DENY_TIER_3 = "DENY_TIER_3"
    DENY_PRIVACY = "DENY_PRIVACY"
    DENY_VALIDATION = "DENY_VALIDATION"


StrictSecurityTier = Annotated[SecurityTier, BeforeValidator(strict_enum_validator(SecurityTier))]
StrictSchedulingPolicy = Annotated[
    SchedulingPolicy, BeforeValidator(strict_enum_validator(SchedulingPolicy))
]
StrictOsPlatform = Annotated[OsPlatform, BeforeValidator(strict_enum_validator(OsPlatform))]
StrictConfirmationOrigin = Annotated[
    ConfirmationOrigin, BeforeValidator(strict_enum_validator(ConfirmationOrigin))
]
StrictPolicyDecisionKind = Annotated[
    PolicyDecisionKind, BeforeValidator(strict_enum_validator(PolicyDecisionKind))
]


class ConfirmationChallenge(StrictBaseModel):
    """Single-use, 15s-TTL, digest-bound Tier-2 voice confirmation challenge."""

    nonce: str = Field(min_length=16, max_length=128)
    action_digest: str = Field(alias="actionDigest", pattern=r"^[a-f0-9]{64}$")
    tool_name: str = Field(alias="toolName")
    summary: str = Field(max_length=512)
    expires_at_epoch_ms: int = Field(alias="expiresAtEpochMs", ge=0)
    ttl_seconds: int = Field(alias="ttlSeconds", default=15, ge=15, le=15)


class PrivacyDecision(StrictBaseModel):
    """Result of evaluating foreground window/process against fail-closed privacy rules."""

    allowed: bool
    reason: str
    matched_rule: str | None = Field(alias="matchedRule", default=None)


class PolicyEvaluationRequest(StrictBaseModel):
    """Inputs required by PolicyEngine before invoking any MCP tool."""

    tool_name: str = Field(alias="toolName", min_length=1, max_length=128)
    args: dict[str, Any]
    platform: StrictOsPlatform
    session_id: str = Field(alias="sessionId", min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=64)
    confirmation_nonce: str | None = Field(alias="confirmationNonce", default=None)
    confirmation_origin: StrictConfirmationOrigin = Field(
        alias="confirmationOrigin",
        default=ConfirmationOrigin.SYSTEM,
    )
    foreground_process: str | None = Field(alias="foregroundProcess", default=None)
    foreground_window_title: str | None = Field(alias="foregroundWindowTitle", default=None)
    resolved_target_label: str | None = Field(alias="resolvedTargetLabel", default=None)
    target_app_allowlisted: bool = Field(alias="targetAppAllowlisted", default=False)
    target_may_have_unsaved_state: bool = Field(
        alias="targetMayHaveUnsavedState", default=False
    )


class PolicyDecision(StrictBaseModel):
    """Deterministic authorization decision returned by PolicyEngine."""

    kind: StrictPolicyDecisionKind
    tier: StrictSecurityTier
    allowed: bool
    reason: str
    challenge: ConfirmationChallenge | None = None
    error_code: str | None = Field(alias="errorCode", default=None)


class AuditRecordInput(StrictBaseModel):
    """Payload written to the tamper-evident SHA-256 hash-chained audit ledger."""

    session_id: str = Field(alias="sessionId")
    actor: str
    platform: StrictOsPlatform
    tool_name: str = Field(alias="toolName")
    args_hash: str = Field(alias="argsHash", pattern=r"^[a-f0-9]{64}$")
    security_tier: StrictSecurityTier = Field(alias="securityTier")
    decision: str
    nonce_id: str | None = Field(alias="nonceId", default=None)
    outcome: str
    latency_ms: float = Field(alias="latencyMs", ge=0.0)


class AuditRecord(AuditRecordInput):
    """Persisted audit log line with sequence number and cryptographic hash chain."""

    seq: int = Field(ge=1)
    timestamp_utc: str = Field(alias="timestampUtc")
    prev_hash: str = Field(alias="prevHash", pattern=r"^[a-f0-9]{64}$")
    entry_hash: str = Field(alias="entryHash", pattern=r"^[a-f0-9]{64}$")
