"""Deterministic 3-tier security policy engine evaluated synchronously before MCP calls."""

from __future__ import annotations

import re
import time
from typing import Any

import structlog
from pydantic import ValidationError
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.security_types import (
    AuditRecordInput,
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecision,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SecurityTier,
)
from shared_contracts.tool_schemas import (
    TOOL_REGISTRY,
    AllowedShellCommandId,
    AppFocusAction,
    AppFocusInput,
    AppLaunchInput,
    ClipboardAction,
    ClipboardManageInput,
    FileScope,
    PowerAction,
    SystemPowerInput,
    UiClickInput,
)

from security_policy.audit_log import HashChainedAuditLogger
from security_policy.nonce_manager import NonceManager, canonical_action_digest
from security_policy.path_guard import PathGuard, PathSecurityError
from security_policy.privacy_filter import PrivacyFilter

_LOGGER = structlog.get_logger(__name__)

_DESTRUCTIVE_OR_ESCALATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive_delete",
        re.compile(
            r"(?i)(?:\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|(?:-r|-f|--recursive|--force)(?:\s+(?:-r|-f|--recursive|--force))+)\b"
            r"|\b(?:del|rd|rmdir)\s+/[sqf]\b"
            r"|\bremove-item\b.*\s-recurse\b"
            r"|\bshutil\.rmtree\b)"
        ),
    ),
    (
        "registry_or_boot_modification",
        re.compile(
            r"(?i)(?:\breg(?:\.exe)?\s+(?:add|delete|import|export|save)\b"
            r"|\b(?:regedit|bcdedit|bootcfg|efibootmgr)(?:\.exe)?\b"
            r"|(?:hklm|hkey_local_machine)(?:[\\/]|::)"
            r"|hkcu[\\/]software[\\/]microsoft[\\/]windows[\\/]currentversion[\\/]run)"
        ),
    ),
    (
        "encoded_or_arbitrary_shell",
        re.compile(
            r"(?i)(?:(?:^|\s)[-/]enc(?:odedcommand)?\b"
            r"|(?:^|\s)[-/]command\b"
            r"|\b(?:invoke-expression|iex)\b"
            r"|\b(?:cmd(?:\.exe)?\s+/[ck]|(?:bash|sh|zsh|python\d*|pwsh|powershell)(?:\.exe)?\s+-[cm])\b"
            r"|\b(?:eval|exec)\s*\("
            r"|shell\s*=\s*true)"
        ),
    ),
    (
        "credential_exfiltration",
        re.compile(
            r"(?i)(?:\b(?:credentialmanager|vaultcmd|sekurlsa|mimikatz|dpapi|libsecret)\b"
            r"|\bsecurity\s+find-generic-password\b"
            r"|(?:c:|%systemroot%)[\\/]windows[\\/]system32[\\/]config"
            r"|%systemroot%[\\/]system32[\\/]config"
            r"|/etc/shadow)"
        ),
    ),
    (
        "privilege_escalation",
        re.compile(
            r"(?i)(?:\b(?:sudo|doas|pkexec|runas(?:\.exe)?|gsudo)\b"
            r"|(?:^|\s)-verb\s+runas\b"
            r"|\b(?:chmod\s+\+s|setuid)\b)"
        ),
    ),
    (
        "firmware_modification",
        re.compile(r"(?i)\b(?:bios|uefi|firmware)\b.*\b(?:flash|edit|write|wipe)\b"),
    ),
)

_SHELL_METACHAR_RE = re.compile(r"(?:[;&|`$><\r\n\x00]|\$\()")
_ALLOWED_SHELL_IDS: frozenset[str] = frozenset(item.value for item in AllowedShellCommandId)
_SHELL_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"commandId", "command_id", "confirmationNonce", "confirmation_nonce"}
)

ALLOWLISTED_APP_STEMS: frozenset[str] = frozenset(
    {
        "notepad",
        "calculator",
        "calc",
        "paint",
        "mspaint",
        "explorer",
        "cmd",
        "powershell",
        "pwsh",
        "terminal",
        "wt",
        "vscode",
        "code",
        "chrome",
        "edge",
        "msedge",
        "firefox",
        "firefox-esr",
        "chromium",
        "google-chrome",
        "spotify",
        "slack",
        "teams",
        "ms-teams",
        "python",
        "textedit",
        "safari",
        "notes",
        "finder",
        "nautilus",
        "gedit",
        "gnome-text-editor",
        "gnome-calculator",
        "thunderbird",
    }
)

UNSAVED_STATE_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "code",
        "vscode",
        "vs code",
        "notepad",
        "notepad++",
        "winword",
        "word",
        "excel",
        "powerpnt",
        "powerpoint",
        "chrome",
        "msedge",
        "edge",
        "firefox",
        "pycharm",
        "pycharm64",
        "devenv",
        "sublime_text",
        "obsidian",
        "notion",
        "libreoffice",
        "textedit",
        "notes",
    }
)

SHELL_INTERPRETER_STEMS: frozenset[str] = frozenset(
    {
        "powershell",
        "powershell_ise",
        "pwsh",
        "cmd",
        "python",
        "python3",
        "pythonw",
        "py",
        "bash",
        "sh",
        "zsh",
        "dash",
        "fish",
        "wscript",
        "cscript",
        "mshta",
        "node",
        "ruby",
        "perl",
    }
)

_INTERPRETER_EXEC_FLAG_RE = re.compile(
    r"(?i)^(?:[-/](?:c|cmd|command|e|en|ec|enc|encodedcommand|f|file|k|r|m|eval|script)|"
    r"--(?:eval|command|file|exec))"
)
_SCRIPT_EXT_RE = re.compile(r"(?i)\.(?:ps1|psm1|psd1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|py|pyc)$")

BLOCKED_LAUNCH_TARGETS: frozenset[str] = frozenset(
    {
        "runas",
        "sudo",
        "pkexec",
        "doas",
        "gsudo",
        "regedit",
        "reg",
        "bcdedit",
        "bootcfg",
        "efibootmgr",
        "vaultcmd",
        "credentialmanager",
        "lsass",
        "consent",
        "credentialuibroker",
        "mimikatz",
        "sekurlsa",
        "procdump",
        "seahorse",
        "keychain access",
        "wscript",
        "cscript",
        "mshta",
    }
)
_BLOCKED_LAUNCH_TARGETS = BLOCKED_LAUNCH_TARGETS

PROTECTED_SECURITY_PROCESSES_RE = re.compile(
    r"(?i)\b(?:defender|msmpeng|windefend|crowdstrike|sentinelone|carbonblack|"
    r"voiceforegroundservice|omni[-_]?voice|lsass|csrss|winlogon|securityhealthservice)\b"
)
_PROTECTED_SECURITY_PROCESSES_RE = PROTECTED_SECURITY_PROCESSES_RE

TIER_3_UI_CLICK_RE = re.compile(
    r"(?i)\b(?:upi\s+transfer|confirm\s+upi|send\s+money|wire\s+transfer|bank\s+transfer|"
    r"crypto\s+sign|sign\s+transaction|confirm\s+transfer|approve\s+uac|"
    r"user\s+account\s+control|run\s+as\s+administrator)\b"
)
_TIER_3_UI_CLICK_RE = TIER_3_UI_CLICK_RE

TIER_2_UI_CLICK_RE = re.compile(
    r"(?i)(?:\b(?:send|submit|pay|buy|checkout|delete|transfer|confirm|reply|post|uninstall|"
    r"overwrite|reset|format|erase|revoke|grant)\b|save[-\s]?overwrite|sign\s+out)"
)
_TIER_2_UI_CLICK_RE = TIER_2_UI_CLICK_RE

_SSRF_HOST_RE = re.compile(
    r"(?i)\b(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)

_DANGEROUS_UNKNOWN_TOOL_RE = re.compile(
    r"(?i)(?:^|\.)(?:exec|eval|raw_shell|shell_exec|bash|powershell|cmd|sudo|registry)$"
)


def _iter_strings(value: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(value, str):
        strings.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            strings.extend(_iter_strings(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            strings.extend(_iter_strings(item))
    return strings


def _extract_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    return None


def normalize_exec_stem(identifier: str) -> str:
    """Normalize executable name/path, stripping quotes, whitespace, dots, and suffix."""
    cleaned = identifier.strip().strip("\"'").rstrip(". \t").strip("\"'").lower()
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].rstrip(". \t")
    for suffix in (".exe", ".bat", ".cmd", ".com", ".ps1", ".vbs", ".mshta"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


_normalize_exec_stem = normalize_exec_stem


def target_may_have_unsaved_state(target_query: str) -> bool:
    """Return True if app.focus target query likely refers to an app with unsaved work."""
    norm = normalize_exec_stem(target_query)
    if norm in UNSAVED_STATE_PROCESS_STEMS:
        return True
    lowered = target_query.strip().lower()
    return any(stem in lowered for stem in UNSAVED_STATE_PROCESS_STEMS if len(stem) >= 4)


class PolicyEngine:
    """Evaluates every proposed MCP tool call against deterministic Tier 1/2/3 rules."""

    def __init__(
        self,
        *,
        nonce_manager: NonceManager | None = None,
        privacy_filter: PrivacyFilter | None = None,
        path_guard: PathGuard | None = None,
        audit_logger: HashChainedAuditLogger | None = None,
    ) -> None:
        self._nonce_manager = nonce_manager or NonceManager()
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._path_guard = path_guard or PathGuard()
        self._audit_logger = audit_logger

    @property
    def nonce_manager(self) -> NonceManager:
        """Return the configured NonceManager instance."""
        return self._nonce_manager

    @property
    def privacy_filter(self) -> PrivacyFilter:
        """Return the configured PrivacyFilter instance."""
        return self._privacy_filter

    @property
    def path_guard(self) -> PathGuard:
        """Return the configured PathGuard instance."""
        return self._path_guard

    @property
    def audit_logger(self) -> HashChainedAuditLogger | None:
        """Return the configured HashChainedAuditLogger instance, if any."""
        return self._audit_logger

    def _finalize(
        self,
        request: PolicyEvaluationRequest,
        decision: PolicyDecision,
        args_hash: str,
        start_perf: float,
        *,
        nonce_id: str | None = None,
        outcome: str,
    ) -> PolicyDecision:
        if self._audit_logger is not None:
            latency_ms = max(0.0, (time.perf_counter() - start_perf) * 1000.0)
            self._audit_logger.append(
                AuditRecordInput(
                    session_id=request.session_id,
                    actor=request.actor,
                    platform=request.platform,
                    tool_name=request.tool_name,
                    args_hash=args_hash,
                    security_tier=decision.tier,
                    decision=decision.kind.value,
                    nonce_id=nonce_id,
                    outcome=outcome,
                    latency_ms=round(latency_ms, 3),
                )
            )
        return decision

    def _check_tier_3_blocks(self, request: PolicyEvaluationRequest) -> str | None:
        for text in _iter_strings(request.args):
            for sig_name, pattern in _DESTRUCTIVE_OR_ESCALATION_PATTERNS:
                if pattern.search(text):
                    return f"Blocked Tier-3 destructive/escalation signature ({sig_name})"

        tool_name = request.tool_name
        args = request.args

        if tool_name == "shell.safe_run":
            unexpected_keys = set(args.keys()) - _SHELL_ALLOWED_KEYS
            if unexpected_keys:
                return f"Blocked Tier-3 arbitrary shell parameters: {sorted(unexpected_keys)}"
            raw_cmd = args.get("commandId", args.get("command_id"))
            cmd_str = raw_cmd.value if isinstance(raw_cmd, AllowedShellCommandId) else raw_cmd
            if not isinstance(cmd_str, str) or _SHELL_METACHAR_RE.search(cmd_str):
                return "Blocked Tier-3 shell metacharacters or non-string commandId"
            if cmd_str not in _ALLOWED_SHELL_IDS:
                return f"Blocked Tier-3 non-allowlisted shell commandId: {cmd_str!r}"

        elif tool_name == "app.launch":
            raw_ident = _extract_optional_str(args.get("appIdentifier", args.get("app_identifier")))
            stem = normalize_exec_stem(raw_ident) if raw_ident is not None else ""
            if raw_ident is not None:
                if (
                    "\x00" in raw_ident
                    or ".." in raw_ident
                    or raw_ident.startswith(("\\\\", "//"))
                    or _SHELL_METACHAR_RE.search(raw_ident)
                ):
                    return "Blocked Tier-3 unsafe appIdentifier path or shell metacharacters"
                if stem in _BLOCKED_LAUNCH_TARGETS:
                    return f"Blocked Tier-3 elevated or credential application: {raw_ident!r}"
            raw_launch_args = args.get("launchArgs", args.get("launch_args"))
            if isinstance(raw_launch_args, list):
                for arg_item in raw_launch_args:
                    if isinstance(arg_item, str):
                        if _SHELL_METACHAR_RE.search(arg_item):
                            return "Blocked Tier-3 shell metacharacters in launchArgs"
                        if stem in SHELL_INTERPRETER_STEMS and (
                            _INTERPRETER_EXEC_FLAG_RE.match(arg_item.strip())
                            or _SCRIPT_EXT_RE.search(arg_item.strip())
                        ):
                            return (
                                f"Blocked Tier-3 arbitrary execution argument {arg_item!r} "
                                f"for interpreter {stem!r}"
                            )

        elif tool_name == "app.focus":
            raw_action = args.get("action")
            action_str = (
                raw_action.value if isinstance(raw_action, AppFocusAction) else raw_action
            )
            raw_query = _extract_optional_str(args.get("targetQuery", args.get("target_query")))
            if (
                action_str == AppFocusAction.CLOSE.value
                and raw_query is not None
                and _PROTECTED_SECURITY_PROCESSES_RE.search(raw_query)
            ):
                return (
                    f"Blocked Tier-3 termination of protected security/voice service: {raw_query!r}"
                )

        elif tool_name == "system.power":
            raw_power = _extract_optional_str(args.get("action"))
            if raw_power is not None and re.search(
                r"(?i)\b(?:bios|uefi|bcd|firmware|kernel_panic)\b", raw_power
            ):
                return f"Blocked Tier-3 firmware/boot power action: {raw_power!r}"

        elif tool_name == "ui.click":
            if request.foreground_process or request.foreground_window_title:
                priv = self._privacy_filter.check_partial_metadata(
                    request.foreground_process,
                    request.foreground_window_title,
                )
                if not priv.allowed:
                    return f"Blocked Tier-3 ui.click inside sensitive window: {priv.reason}"
            for label_candidate in (
                request.resolved_target_label,
                _extract_optional_str(args.get("labelQuery", args.get("label_query"))),
            ):
                if label_candidate and _TIER_3_UI_CLICK_RE.search(label_candidate):
                    return (
                        "Blocked Tier-3 financial transfer, crypto signing, or UAC click target"
                    )

        elif tool_name == "file.search":
            raw_query = args.get("query")
            raw_scope = args.get("scope", FileScope.DOCUMENTS.value)
            if isinstance(raw_query, str) and raw_query.strip():
                try:
                    self._path_guard.resolve_in_scope(raw_scope, raw_query)
                except PathSecurityError as exc:
                    return f"Blocked Tier-3 unsafe file.search path/query: {exc}"

        elif tool_name == "news.briefing":
            if any(k in args for k in ("url", "feedUrl", "feed_url", "endpoint")):
                return "Blocked Tier-3 arbitrary URL injection in news.briefing"
            for text in _iter_strings(args):
                if _SSRF_HOST_RE.search(text):
                    return "Blocked Tier-3 SSRF host target in news.briefing"

        elif tool_name == "clipboard.manage" and any(
            k in args for k in ("url", "webhook", "endpoint", "destination")
        ):
            return "Blocked Tier-3 clipboard exfiltration target"

        if tool_name not in TOOL_REGISTRY and _DANGEROUS_UNKNOWN_TOOL_RE.search(tool_name):
            return f"Blocked Tier-3 forbidden execution tool: {tool_name!r}"

        return None

    def _classify_tier_2(
        self,
        request: PolicyEvaluationRequest,
        parsed_input: Any,
    ) -> tuple[bool, str]:
        tool_name = request.tool_name

        if tool_name == "app.launch" and isinstance(parsed_input, AppLaunchInput):
            explicitly_flagged = (
                "target_app_allowlisted" in request.model_fields_set
                and not request.target_app_allowlisted
            )
            stem = normalize_exec_stem(parsed_input.app_identifier)
            is_allowlisted = (
                stem in ALLOWLISTED_APP_STEMS
                if request.platform != OsPlatform.ANDROID
                else bool(request.target_app_allowlisted)
            )
            if explicitly_flagged or not is_allowlisted:
                return True, f"Launch non-allowlisted app '{parsed_input.app_identifier}'?"
            return False, ""

        if tool_name == "app.focus" and isinstance(parsed_input, AppFocusInput):
            if parsed_input.action == AppFocusAction.CLOSE and (
                request.target_may_have_unsaved_state
                or target_may_have_unsaved_state(parsed_input.target_query)
            ):
                return (
                    True,
                    f"Close '{parsed_input.target_query}' (may have unsaved work)?",
                )
            return False, ""

        if tool_name == "system.power" and isinstance(parsed_input, SystemPowerInput):
            if parsed_input.action in {PowerAction.RESTART, PowerAction.SHUTDOWN}:
                return True, f"Perform system power '{parsed_input.action.value}'?"
            return False, ""

        if tool_name == "ui.click" and isinstance(parsed_input, UiClickInput):
            target_parts = [
                part
                for part in (request.resolved_target_label, parsed_input.label_query)
                if part and part.strip()
            ]
            combined = " ".join(target_parts)
            if combined and _TIER_2_UI_CLICK_RE.search(combined):
                return True, f"Click sensitive UI action '{combined}'?"
            if parsed_input.coordinates is not None and not combined:
                return (
                    True,
                    f"Click screen coordinates {parsed_input.coordinates} without resolved label?",
                )
            return False, ""

        if tool_name == "clipboard.manage" and isinstance(parsed_input, ClipboardManageInput):
            if parsed_input.action in {ClipboardAction.WRITE, ClipboardAction.CLEAR}:
                return True, f"Modify clipboard ({parsed_input.action.value})?"
            return False, ""

        return False, ""

    def _resolve_supplied_nonce(self, request: PolicyEvaluationRequest) -> tuple[str | None, bool]:
        arg_nonce = _extract_optional_str(
            request.args.get("confirmationNonce", request.args.get("confirmation_nonce"))
        )
        req_nonce = request.confirmation_nonce
        if arg_nonce is not None and not arg_nonce.strip():
            arg_nonce = None
        if req_nonce is not None and not req_nonce.strip():
            req_nonce = None
        if req_nonce is not None and arg_nonce is not None and req_nonce != arg_nonce:
            return req_nonce, True
        if req_nonce is not None:
            return req_nonce, False
        return arg_nonce, False

    def evaluate(self, request: PolicyEvaluationRequest) -> PolicyDecision:
        """Synchronously evaluate Tier 1/2/3 policy, privacy filter, path guard, and nonces."""
        start_perf = time.perf_counter()
        args_hash = canonical_action_digest(request.tool_name, request.args)

        tier_3_reason = self._check_tier_3_blocks(request)
        if tier_3_reason is not None:
            _LOGGER.warning(
                "policy_tier3_blocked",
                tool_name=request.tool_name,
                session_id=request.session_id,
                reason=tier_3_reason,
            )
            decision = PolicyDecision(
                kind=PolicyDecisionKind.DENY_TIER_3,
                tier=SecurityTier.TIER_3,
                allowed=False,
                reason=tier_3_reason,
                challenge=None,
                error_code=ToolErrorCode.POLICY_TIER_3_BLOCKED.value,
            )
            return self._finalize(
                request, decision, args_hash, start_perf, outcome="TIER_3_BLOCKED"
            )

        spec = TOOL_REGISTRY.get(request.tool_name)
        if spec is None:
            decision = PolicyDecision(
                kind=PolicyDecisionKind.DENY_VALIDATION,
                tier=SecurityTier.TIER_3,
                allowed=False,
                reason=f"Unknown tool name: {request.tool_name!r}",
                challenge=None,
                error_code=ToolErrorCode.VALIDATION_ERROR.value,
            )
            return self._finalize(
                request, decision, args_hash, start_perf, outcome="UNKNOWN_TOOL_REJECTED"
            )

        if request.tool_name in {"screen.capture_safe", "ui.inspect", "ui.click"}:
            privacy = self._privacy_filter.check_window(
                request.foreground_process,
                request.foreground_window_title,
            )
            if not privacy.allowed:
                _LOGGER.info(
                    "policy_privacy_redacted",
                    tool_name=request.tool_name,
                    matched_rule=privacy.matched_rule,
                )
                decision = PolicyDecision(
                    kind=PolicyDecisionKind.DENY_PRIVACY,
                    tier=SecurityTier.TIER_3,
                    allowed=False,
                    reason=privacy.reason,
                    challenge=None,
                    error_code=ToolErrorCode.PRIVACY_REDACTED.value,
                )
                return self._finalize(
                    request, decision, args_hash, start_perf, outcome="PRIVACY_REDACTED"
                )

        try:
            parsed_input = spec.input_model.model_validate(request.args)
        except ValidationError as exc:
            decision = PolicyDecision(
                kind=PolicyDecisionKind.DENY_VALIDATION,
                tier=spec.security_tier,
                allowed=False,
                reason=f"Tool input validation error: {exc}",
                challenge=None,
                error_code=ToolErrorCode.VALIDATION_ERROR.value,
            )
            return self._finalize(
                request, decision, args_hash, start_perf, outcome="VALIDATION_FAILED"
            )

        is_tier_2, summary = self._classify_tier_2(request, parsed_input)
        if is_tier_2:
            supplied_nonce, nonce_conflict = self._resolve_supplied_nonce(request)
            if supplied_nonce is None:
                challenge = self._nonce_manager.issue(request.tool_name, request.args, summary)
                decision = PolicyDecision(
                    kind=PolicyDecisionKind.REQUIRE_NONCE,
                    tier=SecurityTier.TIER_2,
                    allowed=False,
                    reason=summary,
                    challenge=challenge,
                    error_code=ToolErrorCode.POLICY_TIER_2_REQUIRED.value,
                )
                return self._finalize(
                    request,
                    decision,
                    args_hash,
                    start_perf,
                    nonce_id=challenge.nonce,
                    outcome="CHALLENGE_ISSUED",
                )

            if nonce_conflict:
                req_nonce = request.confirmation_nonce
                arg_nonce = _extract_optional_str(
                    request.args.get("confirmationNonce", request.args.get("confirmation_nonce"))
                )
                if req_nonce:
                    self._nonce_manager.consume(
                        req_nonce, request.tool_name, request.args, ConfirmationOrigin.SYSTEM
                    )
                if arg_nonce:
                    self._nonce_manager.consume(
                        arg_nonce, request.tool_name, request.args, ConfirmationOrigin.SYSTEM
                    )

            if nonce_conflict or not self._nonce_manager.consume(
                supplied_nonce,
                request.tool_name,
                request.args,
                request.confirmation_origin,
            ):
                suspected_injection = (
                    request.confirmation_origin == ConfirmationOrigin.UNTRUSTED_TEXT
                )
                outcome = (
                    "SUSPECTED_PROMPT_INJECTION" if suspected_injection else "NONCE_REJECTED"
                )
                if suspected_injection:
                    _LOGGER.warning(
                        "suspected_tier2_prompt_injection",
                        tool_name=request.tool_name,
                        session_id=request.session_id,
                        origin=request.confirmation_origin.value,
                    )
                decision = PolicyDecision(
                    kind=PolicyDecisionKind.REQUIRE_NONCE,
                    tier=SecurityTier.TIER_2,
                    allowed=False,
                    reason=(
                        "Confirmation nonce rejected: invalid, expired, replayed, "
                        "digest-mismatched, or untrusted origin"
                    ),
                    challenge=None,
                    error_code=ToolErrorCode.NONCE_INVALID_OR_EXPIRED.value,
                )
                return self._finalize(
                    request,
                    decision,
                    args_hash,
                    start_perf,
                    nonce_id=supplied_nonce,
                    outcome=outcome,
                )

            decision = PolicyDecision(
                kind=PolicyDecisionKind.ALLOW,
                tier=SecurityTier.TIER_2,
                allowed=True,
                reason="Tier-2 cryptographic voice confirmation verified",
                challenge=None,
                error_code=None,
            )
            return self._finalize(
                request,
                decision,
                args_hash,
                start_perf,
                nonce_id=supplied_nonce,
                outcome="NONCE_CONSUMED_ALLOWED",
            )

        decision = PolicyDecision(
            kind=PolicyDecisionKind.ALLOW,
            tier=SecurityTier.TIER_1,
            allowed=True,
            reason="Allowed under deterministic Tier-1 policy",
            challenge=None,
            error_code=None,
        )
        return self._finalize(request, decision, args_hash, start_perf, outcome="EXECUTED_ALLOWED")
