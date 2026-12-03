"""Fail-closed privacy redaction filter for screen capture, UI inspection, and UI nodes."""

from __future__ import annotations

import functools
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from shared_contracts.security_types import PrivacyDecision

from security_policy.sanitizer import redact_secrets

_MASKED_UI_VALUE = "[REDACTED_PASSWORD]"

PrivacyRuleKind = Literal["process", "title", "domain"]

LOCKED_PRIVACY_DEFAULT_LABELS: tuple[str, ...] = (
    "Password Managers (1Password, Bitwarden, KeePass, LastPass, Dashlane, etc.)",
    "Private / Incognito Browsers (InPrivate, Incognito, Private Browsing, Tor)",
    "Banking, UPI & Crypto Portals (NetBanking, Chase, HDFC, SBI, PayPal, wallets)",
    "OS Credentials, UAC & Password Inputs (Windows Security, Keychain, [REDACTED_PASSWORD])",
)

_WILDCARD_ONLY_RE = re.compile(r"^[*+?.\[\]()|\\^$\s_-]+$")
_VALID_PRIVACY_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$"
)


@dataclass(frozen=True, slots=True)
class CustomPrivacyRule:
    """Validated user-configured additive privacy rule."""

    pattern: str
    kind: PrivacyRuleKind = "title"
    rule_id: str = ""


def validate_custom_privacy_rule(
    pattern: str,
    kind: PrivacyRuleKind = "title",
) -> tuple[str, PrivacyRuleKind]:
    """Validate an additive custom privacy pattern, rejecting overly broad wildcards."""
    if not isinstance(pattern, str):
        raise ValueError("Privacy pattern must be a string")
    if kind not in {"process", "title", "domain"}:
        raise ValueError(f"Unsupported privacy rule kind: {kind!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in pattern):
        raise ValueError("Privacy pattern must not contain control characters or newlines")
    cleaned = " ".join(pattern.strip().split())
    if kind == "domain":
        lowered = cleaned.lower()
        for scheme_prefix in ("https://", "http://"):
            if lowered.startswith(scheme_prefix):
                lowered = lowered[len(scheme_prefix) :]
                break
        cleaned = lowered.split("/", 1)[0].split("?", 1)[0].strip().rstrip(".")
        if len(cleaned) < 3 or len(cleaned) > 120 or not _VALID_PRIVACY_DOMAIN_RE.match(cleaned):
            raise ValueError(
                "Domain privacy rule must be a valid domain host (e.g. 'bank.example.com')"
            )
        return cleaned, kind
    if len(cleaned) < 3 or len(cleaned) > 120:
        raise ValueError("Privacy pattern must be between 3 and 120 characters")
    if "*" in cleaned or _WILDCARD_ONLY_RE.match(cleaned):
        raise ValueError("Overly broad wildcard privacy patterns (such as '*') are forbidden")
    return cleaned, kind

_CATEGORY_PROCESS_BLOCKLIST: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "password_managers",
        (
            "1password",
            "bitwarden",
            "keepass",
            "keepassxc",
            "dashlane",
            "lastpass",
            "enpass",
            "nordpass",
            "protonpass",
            "keeper",
            "roboform",
        ),
    ),
    (
        "private_browsers",
        (
            "tor.exe",
            "torbrowser",
            "firefox-private",
        ),
    ),
    (
        "banking_payments_crypto",
        (
            "ledger live",
            "trezor suite",
            "exodus",
            "electrum",
            "rabby",
            "binance",
            "kraken",
        ),
    ),
    (
        "os_security_credentials",
        (
            "consent.exe",
            "credentialuibroker.exe",
            "lsass.exe",
            "winlogon.exe",
            "logonui.exe",
            "ssh-askpass",
            "pinentry",
            "seahorse",
            "keychain access",
            "gnome-keyring",
            "kwalletd5",
            "kwalletd6",
            "polkit-gnome",
            "polkit-kde",
        ),
    ),
)

_CATEGORY_TITLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "password_managers",
        re.compile(
            r"(?i)\b(1password|bitwarden|keepass|lastpass|dashlane|vaultwarden|"
            r"keeper|roboform|password manager)\b"
        ),
    ),
    (
        "private_browsers",
        re.compile(
            r"(?i)(?:\b(?:inprivate|incognito|new\s+private|"
            r"private\s+(?:browsing|tab|window|mode)|tor\s+browser|inkognito)\b|"
            r"\(private\)|[-–—]\s*private\b|^\s*private\s*[-–—]|"
            r"\bprivate\s*[-–—]\s*(?:brave|chrome|edge|firefox|browser)\b)"
        ),
    ),
    (
        "banking_payments_crypto",
        re.compile(
            r"(?i)\b(bank|netbanking|chase|hdfc|icici|sbi online|upi|paypal|stripe dashboard|"
            r"coinbase|metamask|phantom|rabby|binance|kraken|revolut|wise|robinhood|"
            r"fidelity|schwab|citibank|wells fargo|bank of america|hsbc|checkout|credit card)\b"
        ),
    ),
    (
        "os_security_credentials",
        re.compile(
            r"(?i)\b(windows security|user account control|enter password|unlock keychain|"
            r"ssh passphrase|2fa|authenticator|recovery phrase|seed phrase)\b"
        ),
    ),
)

_SENSITIVE_ROLE_TOKENS: tuple[str, ...] = (
    "password",
    "securetext",
    "passcode",
    "secret",
)
_INPUT_ROLE_TOKENS: tuple[str, ...] = (
    "edit",
    "textbox",
    "textfield",
    "text_input",
    "input",
    "entry",
    "combobox",
)
_SENSITIVE_LABEL_RE = re.compile(
    r"(?i)\b(password|passcode|passphrase|secret|api[-_\s]?key|private[-_\s]?key|cvv|pin)\b"
)


def _normalize_process_tokens(process_name: str) -> tuple[str, str]:
    cleaned = process_name.strip().lower()
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    stem = base[:-4] if base.endswith(".exe") else base
    return base, stem


@functools.lru_cache(maxsize=256)
def _compiled_proc_pattern(ident_stem: str) -> re.Pattern[str]:
    return re.compile(rf"(?:^|[._\-\s/\\]){re.escape(ident_stem)}(?:\d+)?(?:$|[._\-\s/\\])")


def _process_matches(proc_base: str, proc_stem: str, identifier: str) -> bool:
    ident_norm = identifier.strip().lower()
    if not ident_norm:
        return False
    ident_stem = ident_norm[:-4] if ident_norm.endswith(".exe") else ident_norm
    if proc_base == ident_norm or proc_stem == ident_stem:
        return True
    # Allow optional version suffix (e.g. KeePass2.exe, 1Password7.exe) & package tokens
    # while preventing false positives like "monitor.exe" matching "tor".
    return bool(_compiled_proc_pattern(ident_stem).search(proc_base))


class PrivacyFilter:
    """Synchronous, fail-closed privacy blocklist evaluator for windows and UI controls."""

    def __init__(
        self,
        *,
        extra_blocked_processes: tuple[str, ...] = (),
        extra_blocked_title_regex: str | None = None,
    ) -> None:
        self._extra_processes = tuple(
            p.strip().lower() for p in extra_blocked_processes if p.strip()
        )
        self._extra_title_regex_raw = extra_blocked_title_regex
        self._cached_env_regex_src: str | None = None
        self._cached_env_regex: re.Pattern[str] | None = None
        self._custom_rules: tuple[CustomPrivacyRule, ...] = ()

    @staticmethod
    def get_locked_privacy_defaults() -> tuple[str, ...]:
        """Return human-readable summary of immutable built-in privacy protections."""
        return LOCKED_PRIVACY_DEFAULT_LABELS

    def get_custom_privacy_rules(self) -> tuple[CustomPrivacyRule, ...]:
        """Return currently active additive custom privacy rules."""
        return self._custom_rules

    def set_custom_privacy_rules(
        self,
        rules: Sequence[CustomPrivacyRule | tuple[str, PrivacyRuleKind]],
    ) -> tuple[CustomPrivacyRule, ...]:
        """Replace additive user privacy rules atomically without weakening built-in rules."""
        validated: list[CustomPrivacyRule] = []
        seen: set[tuple[str, str]] = set()
        for entry in rules:
            if isinstance(entry, CustomPrivacyRule):
                pat, kind = validate_custom_privacy_rule(entry.pattern, entry.kind)
                rid = entry.rule_id
            else:
                pat, kind = validate_custom_privacy_rule(entry[0], entry[1])
                rid = ""
            dedup_key = (kind, pat.lower())
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            validated.append(CustomPrivacyRule(pattern=pat, kind=kind, rule_id=rid))
        result = tuple(validated)
        self._custom_rules = result
        return result

    def _custom_process_identifiers(self) -> tuple[str, ...]:
        env_raw = os.environ.get("OMNI_PRIVACY_BLOCKED_PROCESSES", "")
        env_items = tuple(p.strip().lower() for p in env_raw.split(",") if p.strip())
        return self._extra_processes + env_items

    def _custom_title_patterns(self) -> tuple[list[re.Pattern[str]], bool]:
        patterns: list[re.Pattern[str]] = []
        if self._extra_title_regex_raw:
            try:
                patterns.append(re.compile(self._extra_title_regex_raw, re.IGNORECASE))
            except re.error:
                return patterns, True

        env_regex_raw = os.environ.get("OMNI_PRIVACY_BLOCKED_TITLE_REGEX", "").strip()
        if env_regex_raw:
            if env_regex_raw != self._cached_env_regex_src:
                try:
                    self._cached_env_regex = re.compile(env_regex_raw, re.IGNORECASE)
                    self._cached_env_regex_src = env_regex_raw
                except re.error:
                    self._cached_env_regex = None
                    self._cached_env_regex_src = None
                    return patterns, True
            if self._cached_env_regex is not None:
                patterns.append(self._cached_env_regex)
        return patterns, False

    def check_partial_metadata(
        self,
        process_name: str | None,
        window_title: str | None,
    ) -> PrivacyDecision:
        """Check whichever window fields are non-empty without failing on missing fields."""
        if process_name and process_name.strip():
            proc_base, proc_stem = _normalize_process_tokens(process_name)
            for category, identifiers in _CATEGORY_PROCESS_BLOCKLIST:
                for ident in identifiers:
                    if _process_matches(proc_base, proc_stem, ident):
                        return PrivacyDecision(
                            allowed=False,
                            reason=f"Blocked sensitive process '{process_name}' ({category})",
                            matched_rule=f"blocked_process:{category}:{ident}",
                        )
            for custom_ident in self._custom_process_identifiers():
                if _process_matches(proc_base, proc_stem, custom_ident):
                    return PrivacyDecision(
                        allowed=False,
                        reason=f"Blocked custom process '{process_name}'",
                        matched_rule=f"blocked_process:custom:{custom_ident}",
                    )

        if window_title and window_title.strip():
            for category, pattern in _CATEGORY_TITLE_PATTERNS:
                if pattern.search(window_title):
                    return PrivacyDecision(
                        allowed=False,
                        reason=f"Blocked sensitive window title matching {category}",
                        matched_rule=f"blocked_title:{category}",
                    )
            custom_patterns, regex_invalid = self._custom_title_patterns()
            if regex_invalid:
                return PrivacyDecision(
                    allowed=False,
                    reason="Invalid custom privacy title regex; fail-closed block applied",
                    matched_rule="blocked_title:invalid_custom_regex",
                )
            for custom_pat in custom_patterns:
                if custom_pat.search(window_title):
                    return PrivacyDecision(
                        allowed=False,
                        reason="Blocked window title matching custom privacy pattern",
                        matched_rule="blocked_title:custom",
                    )

        proc_base_norm: str | None = None
        proc_stem_norm: str | None = None
        if process_name and process_name.strip():
            proc_base_norm, proc_stem_norm = _normalize_process_tokens(process_name)
        title_lower = window_title.lower() if (window_title and window_title.strip()) else ""

        for rule in self._custom_rules:
            pat_lower = rule.pattern.lower()
            if rule.kind == "process" and proc_base_norm is not None and proc_stem_norm is not None:
                if _process_matches(proc_base_norm, proc_stem_norm, rule.pattern):
                    return PrivacyDecision(
                        allowed=False,
                        reason=f"Blocked user privacy process '{process_name}'",
                        matched_rule=f"blocked_user_process:{rule.pattern}",
                    )
            elif rule.kind in {"title", "domain"} and title_lower and pat_lower in title_lower:
                return PrivacyDecision(
                    allowed=False,
                    reason=f"Blocked window matching user privacy {rule.kind} rule",
                    matched_rule=f"blocked_user_{rule.kind}:{rule.pattern}",
                )

        return PrivacyDecision(
            allowed=True,
            reason="Window passed privacy filter",
            matched_rule=None,
        )

    def check_window(
        self,
        process_name: str | None,
        window_title: str | None,
    ) -> PrivacyDecision:
        """Fail-closed evaluation of foreground window process and title metadata."""
        if (
            process_name is None
            or not process_name.strip()
            or window_title is None
            or not window_title.strip()
        ):
            return PrivacyDecision(
                allowed=False,
                reason="Foreground window metadata unavailable; fail-closed privacy block applied",
                matched_rule="fail_closed_missing_metadata",
            )

        return self.check_partial_metadata(process_name, window_title)

    def mask_ui_label(self, role: str, label: str) -> str:
        """Mask password/secret input node labels and secret literals cleanly."""
        role_lower = role.strip().lower()
        if any(token in role_lower for token in _SENSITIVE_ROLE_TOKENS):
            return _MASKED_UI_VALUE

        if any(token in role_lower for token in _INPUT_ROLE_TOKENS) and _SENSITIVE_LABEL_RE.search(
            label
        ):
            return _MASKED_UI_VALUE

        redacted = redact_secrets(label)
        if redacted != label:
            return redacted
        return label
