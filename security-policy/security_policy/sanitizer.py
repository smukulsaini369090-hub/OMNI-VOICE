"""Untrusted external data quarantine and secret redaction for OMNI-VOICE."""

from __future__ import annotations

import re

# Strip ANSI CSI, OSC, and other ESC/C1 sequences BEFORE individual control chars
# so multi-byte escape parameters (e.g. "[31m", "]0;Title") do not leak into output.
_ANSI_SEQUENCE_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|\x07)"
    r"|\x1b[ -/]*[@-~]"
    r")"
)

# C0 (except \t \x09 and \n \x0a), DEL (\x7f), and C1 (\x80-\x9f) control characters.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")

# Bidirectional Unicode override and isolate spoofing characters.
_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")

# Delimiter breakout tags (case-insensitive, closed or unclosed).
_BREAKOUT_TAG_RE = re.compile(
    r"<\s*/?\s*(?:untrusted_os_data|system|instructions)\b(?:[^<>\r\n]*?>)?",
    re.IGNORECASE,
)

# Source attribute sanitizer preventing XML attribute breakout.
_SAFE_SOURCE_RE = re.compile(r"[^A-Za-z0-9_.:/@ -]")

# Secret redaction patterns.
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_AWS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")
_AWS_SECRET_KV_RE = re.compile(
    r"(?i)\b(aws_secret_access_key|aws_session_token)\s*([:=])\s*['\"]?[A-Za-z0-9/+=]{16,}['\"]?"
)
_KNOWN_API_KEY_RE = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z\-_]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|ya29\.[0-9A-Za-z\-_]+"
    r")\b"
)
_GENERIC_SECRET_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|passwd|password)\s*([:=])\s*['\"]?([^\s'\"]{6,})['\"]?"
)
_OTP_AFTER_LABEL_RE = re.compile(
    r"(?i)\b((?:otp|one[- ]time(?: pass(?:word|code))?|verification|security|"
    r"auth(?:entication)?|2fa|mfa|passcode|pin)\b"
    r"(?:\s+code|\s+is|\s+number|[:=#\s-]){1,4})(\d{4,8})\b"
)
_OTP_BEFORE_LABEL_RE = re.compile(
    r"(?i)\b(\d{4,8})\b(?=\s+(?:is\s+your\s+(?:[A-Za-z0-9_-]+\s+){0,2}"
    r"(?:otp|verification|security|2fa|mfa|login|one[- ]time)\s*(?:code|pin|passcode|password)?))"
)
_OTP_CODE_KV_RE = re.compile(r"(?i)\b(code\s*[:#-]\s*)(\d{4,8})\b")


def _sanitize_source_label(source: str) -> str:
    cleaned = _ANSI_SEQUENCE_RE.sub("", source)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _BIDI_OVERRIDE_RE.sub("", cleaned)
    cleaned = _SAFE_SOURCE_RE.sub("_", cleaned).strip()
    return cleaned[:128] if cleaned else "unknown"


def redact_secrets(text: str) -> str:
    """Mask private keys, bearer tokens, AWS/API keys, and OTPs in external text."""
    if not text:
        return ""
    masked = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    masked = _PRIVATE_KEY_HEADER_RE.sub("[REDACTED_PRIVATE_KEY]", masked)
    masked = _BEARER_TOKEN_RE.sub("Bearer [REDACTED_TOKEN]", masked)
    masked = _AWS_KEY_ID_RE.sub("[REDACTED_AWS_KEY]", masked)
    masked = _AWS_SECRET_KV_RE.sub(r"\1\2[REDACTED_SECRET]", masked)
    masked = _KNOWN_API_KEY_RE.sub("[REDACTED_API_KEY]", masked)
    masked = _GENERIC_SECRET_KV_RE.sub(r"\1\2[REDACTED_SECRET]", masked)
    masked = _OTP_AFTER_LABEL_RE.sub(r"\1[REDACTED_OTP]", masked)
    masked = _OTP_BEFORE_LABEL_RE.sub("[REDACTED_OTP]", masked)
    masked = _OTP_CODE_KV_RE.sub(r"\1[REDACTED_OTP]", masked)
    return masked


def quarantine_untrusted_text(source: str, raw_text: str, max_chars: int = 2048) -> str:
    """Strip control/ANSI/bidi spoofing & breakout tags, truncate, and wrap safely."""
    safe_source = _sanitize_source_label(source)
    cleaned = _ANSI_SEQUENCE_RE.sub("", raw_text)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _BIDI_OVERRIDE_RE.sub("", cleaned)
    cleaned = _BREAKOUT_TAG_RE.sub("[TAG_STRIPPED]", cleaned)

    limit = max(0, max_chars)
    truncated = cleaned[:limit]
    return f'<untrusted_os_data source="{safe_source}">{truncated}</untrusted_os_data>'
