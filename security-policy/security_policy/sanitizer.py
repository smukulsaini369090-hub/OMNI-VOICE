"""Untrusted external data quarantine and secret redaction for OMNI-VOICE."""

from __future__ import annotations

import re
import unicodedata

# Strip ANSI CSI, OSC, and other ESC/C1 sequences BEFORE individual control chars
# so multi-byte escape parameters (e.g. "[31m", "]0;Title") do not leak into output.
_ANSI_SEQUENCE_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|\x07)"
    r"|\x1b\][^\x07\x1b\r\n]*"
    r"|\x1b[PX^_][^\x1b\r\n]*"
    r"|\x1b\[[0-?]*[ -/]*"
    r"|\x1b[ -/]*[@-~]"
    r"|\x1b[ -/]*"
    r")"
)

# C0 (except \t \x09 and \n \x0a), DEL (\x7f), and C1 (\x80-\x9f) control characters.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")

# Bidirectional Unicode override, isolate spoofing, and zero-width formatting characters.
_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u061c\u2060\ufeff\u00ad\u034f]")

# Delimiter and role breakout tags (case-insensitive, closed or unclosed).
_BREAKOUT_TAG_RE = re.compile(
    r"(?:<\s*/?\s*(?:untrusted_os_data|system|instructions|developer|assistant|"
    r"user|tool_call|function_call|prompt|context)\b(?:[^<>\r\n]*?>)?"
    r"|<\|(?:im_start|im_end|system|user|assistant)\|>)",
    re.IGNORECASE,
)

# Source attribute sanitizer preventing XML attribute breakout.
_SAFE_SOURCE_RE = re.compile(r"[^A-Za-z0-9_.:/@ -]")

# Secret redaction patterns.
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.IGNORECASE,
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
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
    r"refresh[_-]?token|bearer[_-]?token|private[_-]?key|session[_-]?secret|"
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
_DB_URI_RE = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql|sqlite|"
    r"jdbc:[a-z0-9+.-]+)://[^\s/:@]+:[^\s/@]+@[^\s\"']+"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_LABELED_CVV_RE = re.compile(
    r"(?i)\b(cvv2?|cvc2?|cid|card\s+security\s+code)(\s*[:=#-]?\s*)\d{3,4}\b"
)
_LABELED_PAN_RE = re.compile(
    r"(?i)\b(pan(?:\s*(?:no|number|card|id))?)(\s*[:=#-]?\s*)[A-Z]{5}[0-9]{4}[A-Z]\b"
)
_LABELED_IFSC_RE = re.compile(
    r"(?i)\b(ifsc(?:\s*code)?)(\s*[:=#-]?\s*)[A-Z]{4}0[A-Z0-9]{6}\b"
)
_LABELED_AADHAAR_RE = re.compile(
    r"(?i)\b((?:aadhaar|aadhar|uidai)(?:\s*(?:no|number|id))?)(\s*[:=#-]?\s*)"
    r"\d{4}[\s-]?\d{4}[\s-]?\d{4}\b"
)
_LABELED_SSN_RE = re.compile(
    r"(?i)\b(ssn(?:\s*(?:no|number|id))?)(\s*[:=#-]?\s*)"
    r"(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b"
)
_SSN_HYPHEN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CARD_CANDIDATE_RE = re.compile(
    r"(?<![+\d.-])\b\d{4}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?\b(?![\d-])"
)


def _luhn_valid(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    if len(set(digits)) <= 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _mask_luhn_card(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = re.sub(r"\D", "", raw)
    return "[REDACTED_CARD]" if _luhn_valid(digits) else raw


def _sanitize_source_label(source: str) -> str:
    cleaned = unicodedata.normalize("NFKC", source)
    cleaned = _ANSI_SEQUENCE_RE.sub("", cleaned)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _BIDI_OVERRIDE_RE.sub("", cleaned)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = _SAFE_SOURCE_RE.sub("_", cleaned).strip()
    return cleaned[:128] if cleaned else "unknown"


def redact_secrets(text: str) -> str:
    """Mask private keys, bearer tokens, JWTs, DB URIs, payment cards, PII, and OTPs."""
    if not text:
        return ""
    masked = _DB_URI_RE.sub("[REDACTED_DB_URI]", text)
    masked = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", masked)
    masked = _PRIVATE_KEY_HEADER_RE.sub("[REDACTED_PRIVATE_KEY]", masked)
    masked = _BEARER_TOKEN_RE.sub("Bearer [REDACTED_TOKEN]", masked)
    masked = _JWT_RE.sub("[REDACTED_JWT]", masked)
    masked = _AWS_KEY_ID_RE.sub("[REDACTED_AWS_KEY]", masked)
    masked = _AWS_SECRET_KV_RE.sub(r"\1\2[REDACTED_SECRET]", masked)
    masked = _KNOWN_API_KEY_RE.sub("[REDACTED_API_KEY]", masked)
    masked = _GENERIC_SECRET_KV_RE.sub(r"\1\2[REDACTED_SECRET]", masked)
    masked = _LABELED_PAN_RE.sub(r"\1\2[REDACTED_PAN]", masked)
    masked = _LABELED_IFSC_RE.sub(r"\1\2[REDACTED_IFSC]", masked)
    masked = _LABELED_CVV_RE.sub(r"\1\2[REDACTED_CVV]", masked)
    masked = _LABELED_AADHAAR_RE.sub(r"\1\2[REDACTED_AADHAAR]", masked)
    masked = _LABELED_SSN_RE.sub(r"\1\2[REDACTED_SSN]", masked)
    masked = _SSN_HYPHEN_RE.sub("[REDACTED_SSN]", masked)
    masked = _OTP_AFTER_LABEL_RE.sub(r"\1[REDACTED_OTP]", masked)
    masked = _OTP_BEFORE_LABEL_RE.sub("[REDACTED_OTP]", masked)
    masked = _OTP_CODE_KV_RE.sub(r"\1[REDACTED_OTP]", masked)
    masked = _CARD_CANDIDATE_RE.sub(_mask_luhn_card, masked)
    return masked


def sanitize_plain_text(raw_text: str, max_chars: int = 2048) -> str:
    """Strip ANSI, control, bidi, zero-width spoofing, normalize NFKC, and strip breakout tags."""
    cleaned = _ANSI_SEQUENCE_RE.sub("", raw_text)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _BIDI_OVERRIDE_RE.sub("", cleaned)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = _BREAKOUT_TAG_RE.sub("[TAG_STRIPPED]", cleaned)
    return cleaned[: max(0, max_chars)]


def sanitize_dictation_text(raw_text: str, max_chars: int = 1000) -> str:
    """Strip ANSI, control chars, bidi overrides, and zero-width chars from dictation text."""
    cleaned = _ANSI_SEQUENCE_RE.sub("", raw_text)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _BIDI_OVERRIDE_RE.sub("", cleaned)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    return cleaned[: max(0, max_chars)]


def quarantine_untrusted_text(source: str, raw_text: str, max_chars: int = 2048) -> str:
    """Strip ANSI/bidi/zero-width spoofing & breakout tags, normalize, truncate, and wrap."""
    safe_source = _sanitize_source_label(source)
    truncated = sanitize_plain_text(raw_text, max_chars=max_chars)
    return f'<untrusted_os_data source="{safe_source}">{truncated}</untrusted_os_data>'
