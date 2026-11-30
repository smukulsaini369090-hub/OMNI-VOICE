"""OMNI-VOICE deterministic security policy engine, sanitizer, guards, and audit ledger."""

from security_policy.audit_log import (
    GENESIS_PREV_HASH,
    HashChainedAuditLogger,
    compute_entry_hash,
    verify_chain,
)
from security_policy.engine import (
    ALLOWED_YOUTUBE_HOSTS,
    ALLOWLISTED_APP_STEMS,
    BLOCKED_LAUNCH_TARGETS,
    DICTATION_BLOCKED_PROCESS_STEMS,
    PROTECTED_SECURITY_PROCESSES_RE,
    SHORTCUT_EDIT_ACTIONS,
    TIER_2_SHORTCUT_ACTIONS,
    TIER_2_UI_CLICK_RE,
    TIER_3_UI_CLICK_RE,
    UNSAVED_STATE_PROCESS_STEMS,
    PolicyEngine,
    check_dictation_target_safety,
    check_scroll_target_safety,
    check_shortcut_target_safety,
    normalize_exec_stem,
    target_may_have_unsaved_state,
    validate_youtube_url,
)
from security_policy.nonce_manager import NonceManager, canonical_action_digest
from security_policy.path_guard import PathGuard, PathSecurityError
from security_policy.privacy_filter import PrivacyFilter
from security_policy.sanitizer import (
    quarantine_untrusted_text,
    redact_secrets,
    sanitize_dictation_text,
    sanitize_plain_text,
)

__all__ = [
    "ALLOWED_YOUTUBE_HOSTS",
    "ALLOWLISTED_APP_STEMS",
    "BLOCKED_LAUNCH_TARGETS",
    "DICTATION_BLOCKED_PROCESS_STEMS",
    "GENESIS_PREV_HASH",
    "HashChainedAuditLogger",
    "NonceManager",
    "PROTECTED_SECURITY_PROCESSES_RE",
    "PathGuard",
    "PathSecurityError",
    "PolicyEngine",
    "PrivacyFilter",
    "SHORTCUT_EDIT_ACTIONS",
    "TIER_2_SHORTCUT_ACTIONS",
    "TIER_2_UI_CLICK_RE",
    "TIER_3_UI_CLICK_RE",
    "UNSAVED_STATE_PROCESS_STEMS",
    "canonical_action_digest",
    "check_dictation_target_safety",
    "check_scroll_target_safety",
    "check_shortcut_target_safety",
    "compute_entry_hash",
    "normalize_exec_stem",
    "quarantine_untrusted_text",
    "redact_secrets",
    "sanitize_dictation_text",
    "sanitize_plain_text",
    "target_may_have_unsaved_state",
    "validate_youtube_url",
    "verify_chain",
]
