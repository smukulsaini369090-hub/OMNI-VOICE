"""Notification triage worker with burst dedup, Focus Guard downgrade, and quarantine."""

from __future__ import annotations

import re
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from security_policy import quarantine_untrusted_text, redact_secrets, sanitize_plain_text
from shared_contracts.tool_schemas import (
    FocusOverride,
    NotificationItem,
    NotificationsTriageOutput,
    NotificationUrgency,
    TriageMode,
)

from workers.focus_guard import FocusGuard, FocusState

_WHITESPACE_RE = re.compile(r"\s+")

_SILENT_APPS: frozenset[str] = frozenset(
    {
        "windows update",
        "microsoft store",
        "steam",
        "epic games",
        "adobe updater",
        "onedrive",
        "newsletterapp",
    }
)

_SILENT_KEYWORDS_RE = re.compile(
    r"(?i)\b(?:"
    r"newsletter|unsubscribe|promotion|promo|discount|% off|"
    r"update available|sync complete|liked your|reacted to|background sync"
    r")\b"
)

_CRITICAL_KEYWORDS_RE = re.compile(
    r"(?i)\b(?:"
    r"urgent|emergency|critical|sev1|p0(?!\s*[-–/]\s*p[0-9])|outage|server down|"
    r"incoming call|911|sos|security alert|intrusion|alarm"
    r")\b"
)

_VIP_EMERGENCY_RE = re.compile(
    r"(?i)\b(?:emergency|911|sos|incoming call|urgent|please pick up|hospital)\b"
)

_MAX_SCRIPT_PAYLOAD_CHARS: Final[int] = 320
_MAX_PROSE_SEGMENT_CHARS: Final[int] = 1024

_IDE_OR_AGENT_APP_RE = re.compile(
    r"(?i)(?:^|\b)(?:"
    r"antigravity|vscode|vs\s*code|visual studio code|cursor|windsurf|"
    r"pycharm|intellij|webstorm|goland|clion|rider|zed|neovim|"
    r"windows terminal|terminal|powershell|pwsh|iterm2|warp|alacritty|wezterm|"
    r"claude(?:\s+code)?|github desktop"
    r")(?:\b|$)"
)
_IDE_EXACT_APPS: Final[frozenset[str]] = frozenset({"code", "code.exe", "antigravity.exe"})

_AGENT_PROMPT_RE = re.compile(
    r"(?i)(?:^|\b)(?:"
    r"new notification from\s+(?:antigravity|visual studio code|vs\s*code|code|"
    r"cursor|windsurf|pycharm|intellij|windows terminal|terminal|powershell|claude)\b|"
    r"requesting your permission\s*:?|"
    r"agent finished\s*:?|"
    r"needs your approval\s*:?|"
    r"waiting for approval\s*:?|"
    r"approve command\s*:?"
    r")"
)

_FENCED_CODE_BLOCK_RE = re.compile(r"```[\s\S]*?(?:```|$)")
_INLINE_BACKTICK_SPAN_RE = re.compile(r"`[^`\r\n]+`")
_POWERSHELL_HERE_STRING_RE = re.compile(r"@['\"][\s\S]*?(?:['\"]@|$)")

_SCRIPT_INDICATOR_RE = re.compile(
    r"(?m)(?:"
    r"```"
    r"|^\s*#!/"
    r"|\$ErrorActionPreference\b"
    r"|(?:^|\s)@['\"]"
    r"|^\s*['\"]@"
    r"|\$(?:env:[A-Za-z_][A-Za-z0-9_]*|PWD\b)"
    r"|(?<![A-Za-z0-9_])\$[A-Za-z_][A-Za-z0-9_]*\s*="
    r"|\b(?:Remove-Item|Get-ChildItem|Set-Location|Test-Path|Where-Object|"
    r"ForEach-Object|Start-Process|Invoke-Expression|Get-Content|Set-Content|"
    r"Write-Output|Write-Host|Select-String)\b"
    r"|^\s*(?:from\s+[A-Za-z0-9_.]+\s+import\s+|import\s+[A-Za-z0-9_.]+|"
    r"(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*\s*\(|"
    r"class\s+[A-Za-z_][A-Za-z0-9_]*\s*[:(]|"
    r"if\s+__name__\s*==)"
    r"|^\s*(?:const|let|var|function|export\s+(?:default|const|function))\s+[A-Za-z_$]"
    r"|^\s*\|(?:\s*:?-{3,}:?\s*\|)+"
    r")"
)


@dataclass(frozen=True)
class RawNotification:
    """Unquarantined raw notification event ingested from OS notification listeners."""

    app_name: str
    sender: str = ""
    title: str = ""
    body: str = ""
    timestamp_utc: str | None = None
    notification_id: str | None = None
    is_vip_override: bool = False


@dataclass
class TriagedNotification:
    """Stored notification entry whose payload has already been quarantined."""

    id: str
    app_name: str
    timestamp_utc: str
    urgency: NotificationUrgency
    original_urgency: NotificationUrgency
    quarantined_payload: str
    dedup_key: tuple[str, str]
    first_seen_monotonic: float
    last_seen_monotonic: float
    duplicate_count: int = 1
    acknowledged: bool = False
    downgraded_by_focus: bool = False
    is_vip: bool = False

    def to_contract_item(self) -> NotificationItem:
        """Convert to canonical shared_contracts NotificationItem."""
        return NotificationItem(
            id=self.id,
            app_name=self.app_name,
            timestamp_utc=self.timestamp_utc,
            urgency=self.urgency,
            quarantined_payload=self.quarantined_payload,
        )

    def to_triage_dict(self) -> dict[str, Any]:
        """Serialize for NotificationsTriageOutput.items."""
        return {
            "id": self.id,
            "appName": self.app_name,
            "timestampUtc": self.timestamp_utc,
            "urgency": self.urgency.value,
            "originalUrgency": self.original_urgency.value,
            "quarantinedPayload": self.quarantined_payload,
            "duplicateCount": self.duplicate_count,
            "acknowledged": self.acknowledged,
            "downgradedByFocus": self.downgraded_by_focus,
        }


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _normalize_summary(sender: str, title: str, body: str) -> str:
    parts = [part.strip() for part in (sender, title, body) if part.strip()]
    joined = " | ".join(parts)
    collapsed = _WHITESPACE_RE.sub(" ", joined).strip().lower()
    return collapsed


def _sanitize_app_name(raw_app_name: str) -> str:
    cleaned = sanitize_plain_text(raw_app_name, max_chars=128)
    cleaned = cleaned.replace("<", "_").replace(">", "_").strip()
    return cleaned or "unknown"


def _is_ide_or_agent_context(raw: RawNotification) -> tuple[bool, bool]:
    app_norm = raw.app_name.strip().lower()
    is_ide_app = app_norm in _IDE_EXACT_APPS or bool(_IDE_OR_AGENT_APP_RE.search(app_norm))
    header_text = f"{raw.title}\n{raw.body[:240]}"
    is_agent_prompt = bool(_AGENT_PROMPT_RE.search(header_text))
    return (is_ide_app or is_agent_prompt, is_agent_prompt)


def _looks_like_code_or_script(text: str, *, ide_context: bool = False) -> bool:
    if not text.strip():
        return False
    if _SCRIPT_INDICATOR_RE.search(text):
        return True
    return ide_context and bool(_INLINE_BACKTICK_SPAN_RE.search(text))


def _strip_code_segments_for_triage(text: str) -> str:
    if not text.strip():
        return ""
    stripped = _FENCED_CODE_BLOCK_RE.sub(" ", text)
    stripped = _POWERSHELL_HERE_STRING_RE.sub(" ", stripped)
    return stripped.strip()


def _truncate_at_word_boundary(text: str, max_chars: int, suffix: str) -> str:
    if len(text) <= max_chars:
        return text
    head = text[:max_chars]
    cut = head.rfind(" ")
    if cut >= max_chars // 2:
        head = head[:cut]
    return f"{head.rstrip()}{suffix}"


def _sanitize_and_cap_segment(segment: str, *, is_ide_context: bool) -> str:
    stripped = segment.strip()
    if not stripped:
        return ""
    redacted = redact_secrets(stripped)
    safe_limit = max(len(redacted) * 3, len(redacted) + 1024)
    cleaned = sanitize_plain_text(redacted, max_chars=safe_limit)
    if _looks_like_code_or_script(cleaned, ide_context=is_ide_context) and (
        len(cleaned) > _MAX_SCRIPT_PAYLOAD_CHARS
    ):
        collapsed = _WHITESPACE_RE.sub(" ", cleaned).strip()
        if len(collapsed) > _MAX_SCRIPT_PAYLOAD_CHARS:
            return _truncate_at_word_boundary(
                collapsed, _MAX_SCRIPT_PAYLOAD_CHARS, " ... [truncated script]"
            )
        return collapsed
    if len(cleaned) > _MAX_PROSE_SEGMENT_CHARS:
        return _truncate_at_word_boundary(cleaned, _MAX_PROSE_SEGMENT_CHARS, " ... [truncated]")
    return cleaned


def _format_quarantined_payload(
    raw: RawNotification, *, duplicate_count: int = 1
) -> str:
    is_ide_or_agent, _ = _is_ide_or_agent_context(raw)
    sender_clean = _sanitize_and_cap_segment(raw.sender, is_ide_context=False)
    title_clean = _sanitize_and_cap_segment(raw.title, is_ide_context=is_ide_or_agent)
    body_clean = _sanitize_and_cap_segment(raw.body, is_ide_context=is_ide_or_agent)

    parts: list[str] = []
    if sender_clean:
        parts.append(f"From {sender_clean}")
    if title_clean and title_clean.lower() != sender_clean.lower():
        parts.append(title_clean)
    if body_clean and body_clean.lower() != title_clean.lower():
        parts.append(body_clean)
    raw_text = " — ".join(parts) if parts else "(empty notification)"
    if duplicate_count > 1:
        raw_text = f"[{duplicate_count}x burst] {raw_text}"
    return quarantine_untrusted_text(f"notification:{_sanitize_app_name(raw.app_name)}", raw_text)


class NotificationTriageWorker:
    """Deduplicates, quarantines, classifies, and Focus-Guard-triages OS notifications."""

    def __init__(
        self,
        *,
        focus_guard: FocusGuard | None = None,
        dedup_window_seconds: float = 60.0,
        vip_senders: Iterable[str] = (),
        clock: Callable[[], float] = time.monotonic,
        max_history: int = 500,
    ) -> None:
        self._focus_guard = focus_guard or FocusGuard()
        self._dedup_window_seconds = max(1.0, float(dedup_window_seconds))
        self._vip_senders = frozenset(s.strip().lower() for s in vip_senders if s.strip())
        self._clock = clock
        self._max_history = max(10, max_history)
        self._lock = threading.Lock()
        self._entries: list[TriagedNotification] = []

    @property
    def focus_guard(self) -> FocusGuard:
        """Return the associated FocusGuard instance."""
        return self._focus_guard

    def _is_vip(self, raw: RawNotification) -> bool:
        if raw.is_vip_override:
            return True
        sender_norm = raw.sender.strip().lower()
        return bool(sender_norm and sender_norm in self._vip_senders)

    def _classify_base_urgency(self, raw: RawNotification, is_vip: bool) -> NotificationUrgency:
        if raw.is_vip_override:
            return NotificationUrgency.CRITICAL

        app_norm = raw.app_name.strip().lower()
        is_ide_or_agent, is_agent_prompt = _is_ide_or_agent_context(raw)
        combined = " ".join(part for part in (raw.sender, raw.title, raw.body) if part.strip())

        if is_ide_or_agent and (
            is_agent_prompt or _looks_like_code_or_script(combined, ide_context=True)
        ):
            if app_norm in _SILENT_APPS:
                return NotificationUrgency.SILENT
            return NotificationUrgency.DIGEST

        prose_title = _strip_code_segments_for_triage(raw.title)
        if _looks_like_code_or_script(prose_title, ide_context=is_ide_or_agent):
            prose_title = ""

        prose_body = ""
        if raw.body.strip():
            if not _looks_like_code_or_script(raw.body, ide_context=is_ide_or_agent):
                prose_body = raw.body
            else:
                unfenced = _strip_code_segments_for_triage(raw.body)
                if unfenced and not _looks_like_code_or_script(
                    unfenced, ide_context=is_ide_or_agent
                ):
                    prose_body = unfenced

        triage_text = " ".join(
            part for part in (raw.sender, prose_title, prose_body) if part.strip()
        )

        if _CRITICAL_KEYWORDS_RE.search(triage_text):
            return NotificationUrgency.CRITICAL

        if is_vip and _VIP_EMERGENCY_RE.search(triage_text):
            return NotificationUrgency.CRITICAL

        if app_norm in _SILENT_APPS or _SILENT_KEYWORDS_RE.search(triage_text):
            return NotificationUrgency.SILENT

        return NotificationUrgency.DIGEST

    def _apply_focus_guard(
        self,
        base_urgency: NotificationUrgency,
        *,
        is_vip: bool,
        raw: RawNotification,
        focus_state: FocusState,
    ) -> tuple[NotificationUrgency, bool]:
        if base_urgency != NotificationUrgency.CRITICAL:
            return base_urgency, False
        if not focus_state.active:
            return base_urgency, False

        combined = " ".join(part for part in (raw.title, raw.body) if part.strip())
        vip_emergency = is_vip and (raw.is_vip_override or bool(_VIP_EMERGENCY_RE.search(combined)))
        if focus_state.allow_vip_override and (is_vip or vip_emergency):
            return NotificationUrgency.CRITICAL, False

        return NotificationUrgency.DIGEST, True

    def _evict_if_full_locked(self) -> None:
        while len(self._entries) > self._max_history:
            drop_idx: int | None = None
            for idx, entry in enumerate(self._entries):
                if entry.acknowledged:
                    drop_idx = idx
                    break
            if drop_idx is None:
                for idx, entry in enumerate(self._entries):
                    if entry.urgency == NotificationUrgency.SILENT:
                        drop_idx = idx
                        break
            if drop_idx is None:
                for idx, entry in enumerate(self._entries):
                    if entry.urgency != NotificationUrgency.CRITICAL:
                        drop_idx = idx
                        break
            if drop_idx is None:
                drop_idx = 0
            self._entries.pop(drop_idx)

    def ingest(self, raw: RawNotification) -> NotificationItem:
        """Ingest, deduplicate, classify, Focus-Guard filter, and quarantine a notification."""
        now_mono = self._clock()
        ts_utc = raw.timestamp_utc or _utc_now_iso()
        safe_app_name = _sanitize_app_name(raw.app_name)
        summary_norm = _normalize_summary(raw.sender, raw.title, raw.body)
        dedup_key = (safe_app_name.lower(), summary_norm)

        is_vip = self._is_vip(raw)
        focus_state = self._focus_guard.evaluate()
        base_urgency = self._classify_base_urgency(raw, is_vip)
        effective_urgency, downgraded = self._apply_focus_guard(
            base_urgency,
            is_vip=is_vip,
            raw=raw,
            focus_state=focus_state,
        )

        with self._lock:
            # Collapse unacknowledged burst notifications inside rolling window.
            for existing in reversed(self._entries):
                if (
                    not existing.acknowledged
                    and existing.dedup_key == dedup_key
                    and (now_mono - existing.first_seen_monotonic) <= self._dedup_window_seconds
                ):
                    existing.duplicate_count += 1
                    existing.last_seen_monotonic = now_mono
                    existing.timestamp_utc = ts_utc
                    existing.quarantined_payload = _format_quarantined_payload(
                        raw, duplicate_count=existing.duplicate_count
                    )
                    return existing.to_contract_item()

            entry_id = raw.notification_id or f"notif_{uuid.uuid4().hex[:12]}"
            quarantined = _format_quarantined_payload(raw, duplicate_count=1)
            record = TriagedNotification(
                id=entry_id,
                app_name=safe_app_name,
                timestamp_utc=ts_utc,
                urgency=effective_urgency,
                original_urgency=base_urgency,
                quarantined_payload=quarantined,
                dedup_key=dedup_key,
                first_seen_monotonic=now_mono,
                last_seen_monotonic=now_mono,
                duplicate_count=1,
                acknowledged=False,
                downgraded_by_focus=downgraded,
                is_vip=is_vip,
            )
            self._entries.append(record)
            self._evict_if_full_locked()
            return record.to_contract_item()

    def ingest_many(self, items: Iterable[RawNotification]) -> list[NotificationItem]:
        """Ingest a batch of raw OS notifications."""
        return [self.ingest(item) for item in items]

    def read_notifications(
        self,
        *,
        limit: int = 15,
        app_filter: str | None = None,
        include_silent: bool = False,
    ) -> list[NotificationItem]:
        """Return newest quarantined notifications filtered by app and urgency."""
        app_needle = app_filter.strip().lower() if app_filter else None
        selected: list[NotificationItem] = []
        with self._lock:
            entries_snapshot = list(reversed(self._entries))
        for entry in entries_snapshot:
            if not include_silent and entry.urgency == NotificationUrgency.SILENT:
                continue
            if app_needle and app_needle not in entry.app_name.lower():
                continue
            selected.append(entry.to_contract_item())
            if len(selected) >= limit:
                break
        return selected

    def _build_triage_output(self) -> NotificationsTriageOutput:
        focus_state = self._focus_guard.evaluate()
        with self._lock:
            pending = [
                e
                for e in self._entries
                if not e.acknowledged and e.urgency != NotificationUrgency.SILENT
            ]
            serialized = [e.to_triage_dict() for e in reversed(pending)]
            critical_count = sum(1 for e in pending if e.urgency == NotificationUrgency.CRITICAL)
            digest_count = sum(1 for e in pending if e.urgency == NotificationUrgency.DIGEST)
        return NotificationsTriageOutput(
            focus_mode_active=focus_state.active,
            focus_reason=focus_state.reason,
            critical_count=critical_count,
            digest_count=digest_count,
            items=serialized,
        )

    def get_digest(self) -> NotificationsTriageOutput:
        """Return active Focus Guard state and pending unacknowledged CRITICAL/DIGEST items."""
        return self._build_triage_output()

    def ack_digest(self, ack_ids: Iterable[str]) -> NotificationsTriageOutput:
        """Acknowledge buffered notification IDs so they are cleared from pending counts."""
        id_set = set(ack_ids)
        if id_set:
            with self._lock:
                for entry in self._entries:
                    if entry.id in id_set:
                        entry.acknowledged = True
        return self._build_triage_output()

    def set_focus_override(self, focus_override: FocusOverride | str) -> NotificationsTriageOutput:
        """Update Focus Guard override mode and return refreshed triage snapshot."""
        self._focus_guard.set_override(focus_override)
        return self._build_triage_output()

    def triage(
        self,
        mode: TriageMode | str,
        *,
        focus_override: FocusOverride | str | None = None,
        ack_ids: Iterable[str] = (),
    ) -> NotificationsTriageOutput:
        """Execute canonical notifications.triage action."""
        parsed_mode = mode if isinstance(mode, TriageMode) else TriageMode(mode)
        if parsed_mode == TriageMode.GET_DIGEST:
            return self.get_digest()
        if parsed_mode == TriageMode.ACK_DIGEST:
            return self.ack_digest(ack_ids)
        if focus_override is None:
            raise ValueError("focusOverride is required when mode == 'set_focus_override'")
        return self.set_focus_override(focus_override)
