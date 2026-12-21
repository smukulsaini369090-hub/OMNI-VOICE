"""Native Windows Always-On-Top Dynamic Island Floating Voice HUD for OMNI-VOICE."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import ctypes.wintypes as wt
import ipaddress
import json
import math
import os
import ssl
import sys
import threading
import time
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx
import numpy as np
import structlog
from PIL import Image, ImageDraw, ImageFilter, ImageFont
from websockets.sync.client import ClientConnection
from websockets.sync.client import connect as ws_connect

_LOGGER = structlog.get_logger(__name__)

_DEFAULT_ANCHORS = ("top_center", "top_right", "bottom_right", "custom")


class HudTone(StrEnum):
    """Visual semantic state colors aligned with docs/DESIGN_SYSTEM.md."""

    IDLE = "idle"
    LISTENING = "listening"
    SPEAKING = "speaking"
    WARN = "warn"
    ERROR = "err"
    OFFLINE = "offline"


_FSM_LABELS: dict[str, str] = {
    "IDLE_WAKEWORD": "Wake Standby",
    "LISTENING": "Listening",
    "STREAMING_AUDIO": "Sending Audio",
    "MODEL_SPEAKING": "AI Speaking",
    "BARGE_IN_FLUSH": "Interrupting",
    "ASYNC_TOOL_RUNNING": "Running Action",
    "FOLLOWUP_WINDOW": "Follow-Up",
}

_TONE_ACCENTS: dict[HudTone, tuple[int, int, int]] = {
    HudTone.IDLE: (56, 189, 248),
    HudTone.LISTENING: (52, 211, 153),
    HudTone.SPEAKING: (125, 211, 252),
    HudTone.WARN: (251, 191, 36),
    HudTone.ERROR: (248, 113, 113),
    HudTone.OFFLINE: (251, 191, 36),
}

_BAR_WEIGHTS: tuple[float, ...] = (0.42, 0.72, 1.0, 0.85, 0.96, 0.65, 0.38)
_FRIENDLY_TIER2_TITLES: dict[str, str] = {
    "notifications.reply": "Send Reply",
    "device.handoff": "Phone Handoff",
    "system.power": "Power Action",
    "clipboard.manage": "Clipboard Action",
    "input.dictate": "Send Dictation",
    "input.shortcut": "Keyboard Action",
    "ui.click": "Approve Click",
    "screen.find_text": "Approve Click",
    "system.control_center": "Quick Setting",
    "app.launch": "Open App",
    "app.focus": "Close App",
}


def _friendly_tier2_title(tool_name: str) -> str:
    label = _FRIENDLY_TIER2_TITLES.get(tool_name)
    if label:
        return f"Approval Required: {label}"
    return "Approval Required"


def _approval_voice_hint_text(approval: HudApprovalPrompt) -> str:
    """Return concise spoken confirm/cancel guidance for expanded approval cards."""
    if approval.kind == "tier2":
        return "Say Yes/Haan or No/Nahi"
    if approval.kind == "reminder":
        return "Say Snooze or Dismiss"
    return "Say Switch or Keep"


def _layout_approval_summary_lines(
    text: str,
    *,
    max_width_px: float,
    font: Any | None = None,
    max_lines: int = 2,
) -> list[str]:
    clean = " ".join(str(text or "").split())
    if not clean:
        return []
    if font is None:
        chars_per_line = max(24, int(max_width_px // 6.6))
        words = clean.split(" ")
        lines: list[str] = []
        current = ""
        for word in words:
            candidate = f"{current} {word}".strip() if current else word
            if len(candidate) <= chars_per_line:
                current = candidate
            else:
                if current:
                    lines.append(current)
                    current = word
                else:
                    lines.append(word[: chars_per_line - 1] + "…")
                    current = ""
            if len(lines) >= max_lines:
                return lines[:max_lines]
        if current and len(lines) < max_lines:
            lines.append(current)
        return lines[:max_lines]
    from PIL import Image, ImageDraw

    dummy_draw = ImageDraw.Draw(Image.new("RGBA", (1, 1)))
    return _wrap_caption_lines(dummy_draw, clean, font, int(max_width_px), max_lines=max_lines)
_SUBTITLE_TTL_S = 7.5
_COMPACT_W = 368
_COMPACT_H = 58
_SUBTITLE_W = 456
_SUBTITLE_H = 132
_APPROVAL_W = 468
_APPROVAL_H = 156


@dataclass(frozen=True, slots=True)
class HudApprovalPrompt:
    """Active confirmation challenge or ringing alarm inside the expanded Dynamic Island."""

    kind: Literal["tier2", "headphone", "reminder"]
    title: str
    summary: str
    request_id: str | None
    expires_at_mono: float
    ttl_seconds: float


@dataclass(frozen=True, slots=True)
class HudState:
    """Normalized live state backing both the renderer and desktop event loop."""

    connected: bool = False
    fsm_state: str = "IDLE_WAKEWORD"
    listening_mode: str = "wake_word"
    wake_phrase: str = "Hey OMNI"
    muted: bool = False
    paused: bool = False
    local_only: bool = False
    vision_mode: Literal["off", "screen", "camera"] = "off"
    vision_privacy_paused: bool = False
    vision_blocked_reason: str = ""
    vision_frames_sent: int = 0
    active_model: str = "gemini-3.8-live"
    ollama_model: str = "qwen2.5:3b"
    rms: float = 0.0
    bars: tuple[float, ...] = (0.20, 0.20, 0.20, 0.20, 0.20, 0.20, 0.20)
    subtitle_role: str = ""
    subtitle_text: str = ""
    subtitle_source: str = ""
    subtitle_updated_mono: float = 0.0
    approval: HudApprovalPrompt | None = None
    ringing_reminder_id: str | None = None
    next_timer_due_ms: int | None = None
    next_timer_label: str | None = None
    high_contrast: bool = False
    reduced_motion: bool = False
    error_note: str = ""


@dataclass(frozen=True, slots=True)
class HudHitRect:
    """Interactive clickable pill button bounds in 1x DIP coordinates."""

    action: str
    x0: int
    y0: int
    x1: int
    y1: int

    def contains(self, x: int, y: int) -> bool:
        """Return True if point (x, y) falls inside button bounds."""
        return self.x0 <= x <= self.x1 and self.y0 <= y <= self.y1


@dataclass(frozen=True, slots=True)
class HudGeometry:
    """Dynamic Island target dimensions and clickable button rectangles."""

    width: int
    height: int
    corner_radius: int
    mode: Literal["compact", "subtitle", "approval"]
    buttons: tuple[HudHitRect, ...]


@dataclass(frozen=True, slots=True)
class HudLayoutConfig:
    """Saved desktop HUD overlay position and accessibility preferences."""

    anchor: str = "top_center"
    x: int | None = None
    y: int | None = None
    high_contrast: bool = False
    visible: bool = True


def _merge_caption(prev: str, incoming: str) -> str:
    old = prev.strip()
    inc = incoming.strip()
    if not inc:
        return old
    if not old or inc == old:
        return inc
    if len(old) >= 4 and inc.startswith(old):
        return inc
    if len(inc) >= 6 and old.endswith(inc):
        return old
    max_ov = min(len(old), len(inc))
    for k in range(max_ov, 5, -1):
        if old.endswith(inc[:k]):
            return old + inc[k:]
    return f"{old} {inc}" if old[-1] in ".!?" else f"{old} {inc}"


def build_approval_action_payload(
    approval: HudApprovalPrompt,
    *,
    approved: bool,
) -> dict[str, Any]:
    """Translate an expanded Dynamic Island banner button press into a /ws/ui command."""
    if approval.kind == "tier2":
        return {"type": "tier2_response", "approved": approved}
    if approval.kind == "reminder":
        if approved:
            return {
                "type": "snooze_reminder",
                "reminderId": approval.request_id,
                "minutes": 5,
            }
        return {
            "type": "dismiss_reminder",
            "reminderId": approval.request_id,
        }
    return {
        "type": "headphone_response",
        "approved": approved,
        "requestId": approval.request_id,
    }


def _compute_next_soon_timer(
    reminders: Any,
    *,
    now_epoch_ms: int | None = None,
) -> tuple[int | None, str | None]:
    if not isinstance(reminders, list):
        return None, None
    now_ms = int(time.time() * 1000) if now_epoch_ms is None else now_epoch_ms
    soonest_ms: int | None = None
    for item in reminders:
        if not isinstance(item, Mapping):
            continue
        status = str(item.get("status") or "scheduled")
        if status not in {"scheduled", "snoozed"}:
            continue
        raw_due = item.get("dueEpochMs")
        if not isinstance(raw_due, (int, float)) or isinstance(raw_due, bool):
            continue
        due_ms = int(raw_due)
        delta_ms = due_ms - now_ms
        if -5_000 <= delta_ms <= 600_000 and (soonest_ms is None or due_ms < soonest_ms):
            soonest_ms = due_ms
    if soonest_ms is None:
        return None, None
    rem_s = max(0, (soonest_ms - now_ms) // 1000)
    return soonest_ms, f"{rem_s // 60:02d}:{rem_s % 60:02d}"


def classify_hud_tone_and_label(state: HudState) -> tuple[HudTone, str, str]:
    """Compute semantic tone, headline status label, and concise sublabel."""
    if not state.connected:
        return HudTone.ERROR, "Reconnecting...", "Core Hub offline"
    if state.approval is not None:
        if state.approval.kind == "tier2":
            return HudTone.WARN, "Approval Required", state.active_model or "OMNI-VOICE"
        if state.approval.kind == "reminder":
            return HudTone.WARN, "Alarm Ringing", state.approval.summary[:36] or "Reminder"
        return HudTone.IDLE, "Headphones Ready", state.active_model or "OMNI-VOICE"
    if state.next_timer_label:
        return HudTone.WARN, f"Timer {state.next_timer_label}", state.active_model or "OMNI-VOICE"
    if state.muted:
        engine = state.ollama_model if state.local_only else (state.active_model or "Gemini Live")
        return HudTone.WARN, "Mic Muted", engine
    if state.vision_mode != "off" and state.vision_privacy_paused:
        return HudTone.WARN, "Privacy Paused", "Sensitive window hidden"
    fsm = state.fsm_state or "IDLE_WAKEWORD"
    vision_sub = (
        "Screen Live · 1 FPS"
        if state.vision_mode == "screen"
        else ("Phone Camera Live" if state.vision_mode == "camera" else "")
    )
    if state.paused and fsm == "IDLE_WAKEWORD":
        engine = state.ollama_model if state.local_only else (state.active_model or "Gemini Live")
        return HudTone.IDLE, "Paused", engine
    label = _FSM_LABELS.get(fsm, fsm)
    if state.local_only:
        sub = (
            f'Say "{state.wake_phrase.strip()}"'
            if (
                fsm == "IDLE_WAKEWORD"
                and state.listening_mode == "wake_word"
                and state.wake_phrase.strip()
                and not vision_sub
            )
            else f"Offline ({state.ollama_model or 'Ollama'})"
        )
        tone = HudTone.LISTENING if fsm in {"LISTENING", "STREAMING_AUDIO"} else HudTone.OFFLINE
        return tone, label, sub
    if fsm == "MODEL_SPEAKING":
        return HudTone.SPEAKING, label, vision_sub or (state.active_model or "Gemini Live")
    if fsm in {"LISTENING", "STREAMING_AUDIO", "FOLLOWUP_WINDOW"}:
        return HudTone.LISTENING, label, vision_sub or (state.active_model or "Gemini Live")
    if fsm == "BARGE_IN_FLUSH":
        return HudTone.WARN, label, vision_sub or (state.active_model or "Gemini Live")
    if fsm == "ASYNC_TOOL_RUNNING":
        return HudTone.IDLE, label, vision_sub or (state.active_model or "Gemini Live")
    if (
        fsm == "IDLE_WAKEWORD"
        and state.listening_mode == "wake_word"
        and state.wake_phrase.strip()
        and not vision_sub
    ):
        return HudTone.IDLE, label, f'Say "{state.wake_phrase.strip()}"'
    return HudTone.IDLE, label, vision_sub or (state.active_model or "Gemini Live")


def reduce_hud_event(
    state: HudState,
    payload: Mapping[str, Any],
    *,
    now_mono: float | None = None,
) -> HudState:
    """Pure state transition reducing /ws/ui or /health JSON messages into HudState."""
    now = time.monotonic() if now_mono is None else float(now_mono)
    ev_type = str(payload.get("type") or "")

    if ev_type == "disconnected":
        return replace(state, connected=False, rms=0.0, error_note=str(payload.get("reason") or ""))

    if ev_type == "rms":
        fsm = str(payload.get("fsmState") or state.fsm_state)
        return replace(
            state,
            connected=True,
            fsm_state=fsm,
            rms=max(0.0, float(payload.get("rms") or 0.0)),
        )

    if ev_type in {"transcript", "transcript_final"}:
        role = str(payload.get("role") or "assistant").upper()
        src = str(payload.get("source") or "Live")
        txt = str(payload.get("text") or "").strip()
        if not txt:
            return state
        merged = (
            _merge_caption(state.subtitle_text, txt)
            if state.subtitle_role == role and (now - state.subtitle_updated_mono) < 4.5
            else txt
        )
        return replace(
            state,
            connected=True,
            subtitle_role=role,
            subtitle_text=merged,
            subtitle_source=src,
            subtitle_updated_mono=now,
        )

    if ev_type == "tool_event":
        tool_name = str(payload.get("toolName") or "Action")
        ok = bool(payload.get("ok", True))
        msg = f"{tool_name} completed" if ok else f"{tool_name} blocked"
        return replace(
            state,
            connected=True,
            subtitle_role="ACTION",
            subtitle_text=msg,
            subtitle_source="Computer Action" if ok else "Blocked",
            subtitle_updated_mono=now,
        )

    if ev_type == "tier2_challenge":
        ttl = max(1.0, float(payload.get("ttlSeconds") or 15.0))
        tool = str(payload.get("toolName") or "action")
        summary = str(payload.get("summary") or "Confirm this action?")
        return replace(
            state,
            connected=True,
            approval=HudApprovalPrompt(
                kind="tier2",
                title=_friendly_tier2_title(tool),
                summary=summary,
                request_id=None,
                expires_at_mono=now + ttl,
                ttl_seconds=ttl,
            ),
        )

    if ev_type == "tier2_resolved":
        if state.approval and state.approval.kind == "tier2":
            return replace(state, connected=True, approval=None)
        return replace(state, connected=True)

    if ev_type == "headphone_switch_prompt":
        dev_name = str(payload.get("deviceName") or "Headphones")
        prompt = str(payload.get("prompt") or f"Switch audio to {dev_name}?")
        req_id = str(payload.get("requestId") or "").strip() or None
        return replace(
            state,
            connected=True,
            approval=HudApprovalPrompt(
                kind="headphone",
                title="Headphones Connected",
                summary=prompt,
                request_id=req_id,
                expires_at_mono=now + 20.0,
                ttl_seconds=20.0,
            ),
        )

    if ev_type == "headphone_switch_resolved":
        if state.approval and state.approval.kind == "headphone":
            return replace(state, connected=True, approval=None)
        return replace(state, connected=True)

    if ev_type == "reminder_fired":
        rem = payload.get("reminder")
        if isinstance(rem, Mapping) and not payload.get("focusSuppressed"):
            rid = str(rem.get("reminderId") or "").strip() or None
            rtitle = str(rem.get("title") or "Reminder").strip() or "Reminder"
            rkind = str(rem.get("kind") or "reminder").title()
            if state.approval is None or state.approval.kind != "tier2":
                return replace(
                    state,
                    connected=True,
                    ringing_reminder_id=rid,
                    approval=HudApprovalPrompt(
                        kind="reminder",
                        title=f"{rkind} Ringing",
                        summary=rtitle,
                        request_id=rid,
                        expires_at_mono=now + 300.0,
                        ttl_seconds=300.0,
                    ),
                )
        return replace(state, connected=True)

    # Initial/enriched state_snapshot or /health JSON
    raw_vm = str(payload.get("visionMode") or state.vision_mode).strip().lower()
    norm_vm: Literal["off", "screen", "camera"] = (
        "screen" if raw_vm == "screen" else ("camera" if raw_vm == "camera" else "off")
    )
    raw_lm = str(payload.get("listeningMode") or "").strip().lower()
    raw_wp = str(payload.get("wakePhrase") or "").strip()
    next_state = replace(
        state,
        connected=True,
        fsm_state=str(payload.get("fsmState") or state.fsm_state),
        listening_mode=(
            raw_lm if raw_lm in {"wake_word", "direct_talk"} else state.listening_mode
        ),
        wake_phrase=raw_wp[:48] if raw_wp else state.wake_phrase,
        muted=bool(payload.get("muted", state.muted)),
        paused=bool(payload.get("paused", state.paused)),
        local_only=bool(
            payload.get("localOnly", False)
            or str(payload.get("circuitState") or "") == "OPEN"
        ),
        vision_mode=norm_vm,
        vision_privacy_paused=bool(
            payload.get("visionPrivacyPaused", state.vision_privacy_paused)
        ),
        vision_blocked_reason=str(
            payload.get("visionBlockedReason") or ""
        )
        if "visionBlockedReason" in payload
        else state.vision_blocked_reason,
        vision_frames_sent=int(payload.get("visionFramesSent", state.vision_frames_sent) or 0),
        active_model=str(
            payload.get("activeModel") or payload.get("primaryModel") or state.active_model
        ),
        ollama_model=str(payload.get("ollamaModel") or state.ollama_model),
        rms=max(0.0, float(payload.get("rms", state.rms) or 0.0)),
    )

    a11y = payload.get("accessibility")
    if isinstance(a11y, Mapping):
        next_state = replace(
            next_state,
            high_contrast=bool(a11y.get("highContrast", next_state.high_contrast)),
        )

    if "pendingTier2" in payload:
        t2 = payload.get("pendingTier2")
        if isinstance(t2, Mapping):
            ttl = max(1.0, float(t2.get("ttlSeconds") or 15.0))
            tool = str(t2.get("toolName") or "action")
            next_state = replace(
                next_state,
                approval=HudApprovalPrompt(
                    kind="tier2",
                    title=_friendly_tier2_title(tool),
                    summary=str(t2.get("summary") or "Confirm action?"),
                    request_id=None,
                    expires_at_mono=now + ttl,
                    ttl_seconds=ttl,
                ),
            )
        elif next_state.approval and next_state.approval.kind == "tier2":
            next_state = replace(next_state, approval=None)

    if "pendingHeadphoneSwitch" in payload:
        hp = payload.get("pendingHeadphoneSwitch")
        if isinstance(hp, Mapping):
            dev_name = str(hp.get("deviceName") or "Headphones")
            next_state = replace(
                next_state,
                approval=HudApprovalPrompt(
                    kind="headphone",
                    title="Headphones Connected",
                    summary=str(hp.get("prompt") or f"Switch audio to {dev_name}?"),
                    request_id=str(hp.get("requestId") or "").strip() or None,
                    expires_at_mono=now + 20.0,
                    ttl_seconds=20.0,
                ),
            )
        elif next_state.approval and next_state.approval.kind == "headphone":
            next_state = replace(next_state, approval=None)

    if "activeReminders" in payload:
        due_ms, due_lbl = _compute_next_soon_timer(payload.get("activeReminders"))
        next_state = replace(
            next_state,
            next_timer_due_ms=due_ms,
            next_timer_label=due_lbl,
        )

    if "ringingReminder" in payload:
        rr = payload.get("ringingReminder")
        if isinstance(rr, Mapping):
            rid = str(rr.get("reminderId") or "").strip() or None
            rtitle = str(rr.get("title") or "Reminder").strip() or "Reminder"
            rkind = str(rr.get("kind") or "reminder").title()
            next_state = replace(next_state, ringing_reminder_id=rid)
            if next_state.approval is None or next_state.approval.kind != "tier2":
                next_state = replace(
                    next_state,
                    approval=HudApprovalPrompt(
                        kind="reminder",
                        title=f"{rkind} Ringing",
                        summary=rtitle,
                        request_id=rid,
                        expires_at_mono=now + 300.0,
                        ttl_seconds=300.0,
                    ),
                )
        else:
            next_state = replace(next_state, ringing_reminder_id=None)
            if next_state.approval and next_state.approval.kind == "reminder":
                next_state = replace(next_state, approval=None)

    recent_t = payload.get("recentTranscripts")
    if isinstance(recent_t, list) and recent_t:
        last_item = recent_t[-1]
        if isinstance(last_item, Mapping):
            txt = str(last_item.get("text") or "").strip()
            if txt:
                next_state = replace(
                    next_state,
                    subtitle_role=str(last_item.get("role") or "assistant").upper(),
                    subtitle_text=txt,
                    subtitle_source=str(last_item.get("source") or "Live"),
                    subtitle_updated_mono=now,
                )
    return next_state


def advance_hud_visuals(
    state: HudState,
    *,
    now_mono: float | None = None,
) -> HudState:
    """Advance acoustic bar animation and prune expired captions/confirmations."""
    now = time.monotonic() if now_mono is None else float(now_mono)
    next_state = state

    if (
        next_state.approval is not None
        and now >= next_state.approval.expires_at_mono
    ):
        next_state = replace(next_state, approval=None)

    if (
        next_state.subtitle_text
        and next_state.subtitle_updated_mono > 0.0
        and (now - next_state.subtitle_updated_mono) >= _SUBTITLE_TTL_S
    ):
        next_state = replace(
            next_state,
            subtitle_text="",
            subtitle_role="",
            subtitle_source="",
            subtitle_updated_mono=0.0,
        )

    speaking = next_state.fsm_state == "MODEL_SPEAKING"
    norm = 0.0 if next_state.muted or not next_state.connected else min(
        1.0, max(0.0, next_state.rms / 1700.0)
    )
    if next_state.muted or not next_state.connected:
        target_bars = tuple(0.18 for _ in _BAR_WEIGHTS)
    elif speaking:
        phase = now * 6.5
        target_bars = tuple(
            min(
                1.0,
                max(
                    0.22,
                    0.26
                    + (0.58 * (0.5 + 0.5 * math.sin(phase + idx * 0.85))) * w
                    if not next_state.reduced_motion
                    else 0.62 * w,
                ),
            )
            for idx, w in enumerate(_BAR_WEIGHTS)
        )
    elif norm > 0.03:
        target_bars = tuple(min(1.0, 0.20 + 0.80 * norm * w) for w in _BAR_WEIGHTS)
    else:
        target_bars = tuple(0.22 for _ in _BAR_WEIGHTS)

    if next_state.reduced_motion:
        smoothed = target_bars
    else:
        smoothed = tuple(
            round(old * 0.45 + tgt * 0.55, 3)
            for old, tgt in zip(next_state.bars, target_bars, strict=True)
        )
    return replace(next_state, bars=smoothed)


def compute_hud_geometry(state: HudState) -> HudGeometry:
    """Compute Dynamic Island dimensions and hit-test rectangles for current state."""
    if state.approval is not None:
        w, h, r = _APPROVAL_W, _APPROVAL_H, 24
        mode: Literal["compact", "subtitle", "approval"] = "approval"
    elif state.subtitle_text.strip():
        w, h, r = _SUBTITLE_W, _SUBTITLE_H, 24
        mode = "subtitle"
    else:
        w, h, r = _COMPACT_W, _COMPACT_H, 28
        mode = "compact"

    # Top row interactive circular buttons on right edge (36x36 inside 58px header)
    btn_sz = 36
    top_y0 = 11
    listen_x1 = w - 12
    listen_x0 = listen_x1 - btn_sz
    mute_x1 = listen_x0 - 6
    mute_x0 = mute_x1 - btn_sz
    vision_x1 = mute_x0 - 6
    vision_x0 = vision_x1 - btn_sz
    listen_action = "interrupt" if state.fsm_state == "MODEL_SPEAKING" else "listen"

    buttons: list[HudHitRect] = [
        HudHitRect("vision", vision_x0, top_y0, vision_x1, top_y0 + btn_sz),
        HudHitRect("mute", mute_x0, top_y0, mute_x1, top_y0 + btn_sz),
        HudHitRect(listen_action, listen_x0, top_y0, listen_x1, top_y0 + btn_sz),
    ]

    if mode == "approval":
        pad_x = 14
        gap_x = 10
        btn_h = 38
        btn_y1 = h - 12
        btn_y0 = btn_y1 - btn_h
        half_w = (w - (pad_x * 2) - gap_x) // 2
        buttons.append(HudHitRect("approve", pad_x, btn_y0, pad_x + half_w, btn_y1))
        buttons.append(
            HudHitRect("cancel", pad_x + half_w + gap_x, btn_y0, w - pad_x, btn_y1)
        )

    return HudGeometry(width=w, height=h, corner_radius=r, mode=mode, buttons=tuple(buttons))


def hit_test_hud(geometry: HudGeometry, x: int, y: int) -> str | None:
    """Return interactive button action at (x, y) or None for drag/window region."""
    for btn in geometry.buttons:
        if btn.contains(x, y):
            return btn.action
    return None


def compute_anchor_origin(
    anchor: str,
    width: int,
    height: int,
    work_area: tuple[int, int, int, int],
    *,
    custom_x: int | None = None,
    custom_y: int | None = None,
) -> tuple[int, int]:
    """Compute top-left pixel origin inside monitor work_area=(left, top, right, bottom)."""
    left, top, right, bottom = work_area
    margin = 14
    if anchor == "custom" and custom_x is not None and custom_y is not None:
        return clamp_to_work_area(custom_x, custom_y, width, height, work_area)
    if anchor == "top_right":
        x = right - width - margin
        y = top + margin
    elif anchor == "bottom_right":
        x = right - width - margin
        y = bottom - height - margin
    else:
        x = left + (right - left - width) // 2
        y = top + margin
    return clamp_to_work_area(x, y, width, height, work_area)


def clamp_to_work_area(
    x: int,
    y: int,
    width: int,
    height: int,
    work_area: tuple[int, int, int, int],
) -> tuple[int, int]:
    """Clamp window origin strictly within visible desktop monitor bounds."""
    left, top, right, bottom = work_area
    max_x = max(left, right - width)
    max_y = max(top, bottom - height)
    return min(max(x, left), max_x), min(max(y, top), max_y)


def compute_dpi_scale(dpi: int | float) -> float:
    """Convert Win32 DPI (96 == 1.0x) into a safe scale multiplier."""
    try:
        val = float(dpi)
    except (TypeError, ValueError):
        return 1.0
    if not math.isfinite(val) or val <= 0.0:
        return 1.0
    return max(1.0, min(4.0, val / 96.0))


def compute_scaled_hud_size(geom: HudGeometry, dpi_scale: float) -> tuple[int, int]:
    """Compute physical pixel HUD surface dimensions from 1x DIP geometry."""
    eff = float(dpi_scale) if math.isfinite(dpi_scale) and dpi_scale > 0.0 else 1.0
    eff = max(1.0, min(4.0, eff))
    return max(1, round(geom.width * eff)), max(1, round(geom.height * eff))


def physical_to_logical_point(
    lx: int | float,
    ly: int | float,
    dpi_scale: float,
) -> tuple[int, int]:
    """Convert physical client pointer coordinates into 1x logical DIP coordinates."""
    eff = float(dpi_scale) if math.isfinite(dpi_scale) and dpi_scale > 0.0 else 1.0
    eff = max(1.0, min(4.0, eff))
    return round(float(lx) / eff), round(float(ly) / eff)


def compute_dpi_changed_layout(
    *,
    new_dpi: int | float,
    geom: HudGeometry,
    anchor: str,
    work_area: tuple[int, int, int, int],
    suggested_rect: tuple[int, int, int, int] | None = None,
) -> tuple[float, tuple[int, int], tuple[int, int]]:
    """Compute updated DPI scale, physical dimensions, and origin on WM_DPICHANGED."""
    new_scale = compute_dpi_scale(new_dpi)
    phys_w, phys_h = compute_scaled_hud_size(geom, new_scale)
    if anchor == "custom" and suggested_rect is not None:
        origin = clamp_to_work_area(
            suggested_rect[0],
            suggested_rect[1],
            phys_w,
            phys_h,
            work_area,
        )
    else:
        origin = compute_anchor_origin(anchor, phys_w, phys_h, work_area)
    return new_scale, (phys_w, phys_h), origin


class HudLayoutStore:
    """Persistent atomic JSON store for HUD position and contrast preferences."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> HudLayoutConfig:
        """Load persisted layout or return clean defaults on missing/corrupt data."""
        if not self._path.is_file():
            return HudLayoutConfig()
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:
            return HudLayoutConfig()
        if not isinstance(raw, dict):
            return HudLayoutConfig()
        anchor_raw = str(raw.get("anchor") or "top_center")
        anchor = anchor_raw if anchor_raw in _DEFAULT_ANCHORS else "top_center"
        x_val = raw.get("x")
        y_val = raw.get("y")
        return HudLayoutConfig(
            anchor=anchor,
            x=int(x_val) if isinstance(x_val, int) else None,
            y=int(y_val) if isinstance(y_val, int) else None,
            high_contrast=bool(raw.get("high_contrast", False)),
            visible=bool(raw.get("visible", True)),
        )

    def save(self, cfg: HudLayoutConfig) -> None:
        """Persist HUD layout atomically via temporary file replacement."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        payload = {
            "anchor": cfg.anchor,
            "x": cfg.x,
            "y": cfg.y,
            "high_contrast": cfg.high_contrast,
            "visible": cfg.visible,
        }
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self._path)


FontHandle = ImageFont.FreeTypeFont | ImageFont.ImageFont
_FONT_CACHE: dict[tuple[int, bool, bool], FontHandle] = {}
_BACKDROP_CACHE: dict[tuple[int, int, int, tuple[int, int, int], bool, int], Image.Image] = {}


def _contains_indic_script(text: str) -> bool:
    """Return True if text contains Devanagari or other Indic script characters."""
    return any(0x0900 <= ord(ch) <= 0x0DFF for ch in text)


def _load_ui_font(
    px_size: int,
    *,
    bold: bool = False,
    indic: bool = False,
) -> FontHandle:
    key = (px_size, bold, indic)
    cached = _FONT_CACHE.get(key)
    if cached is not None:
        return cached
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    font: FontHandle | None = None
    if indic:
        indic_candidates: list[tuple[str, int]] = (
            [
                ("Nirmala.ttc", 1),
                ("Nirmala.ttc", 0),
                ("NirmalaB.ttf", 0),
                ("Nirmala.ttf", 0),
                ("mangalb.ttf", 0),
                ("mangal.ttf", 0),
                ("NotoSansDevanagari-Bold.ttf", 0),
                ("NotoSansDevanagari-Regular.ttf", 0),
            ]
            if bold
            else [
                ("Nirmala.ttc", 0),
                ("Nirmala.ttf", 0),
                ("mangal.ttf", 0),
                ("NotoSansDevanagari-Regular.ttf", 0),
            ]
        )
        for fname, face_idx in indic_candidates:
            fp = win_fonts / fname
            if fp.is_file():
                with contextlib.suppress(Exception):
                    font = ImageFont.truetype(str(fp), px_size, index=face_idx)
                    break
    if font is None:
        candidates = (
            ["segoeuib.ttf", "SegUIVar.ttf", "segoeui.ttf"]
            if bold
            else ["SegUIVar.ttf", "segoeui.ttf", "arial.ttf"]
        )
        for fname in candidates:
            fp = win_fonts / fname
            if fp.is_file():
                with contextlib.suppress(Exception):
                    font = ImageFont.truetype(str(fp), px_size)
                    break
    if font is None:
        font = ImageFont.load_default()
    _FONT_CACHE[key] = font
    return font


def _get_cached_glass_backdrop(
    w_px: int,
    h_px: int,
    rad: int,
    accent: tuple[int, int, int],
    high_contrast: bool,
    s: int,
) -> Image.Image:
    """Return cached 3-layer Obsidian Spatial Glass backdrop with pre-blurred Aurora bloom."""
    key = (w_px, h_px, rad, accent, high_contrast, s)
    cached = _BACKDROP_CACHE.get(key)
    if cached is not None:
        return cached.copy()

    if high_contrast:
        bg_fill = (8, 10, 14, 252)
        border_col = (255, 255, 255, 232)
        rim_col = (255, 255, 255, 0)
    else:
        bg_fill = (10, 14, 24, 238)
        border_col = (accent[0], accent[1], accent[2], 148)
        rim_col = (255, 255, 255, 58)

    base_img = Image.new("RGBA", (w_px, h_px), (0, 0, 0, 0))
    base_draw = ImageDraw.Draw(base_img)
    pad = 1 * s
    base_draw.rounded_rectangle(
        [pad, pad, w_px - pad - 1, h_px - pad - 1],
        radius=rad,
        fill=bg_fill,
        outline=border_col,
        width=max(1, round(1.5 * s)),
    )
    if not high_contrast:
        base_draw.rounded_rectangle(
            [pad + s, pad + s, w_px - pad - 1 - s, h_px - pad - 1 - s],
            radius=max(2, rad - s),
            outline=(255, 255, 255, 20),
            width=max(1, s),
        )
        aurora_layer = Image.new("RGBA", (w_px, h_px), (0, 0, 0, 0))
        aurora_draw = ImageDraw.Draw(aurora_layer)
        aurora_draw.ellipse(
            [-14 * s, -22 * s, 98 * s, 68 * s],
            fill=(accent[0], accent[1], accent[2], 44),
        )
        aurora_draw.ellipse(
            [w_px - 96 * s, h_px - 56 * s, w_px + 18 * s, h_px + 20 * s],
            fill=(129, 140, 248, 36),
        )
        aurora_layer = aurora_layer.filter(ImageFilter.GaussianBlur(radius=16 * s))
        pill_mask = Image.new("L", (w_px, h_px), 0)
        ImageDraw.Draw(pill_mask).rounded_rectangle(
            [pad, pad, w_px - pad - 1, h_px - pad - 1],
            radius=rad,
            fill=255,
        )
        masked_aurora = Image.new("RGBA", (w_px, h_px), (0, 0, 0, 0))
        masked_aurora.paste(aurora_layer, (0, 0), mask=pill_mask)
        base_img = Image.alpha_composite(base_img, masked_aurora)
    if rim_col[3] > 0:
        ImageDraw.Draw(base_img).line(
            [(pad + rad, pad + s * 2), (w_px - pad - rad - 1, pad + s * 2)],
            fill=rim_col,
            width=max(1, s),
        )

    if len(_BACKDROP_CACHE) >= 24:
        _BACKDROP_CACHE.pop(next(iter(_BACKDROP_CACHE)))
    _BACKDROP_CACHE[key] = base_img
    return base_img.copy()


def _wrap_caption_lines(
    draw: ImageDraw.ImageDraw,
    text: str,
    font: FontHandle,
    max_width: int,
    *,
    max_lines: int = 2,
) -> list[str]:
    words = text.strip().split()
    if not words:
        return []
    lines: list[str] = []
    cur = words[0]
    for word in words[1:]:
        candidate = f"{cur} {word}"
        if draw.textlength(candidate, font=font) <= max_width:
            cur = candidate
        else:
            lines.append(cur)
            cur = word
            if len(lines) >= max_lines - 1:
                break
    consumed = len(" ".join(lines).split()) if lines else 0
    rest_words = words[consumed:] if lines else words
    last_line = " ".join(rest_words)
    if draw.textlength(last_line, font=font) > max_width:
        while len(last_line) > 3 and draw.textlength(last_line + "...", font=font) > max_width:
            last_line = last_line[:-1].rstrip()
        last_line = last_line + "..."
    lines.append(last_line)
    return lines[:max_lines]


def _draw_vector_icon(
    draw: ImageDraw.ImageDraw,
    kind: str,
    cx: float,
    cy: float,
    r: float,
    color: tuple[int, int, int, int],
    s: int,
) -> None:
    sw = max(2, round(1.8 * s))
    if kind in {"mute", "muted"}:
        mw = r * 0.42
        mh = r * 0.66
        draw.rounded_rectangle(
            [cx - mw, cy - mh - r * 0.10, cx + mw, cy + r * 0.14],
            radius=max(2, round(mw)),
            outline=color,
            width=sw,
        )
        draw.arc(
            [cx - r * 0.68, cy - r * 0.25, cx + r * 0.68, cy + r * 0.58],
            start=0,
            end=180,
            fill=color,
            width=sw,
        )
        draw.line([(cx, cy + r * 0.58), (cx, cy + r * 0.88)], fill=color, width=sw)
        if kind == "muted":
            draw.line(
                [(cx - r * 0.72, cy + r * 0.72), (cx + r * 0.72, cy - r * 0.72)],
                fill=(248, 113, 113, 255),
                width=max(2, round(2.2 * s)),
            )
    elif kind == "pause":
        bar_w = max(2, round(r * 0.24))
        gap = r * 0.26
        bh = r * 0.56
        draw.rounded_rectangle(
            [cx - gap - bar_w, cy - bh, cx - gap, cy + bh],
            radius=max(1, bar_w // 2),
            fill=color,
        )
        draw.rounded_rectangle(
            [cx + gap, cy - bh, cx + gap + bar_w, cy + bh],
            radius=max(1, bar_w // 2),
            fill=color,
        )
    elif kind == "play":
        pts = [
            (cx - r * 0.34, cy - r * 0.52),
            (cx - r * 0.34, cy + r * 0.52),
            (cx + r * 0.58, cy),
        ]
        draw.polygon(pts, fill=color)
    elif kind == "stop":
        box = r * 0.44
        draw.rounded_rectangle(
            [cx - box, cy - box, cx + box, cy + box],
            radius=max(2, round(2 * s)),
            fill=color,
        )
    elif kind in {"vision_off", "vision_live", "vision_priv"}:
        mw = r * 0.80
        mh = r * 0.54
        draw.rounded_rectangle(
            [cx - mw, cy - mh - r * 0.14, cx + mw, cy + mh - r * 0.14],
            radius=max(2, round(2.2 * s)),
            outline=color,
            width=sw,
        )
        draw.line(
            [(cx - r * 0.40, cy + mh + r * 0.22), (cx + r * 0.40, cy + mh + r * 0.22)],
            fill=color,
            width=sw,
        )
        if kind == "vision_live":
            dot_r = max(2, round(r * 0.24))
            draw.ellipse(
                [cx - dot_r, cy - r * 0.14 - dot_r, cx + dot_r, cy - r * 0.14 + dot_r],
                fill=color,
            )
        elif kind == "vision_priv":
            draw.line(
                [(cx - r * 0.65, cy + r * 0.55), (cx + r * 0.65, cy - r * 0.65)],
                fill=(251, 191, 36, 255),
                width=max(2, round(2.0 * s)),
            )


def render_hud_surface(
    state: HudState,
    *,
    hover_action: str | None = None,
    pressed_action: str | None = None,
    scale: int = 2,
    dpi_scale: float = 1.0,
    now_mono: float | None = None,
) -> tuple[Image.Image, HudGeometry]:
    """Render supersampled Spatial Dark Glassmorphism HUD surface and hit-test map."""
    now = time.monotonic() if now_mono is None else float(now_mono)
    geom = compute_hud_geometry(state)
    eff_dpi = (
        max(1.0, min(4.0, float(dpi_scale)))
        if math.isfinite(dpi_scale) and dpi_scale > 0.0
        else 1.0
    )
    min_super = math.ceil(eff_dpi) if eff_dpi.is_integer() else math.ceil(eff_dpi) + 1
    s = max(1, min(4, max(scale, min_super)))
    w_px = geom.width * s
    h_px = geom.height * s

    tone, headline, subline = classify_hud_tone_and_label(state)
    accent = _TONE_ACCENTS.get(tone, (56, 189, 248))

    # 3-Layer Obsidian Spatial Glass surface + specular top rim (pre-blurred & cached!)
    if state.high_contrast:
        text_primary = (255, 255, 255, 255)
        text_muted = (226, 232, 240, 255)
    else:
        text_primary = (248, 250, 252, 255)
        text_muted = (165, 177, 198, 255)

    rad = geom.corner_radius * s
    base_img = _get_cached_glass_backdrop(
        w_px, h_px, rad, accent, state.high_contrast, s
    )
    overlay_img = Image.new("RGBA", (w_px, h_px), (0, 0, 0, 0))
    overlay_draw = ImageDraw.Draw(overlay_img)
    fg_img = Image.new("RGBA", (w_px, h_px), (0, 0, 0, 0))
    draw = ImageDraw.Draw(fg_img)

    # Top header row (y: 0 .. 58) — Breathing multi-ring Aurora orb
    orb_cx = 28 * s
    orb_cy = 29 * s
    breath = (
        0.0
        if state.reduced_motion
        else 0.08 * (0.5 + 0.5 * math.sin(now * 2.4))
    )
    orb_scale = 1.0 + (
        0.0
        if state.reduced_motion
        else min(0.20, state.rms / 9000.0) + breath
    )
    outer_r = round(17 * s * orb_scale)
    halo_r = round(13 * s * orb_scale)
    core_r = round(5.5 * s)
    overlay_draw.ellipse(
        [orb_cx - outer_r, orb_cy - outer_r, orb_cx + outer_r, orb_cy + outer_r],
        fill=(129, 140, 248, 26),
    )
    overlay_draw.ellipse(
        [orb_cx - halo_r, orb_cy - halo_r, orb_cx + halo_r, orb_cy + halo_r],
        fill=(accent[0], accent[1], accent[2], 52),
        outline=(accent[0], accent[1], accent[2], 210),
        width=max(1, round(1.5 * s)),
    )
    draw.ellipse(
        [orb_cx - core_r, orb_cy - core_r, orb_cx + core_r, orb_cy + core_r],
        fill=(accent[0], accent[1], accent[2], 255),
    )
    spec_r = max(1, round(2.1 * s))
    draw.ellipse(
        [
            orb_cx - spec_r - round(1.4 * s),
            orb_cy - spec_r - round(1.4 * s),
            orb_cx + spec_r - round(1.4 * s),
            orb_cy + spec_r - round(1.4 * s),
        ],
        fill=(255, 255, 255, 195),
    )

    if geom.mode == "approval" and state.approval is not None and state.approval.kind == "tier2":
        display_subline = _approval_voice_hint_text(state.approval)
    else:
        display_subline = subline
    f_title = _load_ui_font(
        round(13.5 * s),
        bold=True,
        indic=_contains_indic_script(headline),
    )
    f_sub = _load_ui_font(
        round(10.5 * s),
        bold=False,
        indic=_contains_indic_script(display_subline),
    )
    f_badge = _load_ui_font(round(10 * s), bold=True)
    caption_has_indic = _contains_indic_script(state.subtitle_text)
    f_caption = _load_ui_font(
        round(12 * s),
        bold=False,
        indic=caption_has_indic,
    )

    text_x = 52 * s
    draw.text((text_x, 12 * s), headline, font=f_title, fill=text_primary)
    draw.text((text_x, 31 * s), display_subline[:28], font=f_sub, fill=text_muted)

    # 9 smoothly interpolated rounded equalizer bars derived from 7-tuple state.bars
    header_buttons = [
        btn for btn in geom.buttons if btn.action in {"vision", "mute", "listen", "interrupt"}
    ]
    leftmost_btn_x = min((btn.x0 for btn in header_buttons), default=geom.width - 12)
    wave_right = (leftmost_btn_x - 10) * s
    raw_bars = state.bars if state.bars else (0.20,) * 7
    n_visual = 9
    interp_bars: list[float] = []
    if len(raw_bars) == 1:
        interp_bars = [raw_bars[0]] * n_visual
    else:
        max_src = len(raw_bars) - 1
        for i in range(n_visual):
            pos = (i / (n_visual - 1)) * max_src
            lo = int(math.floor(pos))
            hi = min(max_src, lo + 1)
            frac = pos - lo
            val = raw_bars[lo] * (1.0 - frac) + raw_bars[hi] * frac
            if not state.reduced_motion and not state.muted and state.connected:
                ripple = 0.04 * math.sin(now * 4.2 + i * 0.65)
                val = val + ripple
            interp_bars.append(min(1.0, max(0.18, val)))
    bar_w = max(2, round(2.2 * s))
    bar_gap = max(2, round(2.0 * s))
    wave_w = n_visual * bar_w + (n_visual - 1) * bar_gap
    wave_x0 = wave_right - wave_w
    max_bar_h = 22 * s
    for idx, amp in enumerate(interp_bars):
        bx0 = wave_x0 + idx * (bar_w + bar_gap)
        bh = max(4 * s, round(max_bar_h * amp))
        by0 = orb_cy - bh // 2
        draw.rounded_rectangle(
            [bx0, by0, bx0 + bar_w, by0 + bh],
            radius=max(1, bar_w // 2),
            fill=(accent[0], accent[1], accent[2], 240 if not state.muted else 112),
        )

    # Interactive control buttons in header
    for btn in header_buttons:
        is_hover = hover_action == btn.action
        is_press = pressed_action == btn.action
        x0, y0, x1, y1 = btn.x0 * s, btn.y0 * s, btn.x1 * s, btn.y1 * s
        btn_fill = (25, 34, 52, 220) if not is_press else (38, 52, 78, 240)
        btn_out = (148, 163, 184, 95)
        icon_col = (248, 250, 252, 255)
        if btn.action == "vision" and state.vision_mode != "off":
            if state.vision_privacy_paused:
                btn_fill = (58, 42, 12, 225)
                btn_out = (251, 191, 36, 195)
                icon_col = (251, 191, 36, 255)
            else:
                btn_fill = (14, 48, 38, 215)
                btn_out = (52, 211, 153, 185)
                icon_col = (52, 211, 153, 255)
        elif btn.action == "mute" and state.muted:
            btn_fill = (68, 24, 28, 225)
            btn_out = (248, 113, 113, 185)
            icon_col = (248, 113, 113, 255)
        elif btn.action == "listen" and not state.paused and state.connected:
            btn_fill = (14, 48, 38, 215)
            btn_out = (52, 211, 153, 170)
            icon_col = (52, 211, 153, 255)
        elif btn.action == "interrupt":
            btn_fill = (58, 42, 12, 225)
            btn_out = (251, 191, 36, 195)
            icon_col = (251, 191, 36, 255)
        if is_hover:
            btn_out = (56, 189, 248, 240)
            btn_fill = (32, 44, 68, 240)

        overlay_draw.ellipse(
            [x0, y0, x1, y1],
            fill=btn_fill,
            outline=btn_out,
            width=max(1, round((1.8 if is_hover else 1.2) * s)),
        )
        # Concentric frosted glass inner specular arc
        overlay_draw.ellipse(
            [x0 + s * 2, y0 + s * 2, x1 - s * 2, y1 - s * 2],
            outline=(255, 255, 255, 34 if is_hover else 18),
            width=max(1, s),
        )
        cx = (x0 + x1) / 2.0
        cy = (y0 + y1) / 2.0
        ir = 8.5 * s
        if btn.action == "vision":
            vis_icon = (
                "vision_off"
                if state.vision_mode == "off"
                else ("vision_priv" if state.vision_privacy_paused else "vision_live")
            )
            _draw_vector_icon(draw, vis_icon, cx, cy, ir, icon_col, s)
        elif btn.action == "mute":
            _draw_vector_icon(draw, "muted" if state.muted else "mute", cx, cy, ir, icon_col, s)
        elif btn.action == "interrupt":
            _draw_vector_icon(draw, "stop", cx, cy, ir, icon_col, s)
        else:
            _draw_vector_icon(draw, "play" if state.paused else "pause", cx, cy, ir, icon_col, s)

    # Expanded subtitle capsule
    if geom.mode == "subtitle":
        card_x0, card_y0 = 12 * s, 58 * s
        card_x1, card_y1 = w_px - 12 * s, h_px - 10 * s
        overlay_draw.rounded_rectangle(
            [card_x0, card_y0, card_x1, card_y1],
            radius=16 * s,
            fill=(8, 12, 20, 220),
            outline=(148, 163, 184, 70),
            width=max(1, s),
        )
        role_txt = (
            "YOU"
            if state.subtitle_role == "USER"
            else ("ACTION" if state.subtitle_role == "ACTION" else "OMNI")
        )
        badge_col = (52, 211, 153) if role_txt == "YOU" else (56, 189, 248)
        badge_txt_w = draw.textlength(role_txt, font=f_badge)
        badge_x0 = card_x0 + 10 * s
        badge_x1 = badge_x0 + badge_txt_w + 16 * s
        draw.rounded_rectangle(
            [badge_x0, card_y0 + 7 * s, badge_x1, card_y0 + 22 * s],
            radius=7.5 * s,
            fill=(badge_col[0], badge_col[1], badge_col[2], 38),
            outline=(badge_col[0], badge_col[1], badge_col[2], 130),
            width=max(1, s),
        )
        draw.text(
            (badge_x0 + 8 * s, card_y0 + 8.5 * s),
            role_txt,
            font=f_badge,
            fill=(*badge_col, 255),
        )
        lines = _wrap_caption_lines(
            draw,
            state.subtitle_text,
            f_caption,
            card_x1 - card_x0 - 24 * s,
            max_lines=2,
        )
        line_pitch = 19 if caption_has_indic else 17
        for i, line in enumerate(lines):
            draw.text(
                (card_x0 + 10 * s, card_y0 + (26 + i * line_pitch) * s),
                line,
                font=f_caption,
                fill=text_primary,
            )

    # Expanded Approval / Headphone confirmation card
    if geom.mode == "approval" and state.approval is not None:
        ap = state.approval
        is_t2 = ap.kind == "tier2"
        is_rem = ap.kind == "reminder"
        ap_accent = (251, 191, 36) if (is_t2 or is_rem) else (56, 189, 248)
        ap_bg = (34, 25, 12, 232) if (is_t2 or is_rem) else (13, 25, 43, 232)
        cx0, cy0, cx1, cy1 = 12 * s, 56 * s, w_px - 12 * s, h_px - 8 * s
        overlay_draw.rounded_rectangle(
            [cx0, cy0, cx1, cy1],
            radius=16 * s,
            fill=ap_bg,
            outline=(*ap_accent, 150),
            width=max(1, round(1.2 * s)),
        )
        rem = max(0.0, ap.expires_at_mono - now)
        timer_txt = "Ringing" if is_rem else f"{rem:.1f}s left"
        ap_title_font = _load_ui_font(
            round(13.0 * s),
            bold=True,
            indic=_contains_indic_script(ap.title),
        )
        ap_sum_font = _load_ui_font(
            round(10.8 * s),
            bold=False,
            indic=_contains_indic_script(ap.summary),
        )
        draw.text(
            (cx0 + 10 * s, cy0 + 6 * s),
            ap.title[:34],
            font=ap_title_font,
            fill=(*ap_accent, 255),
        )
        t_w = draw.textlength(timer_txt, font=f_badge)
        draw.text(
            (cx1 - t_w - 12 * s, cy0 + 7 * s),
            timer_txt,
            font=f_badge,
            fill=(*ap_accent, 255),
        )
        sum_lines = _wrap_caption_lines(
            draw,
            ap.summary,
            ap_sum_font,
            cx1 - cx0 - 22 * s,
            max_lines=2,
        )
        for line_idx, sum_line in enumerate(sum_lines):
            draw.text(
                (cx0 + 10 * s, cy0 + (22 + line_idx * 13) * s),
                sum_line,
                font=ap_sum_font,
                fill=text_primary,
            )

        approval_buttons = [btn for btn in geom.buttons if btn.action in {"approve", "cancel"}]
        for btn in approval_buttons:
            is_h = hover_action == btn.action
            bx0, by0, bx1, by1 = btn.x0 * s, btn.y0 * s, btn.x1 * s, btn.y1 * s
            if btn.action == "approve":
                fill_b = (248, 250, 252, 255) if not is_h else (125, 211, 252, 255)
                out_b = (255, 255, 255, 240)
                txt_b = (8, 12, 20, 255)
                lbl_b = (
                    "Approve Action"
                    if is_t2
                    else ("Snooze 5m" if is_rem else "Switch Audio")
                )
            else:
                fill_b = (56, 22, 26, 230) if not is_h else (82, 28, 34, 245)
                out_b = (248, 113, 113, 210)
                txt_b = (248, 113, 113, 255)
                lbl_b = (
                    "Cancel Action"
                    if is_t2
                    else ("Dismiss" if is_rem else "Keep Speakers")
                )
            overlay_draw.rounded_rectangle(
                [bx0, by0, bx1, by1],
                radius=19 * s,
                fill=fill_b,
                outline=out_b,
                width=max(1, round(1.5 * s)),
            )
            lw = draw.textlength(lbl_b, font=f_title)
            draw.text(
                (bx0 + (bx1 - bx0 - lw) / 2.0, by0 + 9 * s),
                lbl_b,
                font=f_title,
                fill=txt_b,
            )

    img = Image.alpha_composite(Image.alpha_composite(base_img, overlay_img), fg_img)
    target_w, target_h = compute_scaled_hud_size(geom, eff_dpi)
    if img.size != (target_w, target_h):
        img = img.resize((target_w, target_h), Image.Resampling.LANCZOS)
    return img, geom


def rgba_to_premultiplied_bgra(img: Image.Image) -> bytes:
    """Convert PIL RGBA image into premultiplied BGRA bytes for UpdateLayeredWindow."""
    rgba = img if img.mode == "RGBA" else img.convert("RGBA")
    arr = np.asarray(rgba, dtype=np.uint16)
    alpha = arr[..., 3:4]
    premul_rgb = (arr[..., :3] * alpha + 127) // 255
    out = np.empty_like(arr, dtype=np.uint8)
    out[..., 0] = premul_rgb[..., 2]
    out[..., 1] = premul_rgb[..., 1]
    out[..., 2] = premul_rgb[..., 0]
    out[..., 3] = alpha[..., 0]
    return out.tobytes()


def _is_loopback_hub_host(hostname: str | None) -> bool:
    """Return True when hostname represents a local loopback interface."""
    if not hostname:
        return False
    normalized = hostname.strip().rstrip(".").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


class HudHubBridge:
    """Synchronizes HudState over /ws/ui with HTTPS/CA support and REST control fallback."""

    def __init__(
        self,
        *,
        hub_url: str,
        bearer_token: str = "",
        ca_cert_path: Path | None = None,
        on_state_changed: Callable[[HudState], None] | None = None,
        token_loader: Callable[[], str] | None = None,
    ) -> None:
        raw_url = hub_url.strip().rstrip("/")
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if scheme not in {"https", "http", "wss", "ws"} or not parsed.netloc:
            raise ValueError(f"Unsupported Hub URL for Floating HUD: {hub_url!r}")
        if scheme in {"http", "ws"} and not _is_loopback_hub_host(parsed.hostname):
            raise ValueError(
                f"Refusing unencrypted non-loopback Hub URL: {parsed.hostname or '<empty>'}"
            )
        self._hub_url = raw_url
        self._parsed_hub_url = parsed
        self._bearer_token = bearer_token.strip()
        self._token_loader = token_loader
        self._ca_cert_path = ca_cert_path
        self._on_state_changed = on_state_changed
        self._lock = threading.Lock()
        self._state = HudState()
        self._ws: ClientConnection | None = None
        self._stop_event = threading.Event()
        self._ssl_ctx: ssl.SSLContext | None = None
        if scheme in {"https", "wss"}:
            if ca_cert_path is not None and ca_cert_path.is_file():
                self._ssl_ctx = ssl.create_default_context(cafile=str(ca_cert_path))
            else:
                self._ssl_ctx = ssl.create_default_context()
        self._http = httpx.Client(
            timeout=3.5,
            verify=str(ca_cert_path) if (ca_cert_path and ca_cert_path.is_file()) else True,
        )

    def set_on_state_changed(self, callback: Callable[[HudState], None] | None) -> None:
        """Set or replace UI redraw notification callback."""
        self._on_state_changed = callback

    @property
    def state(self) -> HudState:
        """Return latest synchronized HudState snapshot."""
        with self._lock:
            return self._state

    def _current_auth_headers(self) -> dict[str, str] | None:
        if not self._bearer_token and self._token_loader is not None:
            with contextlib.suppress(Exception):
                loaded = self._token_loader().strip()
                if loaded:
                    self._bearer_token = loaded
        return {"Authorization": f"Bearer {self._bearer_token}"} if self._bearer_token else None

    def _ws_uri(self) -> str:
        parsed = self._parsed_hub_url
        scheme = parsed.scheme.lower()
        is_loopback = _is_loopback_hub_host(parsed.hostname)
        ws_scheme = "wss" if (scheme in {"https", "wss"} or not is_loopback) else "ws"
        base_path = parsed.path.rstrip("/")
        return urlunsplit((ws_scheme, parsed.netloc, f"{base_path}/ws/ui", "", ""))

    def _update_state(self, payload: Mapping[str, Any]) -> None:
        with self._lock:
            self._state = reduce_hud_event(self._state, payload)
            snap = self._state
        if self._on_state_changed is not None:
            self._on_state_changed(snap)

    def send_action(
        self,
        action: str,
        *,
        high_contrast_cb: Callable[[], None] | None = None,
    ) -> None:
        """Dispatch HUD button action over WebSocket or REST control fallback."""
        with self._lock:
            st = self._state
            ws_conn = self._ws
        payload: dict[str, Any] | None = None
        rest_action: str | None = None
        if action == "mute":
            payload = {"type": "toggle_mute"}
            rest_action = "toggle_mute"
        elif action == "listen":
            payload = {"type": "toggle_listen"}
            rest_action = "toggle_listen"
        elif action == "interrupt":
            payload = {"type": "barge_in"}
            rest_action = "barge_in"
        elif action == "vision":
            if st.vision_mode == "camera":
                payload = {"type": "set_vision_mode", "mode": "off"}
                rest_action = "set_vision_mode"
            else:
                payload = {"type": "toggle_screen_share"}
                rest_action = "toggle_screen_share"
        elif action in {"approve", "cancel"} and st.approval is not None:
            approved = action == "approve"
            payload = build_approval_action_payload(st.approval, approved=approved)
        elif action == "high_contrast" and high_contrast_cb is not None:
            high_contrast_cb()
            return

        if payload is None:
            return
        if ws_conn is not None:
            try:
                ws_conn.send(json.dumps(payload))
                return
            except Exception as exc:
                _LOGGER.debug("hud.ws_send_failed", error=type(exc).__name__)
        if rest_action is not None:
            headers = self._current_auth_headers() or {}
            with contextlib.suppress(Exception):
                self._http.post(
                    f"{self._hub_url}/admin/control",
                    json={"action": rest_action},
                    headers=headers,
                )

    def poll_health_once(self) -> bool:
        """Fetch /health once to update HUD state immediately when WS is connecting."""
        headers = self._current_auth_headers() or {}
        try:
            resp = self._http.get(f"{self._hub_url}/health", headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, Mapping):
                    self._update_state(data)
                    return True
        except Exception:
            self._update_state({"type": "disconnected", "reason": "Hub unreachable"})
        return False

    def run_loop(self) -> None:
        """Maintain persistent /ws/ui connection with exponential backoff."""
        backoff = 0.6
        while not self._stop_event.is_set():
            headers = self._current_auth_headers()
            try:
                with ws_connect(
                    self._ws_uri(),
                    ssl=self._ssl_ctx,
                    additional_headers=headers,
                    open_timeout=5.0,
                    close_timeout=2.0,
                ) as conn:
                    with self._lock:
                        self._ws = conn
                    backoff = 0.6
                    for raw_msg in conn:
                        if self._stop_event.is_set():
                            break
                        if not isinstance(raw_msg, str):
                            continue
                        try:
                            data = json.loads(raw_msg)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(data, Mapping):
                            self._update_state(data)
            except Exception as exc:
                _LOGGER.debug("hud.ws_disconnected", error=type(exc).__name__)
            finally:
                with self._lock:
                    self._ws = None
            if not self._stop_event.is_set():
                if not self.poll_health_once():
                    self._update_state({"type": "disconnected"})
                self._stop_event.wait(backoff)
                backoff = min(6.0, backoff * 1.6)

    def stop(self) -> None:
        """Stop WS loop cleanly and close HTTP pool."""
        self._stop_event.set()
        with self._lock:
            ws_conn = self._ws
            self._ws = None
        if ws_conn is not None:
            with contextlib.suppress(Exception):
                ws_conn.close()
        with contextlib.suppress(Exception):
            self._http.close()


def _resolve_hud_token(repo_root: Path) -> str:
    env_tok = os.environ.get("OMNI_MCP_BEARER_TOKEN", "").strip()
    if env_tok:
        return env_tok
    token_file = repo_root / "data" / "pairing_token.bin"
    core_dir = str(repo_root / "core-hub")
    if core_dir not in sys.path:
        sys.path.insert(0, core_dir)
    for rel in ("shared-contracts", "security-policy"):
        p = str(repo_root / rel)
        if p not in sys.path:
            sys.path.insert(0, p)
    try:
        from core_hub.secret_store import read_persistent_bearer_token

        tok = read_persistent_bearer_token(token_file)
        return tok or ""
    except Exception:
        return ""


def _acquire_hud_singleton(port: int) -> Any:
    if sys.platform != "win32":
        return None
    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
    if kernel32 is None:
        return None
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.LPCWSTR]
    kernel32.CreateMutexW.restype = wt.HANDLE
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL
    handle = kernel32.CreateMutexW(None, False, f"Local\\OMNI_VOICE_FLOATING_HUD_{port}")
    if kernel32.GetLastError() == 183:
        if handle:
            kernel32.CloseHandle(handle)
        return False
    return handle


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return True
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.kill(pid, 0)
            return True
        return False
    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
    if kernel32 is None:
        return True
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    kernel32.WaitForSingleObject.restype = wt.DWORD
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL
    synchronize = 0x00100000
    handle = kernel32.OpenProcess(synchronize, False, pid)
    if not handle:
        return False
    try:
        wait_timeout = 0x00000102
        return bool(kernel32.WaitForSingleObject(handle, 0) == wait_timeout)
    finally:
        kernel32.CloseHandle(handle)


def _run_win32_overlay(
    *,
    bridge: HudHubBridge,
    layout_store: HudLayoutStore,
    hub_url: str,
    parent_pid: int,
) -> int:
    """Create and run always-on-top non-focus-stealing Win32 layered HUD loop."""
    if sys.platform != "win32":
        _LOGGER.info("hud.win32_skipped_non_windows", platform=sys.platform)
        return 0

    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return 1

    user32 = windll.user32
    gdi32 = windll.gdi32
    kernel32 = windll.kernel32

    lresult_t = ctypes.c_ssize_t
    wndproc_t = ctypes.WINFUNCTYPE(
        lresult_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM
    )

    class _Point(ctypes.Structure):
        _fields_ = [("x", wt.LONG), ("y", wt.LONG)]

    class _Size(ctypes.Structure):
        _fields_ = [("cx", wt.LONG), ("cy", wt.LONG)]

    class _BlendFunction(ctypes.Structure):
        _fields_ = [
            ("BlendOp", wt.BYTE),
            ("BlendFlags", wt.BYTE),
            ("SourceConstantAlpha", wt.BYTE),
            ("AlphaFormat", wt.BYTE),
        ]

    class _BitmapInfoHeader(ctypes.Structure):
        _fields_ = [
            ("biSize", wt.DWORD),
            ("biWidth", wt.LONG),
            ("biHeight", wt.LONG),
            ("biPlanes", wt.WORD),
            ("biBitCount", wt.WORD),
            ("biCompression", wt.DWORD),
            ("biSizeImage", wt.DWORD),
            ("biXPelsPerMeter", wt.LONG),
            ("biYPelsPerMeter", wt.LONG),
            ("biClrUsed", wt.DWORD),
            ("biClrImportant", wt.DWORD),
        ]

    class _BitmapInfo(ctypes.Structure):
        _fields_ = [
            ("bmiHeader", _BitmapInfoHeader),
            ("bmiColors", wt.DWORD * 3),
        ]

    class _MonitorInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.DWORD),
            ("rcMonitor", wt.RECT),
            ("rcWork", wt.RECT),
            ("dwFlags", wt.DWORD),
        ]

    class _TrackMouseEvent(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.DWORD),
            ("dwFlags", wt.DWORD),
            ("hwndTrack", wt.HWND),
            ("dwHoverTime", wt.DWORD),
        ]

    class _WndClassExW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.UINT),
            ("style", wt.UINT),
            ("lpfnWndProc", wndproc_t),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wt.HINSTANCE),
            ("hIcon", wt.HICON),
            ("hCursor", wt.HANDLE),
            ("hbrBackground", wt.HBRUSH),
            ("lpszMenuName", wt.LPCWSTR),
            ("lpszClassName", wt.LPCWSTR),
            ("hIconSm", wt.HICON),
        ]

    class _Msg(ctypes.Structure):
        _fields_ = [
            ("hwnd", wt.HWND),
            ("message", wt.UINT),
            ("wParam", wt.WPARAM),
            ("lParam", wt.LPARAM),
            ("time", wt.DWORD),
            ("pt", _Point),
        ]

    user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    user32.DefWindowProcW.restype = lresult_t
    user32.RegisterClassExW.argtypes = [ctypes.POINTER(_WndClassExW)]
    user32.RegisterClassExW.restype = wt.ATOM
    user32.CreateWindowExW.argtypes = [
        wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
    ]
    user32.CreateWindowExW.restype = wt.HWND
    user32.UpdateLayeredWindow.argtypes = [
        wt.HWND, wt.HDC, ctypes.POINTER(_Point), ctypes.POINTER(_Size),
        wt.HDC, ctypes.POINTER(_Point), wt.COLORREF,
        ctypes.POINTER(_BlendFunction), wt.DWORD,
    ]
    user32.UpdateLayeredWindow.restype = wt.BOOL
    user32.GetMessageW.argtypes = [ctypes.POINTER(_Msg), wt.HWND, wt.UINT, wt.UINT]
    user32.GetMessageW.restype = wt.BOOL
    user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    user32.PostMessageW.restype = wt.BOOL
    user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
    user32.SetTimer.restype = ctypes.c_size_t
    user32.MonitorFromPoint.argtypes = [_Point, wt.DWORD]
    user32.MonitorFromPoint.restype = wt.HANDLE
    user32.GetMonitorInfoW.argtypes = [wt.HANDLE, ctypes.POINTER(_MonitorInfo)]
    user32.GetMonitorInfoW.restype = wt.BOOL
    user32.TrackMouseEvent.argtypes = [ctypes.POINTER(_TrackMouseEvent)]
    user32.TrackMouseEvent.restype = wt.BOOL
    user32.GetCursorPos.argtypes = [ctypes.POINTER(_Point)]
    user32.GetCursorPos.restype = wt.BOOL
    user32.SystemParametersInfoW.argtypes = [wt.UINT, wt.UINT, ctypes.c_void_p, wt.UINT]
    user32.SystemParametersInfoW.restype = wt.BOOL
    user32.SetForegroundWindow.argtypes = [wt.HWND]
    user32.SetForegroundWindow.restype = wt.BOOL
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wt.HMENU
    user32.AppendMenuW.argtypes = [wt.HMENU, wt.UINT, ctypes.c_size_t, wt.LPCWSTR]
    user32.AppendMenuW.restype = wt.BOOL
    user32.TrackPopupMenu.argtypes = [
        wt.HMENU, wt.UINT, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wt.HWND, ctypes.c_void_p,
    ]
    user32.TrackPopupMenu.restype = wt.BOOL
    user32.LoadCursorW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
    user32.LoadCursorW.restype = wt.HANDLE
    user32.SetCursor.argtypes = [wt.HANDLE]
    user32.SetCursor.restype = wt.HANDLE
    user32.DestroyMenu.argtypes = [wt.HMENU]
    user32.DestroyMenu.restype = wt.BOOL
    user32.DestroyWindow.argtypes = [wt.HWND]
    user32.DestroyWindow.restype = wt.BOOL
    user32.GetDC.argtypes = [wt.HWND]
    user32.GetDC.restype = wt.HDC
    user32.ReleaseDC.argtypes = [wt.HWND, wt.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    gdi32.CreateCompatibleDC.argtypes = [wt.HDC]
    gdi32.CreateCompatibleDC.restype = wt.HDC
    gdi32.DeleteDC.argtypes = [wt.HDC]
    gdi32.DeleteDC.restype = wt.BOOL
    gdi32.CreateDIBSection.argtypes = [
        wt.HDC, ctypes.POINTER(_BitmapInfo), wt.UINT,
        ctypes.POINTER(ctypes.c_void_p), wt.HANDLE, wt.DWORD,
    ]
    gdi32.CreateDIBSection.restype = wt.HBITMAP
    gdi32.SelectObject.argtypes = [wt.HDC, wt.HGDIOBJ]
    gdi32.SelectObject.restype = wt.HGDIOBJ
    gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
    gdi32.DeleteObject.restype = wt.BOOL
    kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wt.HINSTANCE
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.SetCapture.argtypes = [wt.HWND]
    user32.SetCapture.restype = wt.HWND
    user32.ReleaseCapture.argtypes = []
    user32.ReleaseCapture.restype = wt.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.TranslateMessage.argtypes = [ctypes.POINTER(_Msg)]
    user32.TranslateMessage.restype = wt.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(_Msg)]
    user32.DispatchMessageW.restype = lresult_t
    with contextlib.suppress(AttributeError):
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = wt.BOOL
    with contextlib.suppress(AttributeError):
        user32.GetDpiForWindow.argtypes = [wt.HWND]
        user32.GetDpiForWindow.restype = wt.UINT
    with contextlib.suppress(AttributeError):
        user32.GetDpiForSystem.argtypes = []
        user32.GetDpiForSystem.restype = wt.UINT
    user32.SetWindowPos.argtypes = [
        wt.HWND,
        wt.HWND,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wt.UINT,
    ]
    user32.SetWindowPos.restype = wt.BOOL

    with contextlib.suppress(Exception):
        user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))

    def _query_window_dpi(hwnd: int) -> int:
        if hwnd:
            with contextlib.suppress(Exception, AttributeError):
                win_dpi = int(user32.GetDpiForWindow(hwnd))
                if win_dpi > 0:
                    return win_dpi
        with contextlib.suppress(Exception, AttributeError):
            sys_dpi = int(user32.GetDpiForSystem())
            if sys_dpi > 0:
                return sys_dpi
        return 96

    anim_flag = wt.BOOL(1)
    with contextlib.suppress(Exception):
        user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(anim_flag), 0)
    os_reduced_motion = not bool(anim_flag.value)

    cfg = layout_store.load()
    hwnd_holder: list[int] = [0]
    dpi_scale_ref: list[float] = [compute_dpi_scale(_query_window_dpi(0))]
    render_state_ref: list[HudState] = [
        replace(bridge.state, high_contrast=cfg.high_contrast, reduced_motion=os_reduced_motion)
    ]
    geom_ref: list[HudGeometry] = [compute_hud_geometry(render_state_ref[0])]
    pos_ref: list[tuple[int, int]] = [(0, 0)]
    hover_ref: list[str | None] = [None]
    pressed_ref: list[str | None] = [None]
    dragging_ref: list[bool] = [False]
    drag_moved_ref: list[bool] = [False]
    drag_offset_ref: list[tuple[int, int]] = [(0, 0)]
    drag_start_pt_ref: list[tuple[int, int]] = [(0, 0)]
    tme_active_ref: list[bool] = [False]
    last_render_sig_ref: list[tuple[Any, ...] | None] = [None]
    arrow_cursor = user32.LoadCursorW(0, ctypes.c_void_p(32512))
    hand_cursor = user32.LoadCursorW(0, ctypes.c_void_p(32649))

    def _current_work_area(
        ref_pt: tuple[int, int] | None = None,
    ) -> tuple[int, int, int, int]:
        pt = ref_pt if ref_pt is not None else pos_ref[0]
        hmon = user32.MonitorFromPoint(_Point(pt[0], pt[1]), 2)
        mi = _MonitorInfo()
        mi.cbSize = ctypes.sizeof(_MonitorInfo)
        if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            rc = mi.rcWork
            return int(rc.left), int(rc.top), int(rc.right), int(rc.bottom)
        return 0, 0, int(user32.GetSystemMetrics(0)), int(user32.GetSystemMetrics(1))

    init_w, init_h = compute_scaled_hud_size(geom_ref[0], dpi_scale_ref[0])
    morph_size_ref: list[tuple[float, float]] = [(float(init_w), float(init_h))]
    pos_ref[0] = compute_anchor_origin(
        cfg.anchor,
        init_w,
        init_h,
        _current_work_area(),
        custom_x=cfg.x,
        custom_y=cfg.y,
    )

    def _redraw(*, force: bool = True) -> None:
        hwnd = hwnd_holder[0]
        if not hwnd:
            return
        cur_st = advance_hud_visuals(
            replace(
                bridge.state,
                high_contrast=cfg.high_contrast,
                reduced_motion=os_reduced_motion,
            )
        )
        ap_timer_bucket = (
            round(max(0.0, cur_st.approval.expires_at_mono - time.monotonic()), 1)
            if cur_st.approval is not None
            else None
        )
        dpi_scale = dpi_scale_ref[0]
        target_geom = compute_hud_geometry(cur_st)
        target_phys_w, target_phys_h = compute_scaled_hud_size(target_geom, dpi_scale)
        cur_morph_w, cur_morph_h = morph_size_ref[0]
        morph_pending = (
            not os_reduced_motion
            and not dragging_ref[0]
            and (
                abs(cur_morph_w - float(target_phys_w)) >= 0.8
                or abs(cur_morph_h - float(target_phys_h)) >= 0.8
            )
        )
        sig: tuple[Any, ...] = (
            cur_st.connected,
            cur_st.fsm_state,
            cur_st.muted,
            cur_st.paused,
            cur_st.local_only,
            cur_st.active_model,
            cur_st.bars,
            cur_st.subtitle_text,
            cur_st.subtitle_role,
            cur_st.approval.title if cur_st.approval else None,
            ap_timer_bucket,
            cur_st.high_contrast,
            hover_ref[0],
            pressed_ref[0],
            pos_ref[0],
            dpi_scale,
            round(cur_morph_w),
            round(cur_morph_h),
        )
        if not force and not morph_pending and last_render_sig_ref[0] == sig:
            return
        last_render_sig_ref[0] = sig
        render_state_ref[0] = cur_st
        img, geom = render_hud_surface(
            cur_st,
            hover_action=hover_ref[0],
            pressed_action=pressed_ref[0],
            scale=1 if morph_pending else 2,
            dpi_scale=dpi_scale,
        )
        target_w, target_h = img.size
        if os_reduced_motion or dragging_ref[0]:
            morph_size_ref[0] = (float(target_w), float(target_h))
        else:
            cw, ch = morph_size_ref[0]
            nw = cw + (float(target_w) - cw) * 0.42
            nh = ch + (float(target_h) - ch) * 0.42
            if abs(nw - float(target_w)) < 1.0:
                nw = float(target_w)
            if abs(nh - float(target_h)) < 1.0:
                nh = float(target_h)
            morph_size_ref[0] = (nw, nh)
            rw, rh = max(1, round(nw)), max(1, round(nh))
            if (rw, rh) != img.size:
                resample_mode = (
                    Image.Resampling.BILINEAR if morph_pending else Image.Resampling.LANCZOS
                )
                img = img.resize((rw, rh), resample_mode)
        phys_w, phys_h = img.size
        geom_ref[0] = geom
        if not dragging_ref[0]:
            pos_ref[0] = compute_anchor_origin(
                cfg.anchor,
                phys_w,
                phys_h,
                _current_work_area(),
                custom_x=cfg.x,
                custom_y=cfg.y,
            )

        raw_bgra = rgba_to_premultiplied_bgra(img)
        screen_dc = user32.GetDC(0)
        mem_dc = gdi32.CreateCompatibleDC(screen_dc)
        hbmp = None
        old_obj = None
        try:
            bmi = _BitmapInfo()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BitmapInfoHeader)
            bmi.bmiHeader.biWidth = phys_w
            bmi.bmiHeader.biHeight = -phys_h
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = 0  # BI_RGB
            bits = ctypes.c_void_p()
            hbmp = gdi32.CreateDIBSection(screen_dc, ctypes.byref(bmi), 0, ctypes.byref(bits), 0, 0)
            if not hbmp or not bits.value:
                return
            ctypes.memmove(bits.value, raw_bgra, len(raw_bgra))
            old_obj = gdi32.SelectObject(mem_dc, hbmp)
            dst_pt = _Point(pos_ref[0][0], pos_ref[0][1])
            src_pt = _Point(0, 0)
            sz = _Size(phys_w, phys_h)
            blend = _BlendFunction(0, 0, 255, 1)  # AC_SRC_OVER, AC_SRC_ALPHA
            user32.UpdateLayeredWindow(
                hwnd,
                screen_dc,
                ctypes.byref(dst_pt),
                ctypes.byref(sz),
                mem_dc,
                ctypes.byref(src_pt),
                0,
                ctypes.byref(blend),
                2,  # ULW_ALPHA
            )
        finally:
            if old_obj:
                gdi32.SelectObject(mem_dc, old_obj)
            if hbmp:
                gdi32.DeleteObject(hbmp)
            gdi32.DeleteDC(mem_dc)
            user32.ReleaseDC(0, screen_dc)

    def _xy_from_lparam(lp: int) -> tuple[int, int]:
        lx = ctypes.c_short(lp & 0xFFFF).value
        ly = ctypes.c_short((lp >> 16) & 0xFFFF).value
        return lx, ly

    def _show_context_menu(hwnd: int) -> None:
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        try:
            items = [
                (1001, "Snap: Top Center"),
                (1002, "Snap: Top Right"),
                (1003, "Snap: Bottom Right"),
                (1004, "Toggle High Contrast"),
                (1005, "Open Operator Console"),
                (1006, "Hide Floating HUD"),
            ]
            for cmd_id, label in items:
                user32.AppendMenuW(menu, 0x0000, cmd_id, label)
            cur = _Point()
            user32.GetCursorPos(ctypes.byref(cur))
            user32.SetForegroundWindow(hwnd)
            chosen = user32.TrackPopupMenu(menu, 0x0100 | 0x0002, cur.x, cur.y, 0, hwnd, 0)
            if chosen in {1001, 1002, 1003}:
                cfg_map = {1001: "top_center", 1002: "top_right", 1003: "bottom_right"}
                new_anchor = cfg_map[chosen]
                nonlocal cfg
                cfg = replace(cfg, anchor=new_anchor, x=None, y=None)
                layout_store.save(cfg)
                _redraw()
            elif chosen == 1004:
                cfg = replace(cfg, high_contrast=not cfg.high_contrast)
                layout_store.save(cfg)
                _redraw()
            elif chosen == 1005:
                webbrowser.open(f"{hub_url.rstrip('/')}/")
            elif chosen == 1006:
                user32.DestroyWindow(hwnd)
        finally:
            user32.DestroyMenu(menu)

    def _wnd_proc(hwnd: int, msg: int, wp: int, lp: int) -> int:
        nonlocal cfg
        if msg == 0x0021:  # WM_MOUSEACTIVATE -> never steal focus
            return 3  # MA_NOACTIVATE
        if msg == 0x0020:  # WM_SETCURSOR -> pointer over action pills
            user32.SetCursor(hand_cursor if hover_ref[0] is not None else arrow_cursor)
            return 1
        if msg == 0x0401:  # Custom dirty signal
            _redraw(force=True)
            return 0
        if msg == 0x0113:  # WM_TIMER
            if wp == 2 and parent_pid > 0 and not _is_pid_alive(parent_pid):
                user32.DestroyWindow(hwnd)
                return 0
            _redraw(force=False)
            return 0
        if msg == 0x02E0:  # WM_DPICHANGED
            new_dpi = int(wp & 0xFFFF)
            if new_dpi <= 0:
                new_dpi = _query_window_dpi(hwnd)
            suggested_rect: tuple[int, int, int, int] | None = None
            if lp:
                rc = ctypes.cast(lp, ctypes.POINTER(wt.RECT)).contents
                suggested_rect = (int(rc.left), int(rc.top), int(rc.right), int(rc.bottom))
            ref_pt = (suggested_rect[0], suggested_rect[1]) if suggested_rect else None
            new_scale, (phys_w, phys_h), new_origin = compute_dpi_changed_layout(
                new_dpi=new_dpi,
                geom=geom_ref[0],
                anchor=cfg.anchor,
                work_area=_current_work_area(ref_pt),
                suggested_rect=suggested_rect,
            )
            dpi_scale_ref[0] = new_scale
            pos_ref[0] = new_origin
            if cfg.anchor == "custom":
                cfg = replace(cfg, x=new_origin[0], y=new_origin[1])
                layout_store.save(cfg)
            with contextlib.suppress(Exception):
                user32.SetWindowPos(
                    hwnd, 0, new_origin[0], new_origin[1], phys_w, phys_h, 0x0014
                )
            last_render_sig_ref[0] = None
            _redraw(force=True)
            return 0
        if msg == 0x0200:  # WM_MOUSEMOVE
            lx, ly = _xy_from_lparam(lp)
            if dragging_ref[0]:
                cur = _Point()
                user32.GetCursorPos(ctypes.byref(cur))
                dx = abs(cur.x - drag_start_pt_ref[0][0])
                dy = abs(cur.y - drag_start_pt_ref[0][1])
                if dx > 4 or dy > 4:
                    drag_moved_ref[0] = True
                phys_w, phys_h = compute_scaled_hud_size(geom_ref[0], dpi_scale_ref[0])
                nx, ny = clamp_to_work_area(
                    cur.x - drag_offset_ref[0][0],
                    cur.y - drag_offset_ref[0][1],
                    phys_w,
                    phys_h,
                    _current_work_area((cur.x, cur.y)),
                )
                pos_ref[0] = (nx, ny)
                _redraw()
                return 0
            if not tme_active_ref[0]:
                tme = _TrackMouseEvent(ctypes.sizeof(_TrackMouseEvent), 0x00000002, hwnd, 0)
                user32.TrackMouseEvent(ctypes.byref(tme))
                tme_active_ref[0] = True
            dip_x, dip_y = physical_to_logical_point(lx, ly, dpi_scale_ref[0])
            hit = hit_test_hud(geom_ref[0], dip_x, dip_y)
            if hit != hover_ref[0]:
                hover_ref[0] = hit
                _redraw()
            return 0
        if msg == 0x02A3:  # WM_MOUSELEAVE
            tme_active_ref[0] = False
            if hover_ref[0] is not None or pressed_ref[0] is not None:
                hover_ref[0] = None
                pressed_ref[0] = None
                _redraw()
            return 0
        if msg == 0x0201:  # WM_LBUTTONDOWN
            lx, ly = _xy_from_lparam(lp)
            dip_x, dip_y = physical_to_logical_point(lx, ly, dpi_scale_ref[0])
            hit = hit_test_hud(geom_ref[0], dip_x, dip_y)
            if hit is not None:
                pressed_ref[0] = hit
                _redraw()
                return 0
            dragging_ref[0] = True
            drag_moved_ref[0] = False
            cur = _Point()
            user32.GetCursorPos(ctypes.byref(cur))
            drag_start_pt_ref[0] = (cur.x, cur.y)
            drag_offset_ref[0] = (cur.x - pos_ref[0][0], cur.y - pos_ref[0][1])
            user32.SetCapture(hwnd)
            return 0
        if msg == 0x0202:  # WM_LBUTTONUP
            lx, ly = _xy_from_lparam(lp)
            if dragging_ref[0]:
                dragging_ref[0] = False
                user32.ReleaseCapture()
                if drag_moved_ref[0]:
                    cfg = replace(cfg, anchor="custom", x=pos_ref[0][0], y=pos_ref[0][1])
                    layout_store.save(cfg)
                return 0
            was_pressed = pressed_ref[0]
            pressed_ref[0] = None
            dip_x, dip_y = physical_to_logical_point(lx, ly, dpi_scale_ref[0])
            hit = hit_test_hud(geom_ref[0], dip_x, dip_y)
            if was_pressed and hit == was_pressed:
                bridge.send_action(hit)
            _redraw()
            return 0
        if msg == 0x0203:  # WM_LBUTTONDBLCLK
            lx, ly = _xy_from_lparam(lp)
            dip_x, dip_y = physical_to_logical_point(lx, ly, dpi_scale_ref[0])
            if hit_test_hud(geom_ref[0], dip_x, dip_y) is None:
                webbrowser.open(f"{hub_url.rstrip('/')}/")
            return 0
        if msg == 0x0205:  # WM_RBUTTONUP
            _show_context_menu(hwnd)
            return 0
        if msg == 0x0002:  # WM_DESTROY
            user32.PostQuitMessage(0)
            return 0
        return int(user32.DefWindowProcW(hwnd, msg, wp, lp))

    wndproc_cb = wndproc_t(_wnd_proc)
    hinst = kernel32.GetModuleHandleW(None)
    cls_name = "OmniVoiceFloatingHudWnd"
    wc = _WndClassExW()
    wc.cbSize = ctypes.sizeof(_WndClassExW)
    wc.style = 0x0008  # CS_DBLCLKS
    wc.lpfnWndProc = wndproc_cb
    wc.hInstance = hinst
    wc.hCursor = arrow_cursor
    wc.lpszClassName = cls_name
    user32.RegisterClassExW(ctypes.byref(wc))

    # WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
    ex_style = 0x00080000 | 0x00000008 | 0x00000080 | 0x08000000
    style = 0x80000000 | 0x10000000  # WS_POPUP | WS_VISIBLE
    hwnd = user32.CreateWindowExW(
        ex_style,
        cls_name,
        "OMNI-VOICE Floating HUD",
        style,
        pos_ref[0][0],
        pos_ref[0][1],
        init_w,
        init_h,
        0,
        0,
        hinst,
        None,
    )
    if not hwnd:
        return 1
    hwnd_holder[0] = int(hwnd)
    dpi_scale_ref[0] = compute_dpi_scale(_query_window_dpi(hwnd_holder[0]))
    actual_w, actual_h = compute_scaled_hud_size(geom_ref[0], dpi_scale_ref[0])
    pos_ref[0] = compute_anchor_origin(
        cfg.anchor,
        actual_w,
        actual_h,
        _current_work_area(),
        custom_x=cfg.x,
        custom_y=cfg.y,
    )
    with contextlib.suppress(Exception):
        user32.SetWindowPos(
            hwnd, 0, pos_ref[0][0], pos_ref[0][1], actual_w, actual_h, 0x0014
        )

    def _notify_redraw(_st: HudState) -> None:
        user32.PostMessageW(hwnd, 0x0401, 0, 0)

    bridge.set_on_state_changed(_notify_redraw)
    ws_thread = threading.Thread(target=bridge.run_loop, daemon=True)
    ws_thread.start()
    _redraw()

    user32.SetTimer(hwnd, 1, 24, None)
    if parent_pid > 0:
        user32.SetTimer(hwnd, 2, 1000, None)

    msg = _Msg()
    try:
        while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    finally:
        bridge.stop()
        ws_thread.join(timeout=1.5)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point launching the OMNI-VOICE Windows Floating Voice HUD overlay."""
    parser = argparse.ArgumentParser(description="OMNI-VOICE Floating Voice HUD Overlay")
    parser.add_argument("--hub-url", default="http://127.0.0.1:8765")
    parser.add_argument("--ca-cert", default="")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--parent-pid", type=int, default=0)
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[1]
    singleton = _acquire_hud_singleton(args.port)
    if singleton is False:
        _LOGGER.info("hud.already_running", port=args.port)
        return 0

    ca_path = Path(args.ca_cert) if args.ca_cert else (repo_root / "certs" / "ca.crt")
    resolved_ca = ca_path if ca_path.is_file() else None
    bearer = _resolve_hud_token(repo_root)
    layout_store = HudLayoutStore(repo_root / "data" / "hud_layout.json")
    bridge = HudHubBridge(
        hub_url=args.hub_url,
        bearer_token=bearer,
        ca_cert_path=resolved_ca,
        token_loader=lambda: _resolve_hud_token(repo_root),
    )
    return _run_win32_overlay(
        bridge=bridge,
        layout_store=layout_store,
        hub_url=args.hub_url,
        parent_pid=args.parent_pid,
    )


if __name__ == "__main__":
    raise SystemExit(main())
