"""Multi-step Voice Routines: contracts, starter macros, security validation, and execution."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import sqlite3
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from security_policy import PolicyEngine
from security_policy.sanitizer import quarantine_untrusted_text, redact_secrets, sanitize_plain_text
from shared_contracts import (
    TOOL_REGISTRY,
    ConfirmationChallenge,
    OsPlatform,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
)

from core_hub.memory_store import (
    AsyncSQLiteMemoryStore,
    VoiceRoutineRecord,
    VoiceRoutineStepData,
)

_MAX_ROUTINE_STEPS = 12
_FILLER_SUFFIX_RE = re.compile(
    r"(?:\b(?:chalu|start|run|execute|activate|trigger|lagao|laga)\b|"
    r"\b(?:karo|kar\s+do|kar\s+de|kardo|on\s+kar|on\s+karo|kar)\b|\broutine\b)",
    re.IGNORECASE,
)
_PUNCT_RE = re.compile(r"[^\w\s]+", re.UNICODE)
_SPACE_RE = re.compile(r"\s+")


class RoutineStepInput(BaseModel):
    """Strict validated step inside a saved voice routine."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    tool_name: str = Field(alias="toolName", min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    delay_ms: int = Field(default=0, alias="delayMs", ge=0, le=10_000)
    on_error: Literal["stop", "continue"] = Field(default="continue", alias="onError")
    label: str | None = Field(default=None, max_length=120)
    target_platform: Literal["host", "windows", "android", "macos", "linux"] = Field(
        default="host",
        alias="targetPlatform",
    )


class RoutineUpsertPayload(BaseModel):
    """Validated REST/API payload for creating or updating a voice routine."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    routine_id: str | None = Field(default=None, alias="routineId", max_length=80)
    name: str = Field(min_length=1, max_length=80)
    trigger_phrases: list[str] = Field(
        default_factory=list,
        alias="triggerPhrases",
        max_length=12,
    )
    description: str = Field(default="", max_length=240)
    steps: list[RoutineStepInput] = Field(min_length=1, max_length=_MAX_ROUTINE_STEPS)
    enabled: bool = True


DEFAULT_STARTER_ROUTINES: tuple[dict[str, Any], ...] = (
    {
        "routineId": "rtn_coding_mode",
        "name": "Coding Mode",
        "triggerPhrases": [
            "coding mode",
            "coding mode chalu kar",
            "start coding",
            "code mode",
        ],
        "description": "Open VS Code, turn on Do Not Disturb, and set screen brightness to 45%.",
        "enabled": True,
        "steps": [
            {
                "toolName": "app.launch",
                "arguments": {"appIdentifier": "vscode", "focusAfterLaunch": True},
                "delayMs": 300,
                "onError": "continue",
                "label": "Open VS Code",
            },
            {
                "toolName": "system.control_center",
                "arguments": {"target": "dnd", "action": "on"},
                "delayMs": 0,
                "onError": "continue",
                "label": "Turn on Do Not Disturb",
            },
            {
                "toolName": "system.volume_brightness",
                "arguments": {"target": "brightness", "mode": "set", "value": 45},
                "delayMs": 0,
                "onError": "continue",
                "label": "Set brightness to 45%",
            },
        ],
    },
    {
        "routineId": "rtn_morning_briefing",
        "name": "Morning Briefing",
        "triggerPhrases": [
            "morning briefing",
            "morning routine",
            "subah ka briefing",
            "good morning",
        ],
        "description": "Fetch today's weather, top headlines, and triaged unread notifications.",
        "enabled": True,
        "steps": [
            {
                "toolName": "news.briefing",
                "arguments": {"category": "weather", "maxItems": 3},
                "delayMs": 0,
                "onError": "continue",
                "label": "Check today's weather",
            },
            {
                "toolName": "news.briefing",
                "arguments": {"category": "world", "maxItems": 3},
                "delayMs": 0,
                "onError": "continue",
                "label": "Read top world news",
            },
            {
                "toolName": "notifications.triage",
                "arguments": {"mode": "get_digest"},
                "delayMs": 0,
                "onError": "continue",
                "label": "Summarize notifications",
            },
        ],
    },
    {
        "routineId": "rtn_focus_mode",
        "name": "Focus Mode",
        "triggerPhrases": [
            "focus mode",
            "study mode",
            "padhai mode",
            "focus guard on",
        ],
        "description": "Turn on Do Not Disturb, enable Night Light eye comfort, and mute audio.",
        "enabled": True,
        "steps": [
            {
                "toolName": "system.control_center",
                "arguments": {"target": "dnd", "action": "on"},
                "delayMs": 0,
                "onError": "continue",
                "label": "Turn on Do Not Disturb",
            },
            {
                "toolName": "system.control_center",
                "arguments": {"target": "night_light", "action": "on"},
                "delayMs": 0,
                "onError": "continue",
                "label": "Enable Night Light",
            },
            {
                "toolName": "system.volume_brightness",
                "arguments": {"target": "volume", "mode": "mute"},
                "delayMs": 0,
                "onError": "continue",
                "label": "Mute system volume",
            },
        ],
    },
)


def normalize_routine_query(raw: str) -> str:
    """Normalize Hinglish/English trigger phrases for deterministic matching."""
    cleaned = _PUNCT_RE.sub(" ", raw.strip().lower())
    cleaned = _SPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def _strip_filler_words(normalized: str) -> str:
    stripped = _FILLER_SUFFIX_RE.sub(" ", normalized)
    return _SPACE_RE.sub(" ", stripped).strip()


def match_routine(
    routines: Sequence[VoiceRoutineRecord],
    query: str,
) -> VoiceRoutineRecord | None:
    """Match a routine by ID, slug, name, or normalized trigger phrase."""
    raw = query.strip()
    if not raw:
        return None

    for r in routines:
        if r.routine_id == raw or r.slug.lower() == raw.lower():
            return r

    norm_query = normalize_routine_query(raw)
    if not norm_query:
        return None
    stripped_query = _strip_filler_words(norm_query)

    best: VoiceRoutineRecord | None = None
    best_score = 0

    query_tokens = set((stripped_query or norm_query).split())
    for r in routines:
        candidates = [r.name, r.slug.replace("_", " "), *r.trigger_phrases]
        for cand in candidates:
            nc = normalize_routine_query(cand)
            if not nc:
                continue
            sc = _strip_filler_words(nc)
            if nc == norm_query or (stripped_query and sc == stripped_query):
                return r
            if nc in norm_query or (stripped_query and stripped_query in nc):
                score = 80 + len(nc)
                if score > best_score:
                    best_score = score
                    best = r
            else:
                cand_tokens = set((sc or nc).split())
                if cand_tokens and cand_tokens.issubset(query_tokens):
                    score = 50 + len(cand_tokens) * 10
                    if score > best_score:
                        best_score = score
                        best = r
    return best


def validate_routine_steps(
    raw_steps: Sequence[RoutineStepInput | Mapping[str, Any]],
    *,
    platform: OsPlatform,
    policy_engine: PolicyEngine | None = None,
    require_tier1_only: bool = False,
) -> tuple[VoiceRoutineStepData, ...]:
    """Validate step tool names, arguments against TOOL_REGISTRY, and save-time PolicyEngine."""
    if not raw_steps:
        raise ValueError("Routine must include at least 1 action step.")
    if len(raw_steps) > _MAX_ROUTINE_STEPS:
        raise ValueError(f"Routine cannot exceed {_MAX_ROUTINE_STEPS} steps.")

    validated_steps: list[VoiceRoutineStepData] = []
    for idx, item in enumerate(raw_steps, start=1):
        step_model = (
            item
            if isinstance(item, RoutineStepInput)
            else RoutineStepInput.model_validate(dict(item))
        )
        tname = step_model.tool_name.strip()
        if tname.startswith("routine.") or tname.startswith("memory."):
            raise ValueError(f"Step {idx}: '{tname}' cannot be nested inside a voice routine.")
        spec = TOOL_REGISTRY.get(tname)
        if spec is None:
            raise ValueError(f"Step {idx}: unknown OS tool '{tname}'.")

        clean_args = dict(step_model.arguments)
        # Never persist static Tier-2 nonces in saved routines; fresh voice confirmation runs live.
        clean_args.pop("confirmationNonce", None)
        clean_args.pop("confirmation_nonce", None)
        if tname == "browser.control":
            for opt_key in ("query", "url", "tabQuery"):
                if clean_args.get(opt_key) == "":
                    clean_args.pop(opt_key, None)

        try:
            validated_args_model = spec.input_model.model_validate(clean_args)
        except ValidationError as exc:
            raise ValueError(f"Step {idx} ({tname}) invalid parameters: {exc}") from exc

        canonical_args = validated_args_model.model_dump(by_alias=True, exclude_none=True)
        canonical_args.pop("confirmationNonce", None)
        canonical_args.pop("confirmation_nonce", None)

        eval_engine = policy_engine or (PolicyEngine() if require_tier1_only else None)
        if eval_engine is not None:
            step_eval_plat = (
                platform
                if step_model.target_platform == "host"
                else OsPlatform(step_model.target_platform)
            )
            decision = eval_engine.evaluate(
                PolicyEvaluationRequest(
                    tool_name=tname,
                    args=canonical_args,
                    platform=step_eval_plat,
                    session_id="routine_validation",
                    actor="routine_builder",
                    # Validate dangerous Tier-3 blocks while keeping Tier-2 storable until runtime.
                    foreground_process=None,
                    foreground_window_title=None,
                )
            )
            if decision.tier == SecurityTier.TIER_3 and not decision.allowed:
                raise ValueError(
                    f"Step {idx} ({tname}) blocked by Tier-3 security policy: {decision.reason}"
                )
            if require_tier1_only and decision.tier != SecurityTier.TIER_1:
                raise ValueError(
                    f"Step {idx} ({tname}) requires interactive confirmation "
                    f"({decision.tier.value}) and cannot run in an unattended Tier-1 reminder."
                )

        clean_label = (
            sanitize_plain_text(step_model.label, max_chars=120) or None
            if step_model.label
            else None
        )
        validated_steps.append(
            VoiceRoutineStepData(
                tool_name=tname,
                arguments=canonical_args,
                delay_ms=step_model.delay_ms,
                on_error=step_model.on_error,
                label=clean_label,
                target_platform=step_model.target_platform,
            )
        )
    return tuple(validated_steps)


def serialize_routine_record(
    rec: VoiceRoutineRecord,
    *,
    quarantine_for_llm: bool = False,
) -> dict[str, Any]:
    """Serialize VoiceRoutineRecord into JSON-friendly camelCase dict."""
    safe_name = sanitize_plain_text(rec.name, max_chars=80)
    safe_desc = sanitize_plain_text(rec.description, max_chars=240)
    triggers = list(rec.trigger_phrases)
    steps_out = [
        {
            "toolName": st.tool_name,
            "arguments": dict(st.arguments),
            "delayMs": st.delay_ms,
            "onError": st.on_error,
            "targetPlatform": st.target_platform,
            **({"label": st.label} if st.label else {}),
        }
        for st in rec.steps
    ]
    payload: dict[str, Any] = {
        "routineId": rec.routine_id,
        "slug": rec.slug,
        "name": (
            quarantine_untrusted_text(f"routine:{rec.slug}", safe_name)
            if quarantine_for_llm
            else safe_name
        ),
        "triggerPhrases": (
            [quarantine_untrusted_text("routine:trigger", tp) for tp in triggers]
            if quarantine_for_llm
            else triggers
        ),
        "description": (
            quarantine_untrusted_text("routine:desc", safe_desc)
            if quarantine_for_llm
            else safe_desc
        ),
        "steps": steps_out,
        "stepCount": len(steps_out),
        "enabled": rec.enabled,
        "isBuiltin": rec.is_builtin,
        "runCount": rec.run_count,
        "lastRunUtc": rec.last_run_utc,
        "createdUtc": rec.created_utc,
        "updatedUtc": rec.updated_utc,
    }
    return payload


def routine_tool_catalog() -> list[dict[str, Any]]:
    """Return friendly step presets for the Operator Console Visual Routine Builder."""
    return [
        {
            "toolName": "app.launch",
            "label": "Open App",
            "fields": [
                {
                    "key": "appIdentifier",
                    "label": "App Name",
                    "type": "text",
                    "placeholder": "vscode, notepad, brave, spotify",
                    "default": "vscode",
                },
                {
                    "key": "focusAfterLaunch",
                    "label": "Focus Window",
                    "type": "boolean",
                    "default": True,
                },
            ],
        },
        {
            "toolName": "app.focus",
            "label": "Switch / Close App",
            "fields": [
                {
                    "key": "targetQuery",
                    "label": "Window / App Name",
                    "type": "text",
                    "placeholder": "Chrome, VS Code, Spotify",
                    "default": "VS Code",
                },
                {
                    "key": "action",
                    "label": "Action",
                    "type": "select",
                    "options": ["focus", "minimize", "maximize", "close"],
                    "default": "focus",
                },
            ],
        },
        {
            "toolName": "system.control_center",
            "label": "Quick Settings (DND / Night Light / Wi-Fi)",
            "fields": [
                {
                    "key": "target",
                    "label": "Setting",
                    "type": "select",
                    "options": [
                        "dnd",
                        "night_light",
                        "dark_theme",
                        "battery_saver",
                        "wifi",
                        "bluetooth",
                        "airplane_mode",
                        "hotspot",
                        "location",
                    ],
                    "default": "dnd",
                },
                {
                    "key": "action",
                    "label": "Action",
                    "type": "select",
                    "options": ["on", "off", "toggle", "status", "open_settings"],
                    "default": "on",
                },
            ],
        },
        {
            "toolName": "system.volume_brightness",
            "label": "Volume & Brightness",
            "fields": [
                {
                    "key": "target",
                    "label": "Target",
                    "type": "select",
                    "options": ["volume", "brightness", "both"],
                    "default": "brightness",
                },
                {
                    "key": "mode",
                    "label": "Mode",
                    "type": "select",
                    "options": ["set", "delta", "mute", "unmute", "get"],
                    "default": "set",
                },
                {
                    "key": "value",
                    "label": "Level (0-100)",
                    "type": "number",
                    "default": 50,
                },
            ],
        },
        {
            "toolName": "system.media",
            "label": "Media Playback",
            "fields": [
                {
                    "key": "command",
                    "label": "Command",
                    "type": "select",
                    "options": ["play", "pause", "toggle", "next", "previous", "stop"],
                    "default": "play",
                }
            ],
        },
        {
            "toolName": "browser.control",
            "label": "YouTube / Browser Action",
            "fields": [
                {
                    "key": "action",
                    "label": "Action",
                    "type": "select",
                    "options": [
                        "youtube_search_play",
                        "close_youtube_tab",
                        "close_tab",
                        "switch_tab",
                        "open_bookmarks",
                    ],
                    "default": "youtube_search_play",
                },
                {
                    "key": "query",
                    "label": "Search Query (if applicable)",
                    "type": "text",
                    "placeholder": "lofi coding beats",
                    "default": "lofi coding beats",
                },
            ],
        },
        {
            "toolName": "news.briefing",
            "label": "Weather & News Briefing",
            "fields": [
                {
                    "key": "category",
                    "label": "Category",
                    "type": "select",
                    "options": ["weather", "world", "tech", "sports", "all"],
                    "default": "weather",
                },
                {
                    "key": "maxItems",
                    "label": "Max Headlines",
                    "type": "number",
                    "default": 3,
                },
            ],
        },
        {
            "toolName": "notifications.triage",
            "label": "Summarize Notifications",
            "fields": [
                {
                    "key": "mode",
                    "label": "Mode",
                    "type": "select",
                    "options": ["get_digest", "ack_digest"],
                    "default": "get_digest",
                }
            ],
        },
        {
            "toolName": "input.shortcut",
            "label": "Keyboard / Window Shortcut",
            "fields": [
                {
                    "key": "action",
                    "label": "Shortcut",
                    "type": "select",
                    "options": [
                        "snap_left",
                        "snap_right",
                        "maximize_window",
                        "minimize_window",
                        "show_desktop",
                        "task_view",
                        "alt_tab",
                        "save",
                    ],
                    "default": "maximize_window",
                }
            ],
        },
    ]


@dataclass(frozen=True, slots=True)
class RoutineStepExecutionRecord:
    """Result for a single executed step inside a routine."""

    step_index: int
    tool_name: str
    label: str | None
    ok: bool
    paused_for_tier2: bool = False
    error_code: str | None = None
    error_message: str | None = None
    data: dict[str, Any] | None = None


@dataclass(slots=True)
class PausedRoutineState:
    """State captured when a routine pauses mid-execution for a Tier-2 confirmation step."""

    routine: VoiceRoutineRecord
    call_id: str
    challenge_call_id: str
    source_mode: str
    paused_step_index: int
    completed_steps: list[RoutineStepExecutionRecord] = field(default_factory=list)


StepDispatchFn = Callable[[str, str, dict[str, Any]], Awaitable[ToolResultEnvelope]]
UiEventFn = Callable[[dict[str, Any]], None]
CancelCheckFn = Callable[[], bool]


class RoutineExecutor:
    """Executes saved multi-step voice routines deterministically through OmniOrchestrator."""

    def __init__(self, memory_store: AsyncSQLiteMemoryStore) -> None:
        self._memory_store = memory_store

    @staticmethod
    def build_summary_text(
        routine_name: str,
        step_results: Sequence[RoutineStepExecutionRecord],
        *,
        total_steps: int,
        cancelled: bool = False,
        paused_challenge: ConfirmationChallenge | None = None,
    ) -> str:
        """Build a grounded, honest summary from actual step receipts."""
        ok_items = [r for r in step_results if r.ok]
        err_items = [r for r in step_results if not r.ok and not r.paused_for_tier2]
        if paused_challenge is not None:
            return (
                f"Routine '{routine_name}' ran {len(ok_items)} of {total_steps} steps and "
                f"paused for confirmation: {paused_challenge.summary}"
            )
        if cancelled:
            return (
                f"Routine '{routine_name}' was stopped after {len(ok_items)} completed "
                f"of {total_steps} steps."
            )
        if not err_items:
            labels = [r.label or r.tool_name for r in ok_items]
            return (
                f"Routine '{routine_name}' completed all {len(ok_items)} steps: "
                + ", ".join(labels)
                + "."
            )
        return (
            f"Routine '{routine_name}' completed {len(ok_items)} of {total_steps} steps "
            f"({len(err_items)} failed: {err_items[0].tool_name} - "
            f"{err_items[0].error_message or err_items[0].error_code or 'error'})."
        )

    async def collect_morning_briefing_context(
        self,
        *,
        telemetry: Mapping[str, Any] | None = None,
        news_cache_path: Path | None = None,
        now_epoch_ms: int | None = None,
        step_results: Sequence[RoutineStepExecutionRecord] = (),
    ) -> dict[str, Any]:
        """Collect due reminders (<=10), cached RSS headlines, and telemetry with zero .md I/O."""
        now_ms = int(now_epoch_ms if now_epoch_ms is not None else time.time() * 1000)
        due_records = await self._memory_store.list_due_reminders(now_ms)
        if len(due_records) < 10:
            scheduled = await self._memory_store.list_reminders(
                statuses=("scheduled", "snoozed"),
                limit=20,
            )
            seen_ids = {r.reminder_id for r in due_records}
            horizon_ms = now_ms + 86_400_000
            for item in scheduled:
                if item.reminder_id in seen_ids or item.due_epoch_ms > horizon_ms:
                    continue
                due_records.append(item)
                seen_ids.add(item.reminder_id)
                if len(due_records) >= 10:
                    break
        due_summaries = [
            {
                "reminderId": rec.reminder_id,
                "kind": rec.kind,
                "title": sanitize_plain_text(redact_secrets(rec.title), max_chars=80),
                "dueEpochMs": rec.due_epoch_ms,
            }
            for rec in due_records[:10]
        ]

        weather_summary: str | None = None
        headlines: list[str] = []
        for step_rec in step_results:
            if not step_rec.ok or not isinstance(step_rec.data, dict):
                continue
            raw_ws = step_rec.data.get("weatherSummary")
            if isinstance(raw_ws, str) and raw_ws.strip() and weather_summary is None:
                weather_summary = sanitize_plain_text(redact_secrets(raw_ws), max_chars=140)
            raw_items = step_rec.data.get("items")
            if isinstance(raw_items, list):
                for entry in raw_items:
                    if not isinstance(entry, dict):
                        continue
                    hl = (
                        entry.get("quarantinedHeadline")
                        or entry.get("headline")
                        or ""
                    )
                    clean_hl = sanitize_plain_text(redact_secrets(str(hl)), max_chars=140).strip()
                    if clean_hl and clean_hl not in headlines:
                        headlines.append(clean_hl)
                    if len(headlines) >= 3:
                        break

        cache_db = news_cache_path or (Path("logs") / "briefings_cache.db")
        if (weather_summary is None or not headlines) and cache_db.is_file():
            with contextlib.suppress(Exception):
                conn = sqlite3.connect(f"file:{cache_db}?mode=ro", uri=True, timeout=0.05)
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM briefing_cache "
                        "ORDER BY fetched_epoch_s DESC LIMIT 1"
                    ).fetchone()
                    if row and row[0]:
                        parsed = json.loads(str(row[0]))
                        raw_ws = parsed.get("weatherSummary")
                        if weather_summary is None and isinstance(raw_ws, str):
                            weather_summary = sanitize_plain_text(
                                redact_secrets(str(parsed["weatherSummary"])),
                                max_chars=140,
                            )
                        if not headlines and isinstance(parsed.get("items"), list):
                            for entry in parsed["items"]:
                                if not isinstance(entry, dict):
                                    continue
                                hl = (
                                    entry.get("quarantinedHeadline")
                                    or entry.get("headline")
                                    or ""
                                )
                                clean_hl = sanitize_plain_text(
                                    redact_secrets(str(hl)), max_chars=140
                                ).strip()
                                if clean_hl and clean_hl not in headlines:
                                    headlines.append(clean_hl)
                                if len(headlines) >= 3:
                                    break
                finally:
                    conn.close()

        tel_clean: dict[str, Any] | None = None
        if isinstance(telemetry, Mapping) and telemetry.get("batteryPercent") is not None:
            tel_clean = {
                "batteryPercent": max(0, min(100, int(telemetry["batteryPercent"]))),
                "isCharging": bool(telemetry.get("isCharging", False)),
                "networkType": sanitize_plain_text(
                    str(telemetry.get("networkType") or "none"), max_chars=16
                ).lower(),
            }

        return {
            "dueReminders": due_summaries,
            "weatherSummary": weather_summary,
            "cachedHeadlines": headlines[:3],
            "androidTelemetry": tel_clean,
        }

    @staticmethod
    def _format_morning_briefing_summary(
        base_summary: str,
        briefing_ctx: Mapping[str, Any],
    ) -> str:
        fragments: list[str] = []
        weather = briefing_ctx.get("weatherSummary")
        if isinstance(weather, str) and weather.strip():
            fragments.append(f"Weather: {weather.strip()}")
        headlines = briefing_ctx.get("cachedHeadlines")
        if isinstance(headlines, list) and headlines:
            fragments.append(f"Top headline: {str(headlines[0]).strip()}")
        due = briefing_ctx.get("dueReminders")
        if isinstance(due, list) and due:
            first_title = str(due[0].get("title") or "reminder").strip()
            fragments.append(
                f"{len(due)} due reminder{'s' if len(due) != 1 else ''} (next: {first_title})"
            )
        tel = briefing_ctx.get("androidTelemetry")
        if isinstance(tel, Mapping) and tel.get("batteryPercent") is not None:
            pct = int(tel["batteryPercent"])
            net = str(tel.get("networkType") or "offline")
            chg = ", charging" if tel.get("isCharging") else ""
            fragments.append(f"Phone at {pct}% battery ({net}{chg})")
        if not fragments:
            return base_summary
        return "; ".join(fragments) + "."

    async def execute_routine(
        self,
        routine: VoiceRoutineRecord,
        *,
        call_id: str,
        source_mode: str,
        dispatch_step: StepDispatchFn,
        emit_ui: UiEventFn,
        is_cancelled: CancelCheckFn | None = None,
        start_index: int = 0,
        prior_results: Sequence[RoutineStepExecutionRecord] = (),
        platform: OsPlatform = OsPlatform.WINDOWS,
        unattended: bool = False,
        telemetry_provider: Callable[[], Mapping[str, Any] | None] | None = None,
        news_cache_path: Path | None = None,
        now_epoch_ms: int | None = None,
    ) -> tuple[ToolResultEnvelope, PausedRoutineState | None]:
        """Run routine steps [start_index .. end], pausing on Tier-2 or aborting on barge-in."""
        total_steps = len(routine.steps)
        results: list[RoutineStepExecutionRecord] = list(prior_results)
        if start_index == 0:
            emit_ui(
                {
                    "type": "routine_started",
                    "routineId": routine.routine_id,
                    "routineName": routine.name,
                    "totalSteps": total_steps,
                }
            )

        cancelled = False
        paused_state: PausedRoutineState | None = None
        paused_challenge: ConfirmationChallenge | None = None

        for idx in range(start_index, total_steps):
            if is_cancelled is not None and is_cancelled():
                cancelled = True
                break
            step = routine.steps[idx]
            if step.delay_ms > 0:
                remaining_s = step.delay_ms / 1000.0
                try:
                    while remaining_s > 0.0:
                        if is_cancelled is not None and is_cancelled():
                            cancelled = True
                            break
                        chunk_s = min(0.04, remaining_s)
                        await asyncio.sleep(chunk_s)
                        remaining_s -= chunk_s
                except asyncio.CancelledError:
                    cancelled = True
                    cancel_summary = self.build_summary_text(
                        routine.name,
                        results,
                        total_steps=total_steps,
                        cancelled=True,
                    )
                    emit_ui(
                        {
                            "type": "routine_completed",
                            "routineId": routine.routine_id,
                            "routineName": routine.name,
                            "ok": False,
                            "succeededCount": sum(1 for r in results if r.ok),
                            "failedCount": sum(1 for r in results if not r.ok),
                            "totalSteps": total_steps,
                            "cancelled": True,
                            "summary": cancel_summary,
                        }
                    )
                    raise
                if cancelled or (is_cancelled is not None and is_cancelled()):
                    cancelled = True
                    break

            emit_ui(
                {
                    "type": "routine_step",
                    "routineId": routine.routine_id,
                    "routineName": routine.name,
                    "stepIndex": idx + 1,
                    "totalSteps": total_steps,
                    "toolName": step.tool_name,
                    "label": step.label or step.tool_name,
                    "targetPlatform": step.target_platform,
                    "status": "running",
                }
            )

            step_call_id = f"{call_id}_step_{idx}"
            step_call_args = dict(step.arguments)
            if step.target_platform != "host":
                step_call_args["targetPlatform"] = step.target_platform
            env = await dispatch_step(step_call_id, step.tool_name, step_call_args)
            if (
                not env.ok
                and env.error is not None
                and env.error.code == ToolErrorCode.POLICY_TIER_2_REQUIRED
            ):
                if unattended:
                    results.append(
                        RoutineStepExecutionRecord(
                            step_index=idx + 1,
                            tool_name=step.tool_name,
                            label=step.label,
                            ok=False,
                            paused_for_tier2=False,
                            error_code=ToolErrorCode.POLICY_TIER_3_BLOCKED.value,
                            error_message=(
                                "Unattended routine execution blocked on non-Tier-1 step."
                            ),
                            data=None,
                        )
                    )
                    emit_ui(
                        {
                            "type": "routine_step",
                            "routineId": routine.routine_id,
                            "routineName": routine.name,
                            "stepIndex": idx + 1,
                            "totalSteps": total_steps,
                            "toolName": step.tool_name,
                            "label": step.label or step.tool_name,
                            "targetPlatform": step.target_platform,
                            "status": "failed",
                            "error": "Unattended Tier-1-only enforcement blocked confirmation.",
                        }
                    )
                    break
                results.append(
                    RoutineStepExecutionRecord(
                        step_index=idx + 1,
                        tool_name=step.tool_name,
                        label=step.label,
                        ok=False,
                        paused_for_tier2=True,
                        error_code=env.error.code.value,
                        error_message=env.error.message,
                        data=None,
                    )
                )
                paused_challenge = env.confirmation_challenge
                paused_state = PausedRoutineState(
                    routine=routine,
                    call_id=call_id,
                    challenge_call_id=step_call_id,
                    source_mode=source_mode,
                    paused_step_index=idx,
                    completed_steps=list(results),
                )
                emit_ui(
                    {
                        "type": "routine_step",
                        "routineId": routine.routine_id,
                        "routineName": routine.name,
                        "stepIndex": idx + 1,
                        "totalSteps": total_steps,
                        "toolName": step.tool_name,
                        "label": step.label or step.tool_name,
                        "targetPlatform": step.target_platform,
                        "status": "paused_tier2",
                    }
                )
                break

            step_rec = RoutineStepExecutionRecord(
                step_index=idx + 1,
                tool_name=step.tool_name,
                label=step.label,
                ok=env.ok,
                paused_for_tier2=False,
                error_code=env.error.code.value if env.error else None,
                error_message=env.error.message if env.error else None,
                data=dict(env.data) if isinstance(env.data, dict) else None,
            )
            results.append(step_rec)
            emit_ui(
                {
                    "type": "routine_step",
                    "routineId": routine.routine_id,
                    "routineName": routine.name,
                    "stepIndex": idx + 1,
                    "totalSteps": total_steps,
                    "toolName": step.tool_name,
                    "label": step.label or step.tool_name,
                    "targetPlatform": step.target_platform,
                    "status": "ok" if env.ok else "failed",
                    "error": step_rec.error_message,
                }
            )
            if not env.ok and step.on_error == "stop":
                break

        if paused_state is not None:
            summary = self.build_summary_text(
                routine.name,
                results,
                total_steps=total_steps,
                paused_challenge=paused_challenge,
            )
            err_msg = (
                paused_challenge.summary
                if paused_challenge is not None
                else f"Routine '{routine.name}' paused for Tier-2 confirmation."
            )
            return (
                ToolResultEnvelope(
                    ok=False,
                    tool_name="routine.run",
                    platform=platform,
                    security_tier=SecurityTier.TIER_2,
                    scheduling=SchedulingPolicy.INTERRUPT,
                    latency_ms=0.0,
                    quarantined=True,
                    data={
                        "routineId": routine.routine_id,
                        "routineName": routine.name,
                        "pausedAtStep": paused_state.paused_step_index + 1,
                        "totalSteps": total_steps,
                        "summary": summary,
                    },
                    error=ToolError(
                        code=ToolErrorCode.POLICY_TIER_2_REQUIRED,
                        message=err_msg,
                        retryable=True,
                    ),
                    confirmation_challenge=paused_challenge,
                ),
                paused_state,
            )

        ok_count = sum(1 for r in results if r.ok)
        fail_count = sum(1 for r in results if not r.ok)
        overall_ok = (not cancelled) and (ok_count > 0 or fail_count == 0) and fail_count == 0
        if not cancelled:
            await self._memory_store.record_routine_run(routine.routine_id)
            emit_ui({"type": "routines_updated"})

        summary = self.build_summary_text(
            routine.name,
            results,
            total_steps=total_steps,
            cancelled=cancelled,
        )
        morning_briefing_ctx: dict[str, Any] | None = None
        if not cancelled and routine.routine_id == "rtn_morning_briefing":
            live_tel = telemetry_provider() if telemetry_provider is not None else None
            morning_briefing_ctx = await self.collect_morning_briefing_context(
                telemetry=live_tel,
                news_cache_path=news_cache_path,
                now_epoch_ms=now_epoch_ms,
                step_results=results,
            )
            summary = self._format_morning_briefing_summary(summary, morning_briefing_ctx)
        emit_ui(
            {
                "type": "routine_completed",
                "routineId": routine.routine_id,
                "routineName": routine.name,
                "ok": overall_ok,
                "succeededCount": ok_count,
                "failedCount": fail_count,
                "totalSteps": total_steps,
                "cancelled": cancelled,
                "summary": summary,
            }
        )
        step_payloads = [
            {
                "stepIndex": r.step_index,
                "toolName": r.tool_name,
                **({"label": r.label} if r.label else {}),
                "ok": r.ok,
                **({"errorCode": r.error_code} if r.error_code else {}),
                **({"errorMessage": r.error_message} if r.error_message else {}),
            }
            for r in results
        ]
        if cancelled:
            return (
                ToolResultEnvelope(
                    ok=False,
                    tool_name="routine.run",
                    platform=platform,
                    security_tier=SecurityTier.TIER_1,
                    scheduling=SchedulingPolicy.INTERRUPT,
                    latency_ms=0.0,
                    quarantined=True,
                    data={
                        "routineId": routine.routine_id,
                        "routineName": routine.name,
                        "totalSteps": total_steps,
                        "succeededCount": ok_count,
                        "failedCount": fail_count,
                        "cancelled": True,
                        "steps": step_payloads,
                        "summary": summary,
                    },
                    error=ToolError(
                        code=ToolErrorCode.INTERNAL_ERROR,
                        message=summary,
                        retryable=False,
                    ),
                ),
                None,
            )

        if fail_count > 0:
            first_err = next((r for r in results if not r.ok), None)
            return (
                ToolResultEnvelope(
                    ok=ok_count > 0,
                    tool_name="routine.run",
                    platform=platform,
                    security_tier=SecurityTier.TIER_1,
                    scheduling=SchedulingPolicy.WHEN_IDLE,
                    latency_ms=0.0,
                    quarantined=True,
                    data={
                        "routineId": routine.routine_id,
                        "routineName": routine.name,
                        "totalSteps": total_steps,
                        "succeededCount": ok_count,
                        "failedCount": fail_count,
                        "partialSuccess": ok_count > 0,
                        "steps": step_payloads,
                        "summary": summary,
                        **(
                            {"morningBriefing": morning_briefing_ctx}
                            if morning_briefing_ctx is not None
                            else {}
                        ),
                    },
                    error=(
                        None
                        if ok_count > 0
                        else ToolError(
                            code=ToolErrorCode.INTERNAL_ERROR,
                            message=(
                                first_err.error_message
                                if first_err and first_err.error_message
                                else summary
                            ),
                            retryable=False,
                        )
                    ),
                ),
                None,
            )

        return (
            ToolResultEnvelope(
                ok=True,
                tool_name="routine.run",
                platform=platform,
                security_tier=SecurityTier.TIER_1,
                scheduling=SchedulingPolicy.WHEN_IDLE,
                latency_ms=0.0,
                quarantined=True,
                data={
                    "routineId": routine.routine_id,
                    "routineName": routine.name,
                    "totalSteps": total_steps,
                    "succeededCount": ok_count,
                    "failedCount": 0,
                    "steps": step_payloads,
                    "summary": summary,
                    **(
                        {"morningBriefing": morning_briefing_ctx}
                        if morning_briefing_ctx is not None
                        else {}
                    ),
                },
                error=None,
            ),
            None,
        )
