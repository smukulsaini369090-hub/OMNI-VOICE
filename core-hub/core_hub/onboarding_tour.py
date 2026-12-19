"""Live 10-step EN/Hinglish Guided Tour specification and strict Pydantic models."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

GUIDED_TOUR_VERSION: Final[str] = "1.0"
TOUR_SETTING_KEY: Final[str] = "onboarding_tour_state"
MAX_TOUR_STEP_INDEX: Final[int] = 9
ALLOWED_TOUR_LINK_URLS: Final[frozenset[str]] = frozenset(
    {
        "https://aistudio.google.com/apikey",
        "https://ollama.com/download",
    }
)

TourLanguage = Literal["en", "hi"]


def _utc_iso_now() -> str:
    return datetime.now(UTC).isoformat()


class TourStepCopy(BaseModel):
    """Localized user-facing copy for a single Guided Tour step."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    title: str = Field(min_length=1, max_length=96)
    what_to_click: str = Field(alias="whatToClick", min_length=1, max_length=420)
    why_it_matters: str = Field(alias="whyItMatters", min_length=1, max_length=320)
    pro_tip: str = Field(alias="proTip", min_length=1, max_length=280)
    external_link_label: str | None = Field(
        default=None,
        alias="externalLinkLabel",
        max_length=64,
    )
    external_link_url: str | None = Field(
        default=None,
        alias="externalLinkUrl",
        max_length=160,
    )

    @field_validator("external_link_url")
    @classmethod
    def _validate_link_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value not in ALLOWED_TOUR_LINK_URLS:
            raise ValueError(f"Unsupported tour external link URL: {value!r}")
        return value


class TourStepSpec(BaseModel):
    """Structured definition of a single interactive spotlight tour step."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    step_id: str = Field(alias="stepId", min_length=1, max_length=64)
    index: int = Field(ge=0, le=MAX_TOUR_STEP_INDEX)
    target_selector: str = Field(alias="targetSelector", min_length=1, max_length=96)
    reveal_action: str | None = Field(default=None, alias="revealAction", max_length=48)
    completion_check: str | None = Field(default=None, alias="completionCheck", max_length=64)
    en: TourStepCopy
    hi: TourStepCopy


GUIDED_TOUR_STEPS: Final[tuple[TourStepSpec, ...]] = (
    TourStepSpec(
        step_id="welcome_overview",
        index=0,
        target_selector=".topbar",
        completion_check="opened_console",
        en=TourStepCopy(
            title="Welcome to OMNI-VOICE",
            what_to_click=(
                "Use this top bar to check live Hub connection status, open Setup & Diagnostics, "
                "pair your Android phone, or launch the compact Floating HUD."
            ),
            why_it_matters=(
                "Every control in this console talks directly to your local Core Hub "
                "with strict privacy checks and live updates."
            ),
            pro_tip="Press Shift+? anytime to reopen this guide, or select ? Guide in the header.",
        ),
        hi=TourStepCopy(
            title="OMNI-VOICE mein Swagat Hai",
            what_to_click=(
                "Is top bar se live Hub status dekhein, Setup & Diagnostics kholein, "
                "Android phone pair karein, ya compact Floating HUD launch karein."
            ),
            why_it_matters=(
                "Yahan ke saare controls seedha aapke local Core Hub se judte hain, "
                "strict privacy checks aur live status ke saath."
            ),
            pro_tip="Kabhi bhi Shift+? dabayein ya header mein ? Guide button chunein.",
        ),
    ),
    TourStepSpec(
        step_id="connect_ai_brain",
        index=1,
        target_selector="#onboarding-open-btn",
        completion_check="ai_brain_configured",
        en=TourStepCopy(
            title="Connect Your AI Brain (Free Options)",
            what_to_click=(
                "Open Setup & Diagnostics to choose either ₹0 Zero-Key Local Ollama Mode "
                "(runs fully offline on your PC) or paste an optional free-tier Gemini API key "
                "from Google AI Studio (30-second setup)."
            ),
            why_it_matters=(
                "Your key stays encrypted on this computer inside the local vault, "
                "and Local Ollama works even with zero internet or API key."
            ),
            pro_tip=(
                "You can also flip the Offline Mode button inside Voice Controls "
                "to switch between Cloud Gemini Live and Local Ollama anytime."
            ),
            external_link_label="Get Free Gemini API Key (Google AI Studio)",
            external_link_url="https://aistudio.google.com/apikey",
        ),
        hi=TourStepCopy(
            title="Apna AI Brain Jodein (Free Options)",
            what_to_click=(
                "Setup & Diagnostics kholein aur ₹0 Zero-Key Local Ollama Mode chunein "
                "(poora offline PC par), ya optional 30-second Google AI Studio free-tier "
                "Gemini API key paste karein."
            ),
            why_it_matters=(
                "Aapki key isi computer ke encrypted local vault mein safe rehti hai, "
                "aur Local Ollama bina internet ya API key ke bhi chalta hai."
            ),
            pro_tip=(
                "Voice Controls mein Offline Mode button se kabhi bhi "
                "Cloud Gemini Live aur Local Ollama ke beech switch karein."
            ),
            external_link_label="Free Gemini API Key lein (Google AI Studio)",
            external_link_url="https://aistudio.google.com/apikey",
        ),
    ),
    TourStepSpec(
        step_id="audio_and_mic_setup",
        index=2,
        target_selector="#input-device-select",
        completion_check="audio_device_selected",
        en=TourStepCopy(
            title="Pick Your Microphone & Speaker",
            what_to_click=(
                "Choose your preferred microphone here, select your speaker beside it, "
                "and press Apply Devices to save."
            ),
            why_it_matters=(
                "Clean 16 kHz mic capture and echo-safe output stop speaker feedback "
                "and keep voice recognition accurate."
            ),
            pro_tip=(
                "Switch Audio Profile to Headphones for full-duplex conversation, "
                "or keep Laptop Echo-Safe when using built-in speakers."
            ),
        ),
        hi=TourStepCopy(
            title="Microphone aur Speaker Chunein",
            what_to_click=(
                "Yahan se apna microphone chunein, bagal mein speaker select karein, "
                "aur save karne ke liye Apply Devices dabayein."
            ),
            why_it_matters=(
                "Saaf 16 kHz mic input aur echo-safe output speaker feedback rokta hai "
                "aur voice recognition accurate rakhta hai."
            ),
            pro_tip=(
                "Headphones pehenne par Headphones profile chunein, "
                "aur laptop speakers ke liye Laptop Echo-Safe rakhein."
            ),
        ),
    ),
    TourStepSpec(
        step_id="voice_controls_and_bargein",
        index=3,
        target_selector="#barge-in-btn",
        completion_check="bargein_control_seen",
        en=TourStepCopy(
            title="Voice Controls & Instant Interrupt",
            what_to_click=(
                "Press Start Listening to talk hands-free, Mute Mic to pause capture, "
                "or Interrupt right here to halt speech in under 100 ms."
            ),
            why_it_matters=(
                "You stay in control of the conversation — interrupt a long reply "
                "immediately by voice or with this button."
            ),
            pro_tip="Global shortcuts Ctrl+Shift+M (mute) and Ctrl+Shift+Space work from any app.",
        ),
        hi=TourStepCopy(
            title="Voice Controls aur Instant Interrupt",
            what_to_click=(
                "Hands-free baat karne ke liye Start Listening, mic rokne ke liye Mute Mic, "
                "aur reply turant rokne ke liye yeh Interrupt button dabayein."
            ),
            why_it_matters=(
                "Baatcheet ka poora control aapke haath mein rehta hai — "
                "lamba reply bolkar ya button se 100 ms mein rok sakte hain."
            ),
            pro_tip="Kisi bhi app se Ctrl+Shift+M (mute) aur Ctrl+Shift+Space shortcut use karein.",
        ),
    ),
    TourStepSpec(
        step_id="first_live_command",
        index=4,
        target_selector="#quick-command-input",
        completion_check="quick_command_tried",
        en=TourStepCopy(
            title="Run Your First Live Command",
            what_to_click=(
                "Type a request like 'set a 2 minute tea timer' or 'open Notepad' "
                "in this box, then press Run Command."
            ),
            why_it_matters=(
                "Typed commands flow through the exact same AI router, security gate, "
                "and tool execution log as spoken voice turns."
            ),
            pro_tip="Try Hinglish too, such as 'volume 40 percent kar' or 'Notepad kholo'.",
        ),
        hi=TourStepCopy(
            title="Pehla Live Command Chalayein",
            what_to_click=(
                "Is box mein likhein 'set a 2 minute tea timer' ya 'Notepad kholo', "
                "phir Run Command button dabayein."
            ),
            why_it_matters=(
                "Type kiye commands bhi wahi AI router, security gate, aur live log use karte hain "
                "jo voice commands use karte hain."
            ),
            pro_tip="Hinglish mein bhi bol/likh sakte hain, jaise 'volume 40 percent kar'.",
        ),
    ),
    TourStepSpec(
        step_id="security_and_tier2_gate",
        index=5,
        target_selector="#tab-privacy",
        reveal_action="tab-privacy",
        completion_check="privacy_tab_viewed",
        en=TourStepCopy(
            title="Security Tiers & Privacy Guardrails",
            what_to_click=(
                "Review Privacy Blocks here to add apps or window titles where screen "
                "capture and typing stay blocked automatically."
            ),
            why_it_matters=(
                "Safe actions run automatically (Tier 1), sensitive actions ask your "
                "explicit approval with a 15-second nonce (Tier 2), and dangerous commands "
                "are always blocked (Tier 3)."
            ),
            pro_tip="Password managers and private browser tabs stay blocked by default.",
        ),
        hi=TourStepCopy(
            title="Security Tiers aur Privacy Suraksha",
            what_to_click=(
                "Yahan Privacy Blocks check karein — sensitive apps ya window titles jodein "
                "jahan screen capture aur typing apne aap band rahegi."
            ),
            why_it_matters=(
                "Safe actions auto chalte hain (Tier 1), sensitive actions 15-second approval "
                "maangte hain (Tier 2), aur risky commands hamesha block rehte hain (Tier 3)."
            ),
            pro_tip="Password managers aur private tabs default roop se protected rehte hain.",
        ),
    ),
    TourStepSpec(
        step_id="reminders_and_routines",
        index=6,
        target_selector="#rem-title-input",
        completion_check="reminders_viewed",
        en=TourStepCopy(
            title="Alarms, Reminders & Voice Routines",
            what_to_click=(
                "Enter a short title here, pick a natural time like 'in 10 minutes' "
                "or 'daily 07:30', and press Add Schedule."
            ),
            why_it_matters=(
                "Schedules survive app restarts inside local SQLite storage and ring "
                "on both the Console and the Floating HUD with Snooze and Dismiss."
            ),
            pro_tip=(
                "Scroll just above this card to build multi-step Voice Routines like Coding Mode."
            ),
        ),
        hi=TourStepCopy(
            title="Alarms, Reminders aur Voice Routines",
            what_to_click=(
                "Yahan chhota title likhein, time dein jaise 'in 10 minutes' ya 'daily 07:30', "
                "aur Add Schedule dabayein."
            ),
            why_it_matters=(
                "Ye schedules app restart ke baad bhi local SQLite mein safe rehte hain "
                "aur Console + Floating HUD dono par Snooze/Dismiss ke saath bajte hain."
            ),
            pro_tip=(
                "Is card ke upar Voice Routines mein multi-step shortcuts "
                "jaise Coding Mode banayein."
            ),
        ),
    ),
    TourStepSpec(
        step_id="local_knowledge_rag",
        index=7,
        target_selector="#kb-query-input",
        completion_check="knowledge_viewed",
        en=TourStepCopy(
            title="Search Your Local Notes & Docs",
            what_to_click=(
                "Type keywords from your notes, PDFs, or text files here and press Search Docs "
                "to run local hybrid FTS5 search."
            ),
            why_it_matters=(
                "Indexing stays 100% on your machine with strict path confinement, "
                "so private files never leave your computer."
            ),
            pro_tip="Use Add Folder above to index a subfolder inside Documents or Workspace.",
        ),
        hi=TourStepCopy(
            title="Apne Local Notes aur Docs Search Karein",
            what_to_click=(
                "Apne notes, PDF, ya text files ka keyword yahan likhein aur local hybrid "
                "search chalane ke liye Search Docs dabayein."
            ),
            why_it_matters=(
                "Indexing 100% aapke computer par hoti hai strict path safety ke saath — "
                "aapki private files bahar upload nahi hoti."
            ),
            pro_tip="Upar Add Folder se Documents ya Workspace ka koi subfolder index mein jodein.",
        ),
    ),
    TourStepSpec(
        step_id="pair_android_phone",
        index=8,
        target_selector="#pair-android-btn",
        completion_check="android_pair_seen",
        en=TourStepCopy(
            title="Pair Your Android Companion Phone",
            what_to_click=(
                "Press Pair Android to open the temporary 5-minute pairing window, "
                "download the pinned TLS certificate, and share the QR payload with your phone."
            ),
            why_it_matters=(
                "Pairing stays off by default and uses a pinned local CA fingerprint "
                "so only your authorized device can connect over Wi-Fi."
            ),
            pro_tip="On Android, follow the 4-step Quick Setup Guide card right at the top.",
        ),
        hi=TourStepCopy(
            title="Apna Android Phone Pair Karein",
            what_to_click=(
                "5-minute pairing window kholne ke liye Pair Android dabayein, "
                "TLS certificate download karein, aur QR code phone app mein scan karein."
            ),
            why_it_matters=(
                "Pairing default band rehti hai aur pinned local CA fingerprint use karti hai, "
                "taki sirf aapka authorized phone hi Wi-Fi se jud sake."
            ),
            pro_tip="Android app ke top par 4-step Quick Setup Guide card follow karein.",
        ),
    ),
    TourStepSpec(
        step_id="hud_tray_and_diagnostics",
        index=9,
        target_selector="#open-hud-btn",
        completion_check="tour_finished",
        en=TourStepCopy(
            title="Floating HUD, System Tray & Diagnostics",
            what_to_click=(
                "Open Floating HUD for a compact live pill window while working in other apps. "
                "Press Finish Guide when ready."
            ),
            why_it_matters=(
                "The Windows System Tray icon gives one-tap access to Open Setup Guide, "
                "Android Pairing, and live mic/HUD status."
            ),
            pro_tip=(
                "Need help debugging? Export redacted diagnostics from "
                "Setup & Diagnostics -> Local AI."
            ),
        ),
        hi=TourStepCopy(
            title="Floating HUD, System Tray aur Diagnostics",
            what_to_click=(
                "Doosre apps mein kaam karte waqt compact pill dekhne ke liye "
                "Floating HUD kholein. Ready hone par Finish Guide dabayein."
            ),
            why_it_matters=(
                "Windows System Tray icon se aapko Open Setup Guide, Android Pairing, "
                "aur live mic/HUD status turant milta hai."
            ),
            pro_tip=(
                "Issue aane par Setup & Diagnostics -> Local AI se redacted "
                "diagnostics export karein."
            ),
        ),
    ),
)

ALLOWED_TOUR_STEP_IDS: Final[frozenset[str]] = frozenset(
    step.step_id for step in GUIDED_TOUR_STEPS
)


class TourStateRecord(BaseModel):
    """Persisted Guided Tour progress stored inside SQLite operator_settings."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    tour_version: str = Field(default=GUIDED_TOUR_VERSION, alias="tourVersion", max_length=16)
    completed: bool = False
    dismissed: bool = False
    current_step_index: int = Field(
        default=0,
        alias="currentStepIndex",
        ge=0,
        le=MAX_TOUR_STEP_INDEX,
    )
    language: TourLanguage = "en"
    completed_step_ids: list[str] = Field(default_factory=list, alias="completedStepIds")
    updated_utc: str = Field(default="", alias="updatedUtc", max_length=64)

    @field_validator("completed_step_ids")
    @classmethod
    def _validate_completed_steps(cls, values: list[str]) -> list[str]:
        if len(values) > len(GUIDED_TOUR_STEPS):
            raise ValueError("completedStepIds exceeds total tour steps")
        deduped: list[str] = []
        seen: set[str] = set()
        for step_id in values:
            if step_id not in ALLOWED_TOUR_STEP_IDS:
                raise ValueError(f"Unknown tour step ID: {step_id!r}")
            if step_id not in seen:
                seen.add(step_id)
                deduped.append(step_id)
        return deduped


class TourStateUpdateRequest(BaseModel):
    """Strict partial update payload for PUT /api/onboarding/tour."""

    model_config = ConfigDict(strict=True, extra="forbid", populate_by_name=True)

    completed: bool | None = None
    dismissed: bool | None = None
    current_step_index: int | None = Field(
        default=None,
        alias="currentStepIndex",
        ge=0,
        le=MAX_TOUR_STEP_INDEX,
    )
    language: TourLanguage | None = None
    completed_step_ids: list[str] | None = Field(default=None, alias="completedStepIds")
    reset: bool = False

    @field_validator("completed_step_ids")
    @classmethod
    def _validate_completed_steps(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        if len(values) > len(GUIDED_TOUR_STEPS):
            raise ValueError("completedStepIds exceeds total tour steps")
        deduped: list[str] = []
        seen: set[str] = set()
        for step_id in values:
            if step_id not in ALLOWED_TOUR_STEP_IDS:
                raise ValueError(f"Unknown tour step ID: {step_id!r}")
            if step_id not in seen:
                seen.add(step_id)
                deduped.append(step_id)
        return deduped


def load_tour_state_from_raw(raw: Mapping[str, Any] | None) -> TourStateRecord:
    """Safely parse persisted SQLite JSON into TourStateRecord with clean default fallback."""
    if raw is None:
        return TourStateRecord()
    try:
        return TourStateRecord.model_validate(dict(raw))
    except Exception:
        return TourStateRecord()


def apply_tour_state_update(
    current: TourStateRecord,
    update: TourStateUpdateRequest,
) -> TourStateRecord:
    """Merge a validated partial update onto the current TourStateRecord."""
    if update.reset:
        return TourStateRecord(
            tour_version=GUIDED_TOUR_VERSION,
            completed=False,
            dismissed=False,
            current_step_index=0,
            language=update.language if update.language is not None else current.language,
            completed_step_ids=[],
            updated_utc=_utc_iso_now(),
        )
    merged_completed = (
        list(update.completed_step_ids)
        if update.completed_step_ids is not None
        else list(current.completed_step_ids)
    )
    return TourStateRecord(
        tour_version=GUIDED_TOUR_VERSION,
        completed=update.completed if update.completed is not None else current.completed,
        dismissed=update.dismissed if update.dismissed is not None else current.dismissed,
        current_step_index=(
            update.current_step_index
            if update.current_step_index is not None
            else current.current_step_index
        ),
        language=update.language if update.language is not None else current.language,
        completed_step_ids=merged_completed,
        updated_utc=_utc_iso_now(),
    )


def serialize_tour_payload(state: TourStateRecord) -> dict[str, Any]:
    """Serialize tour metadata, localized steps, and auto-launch decision for HTTP JSON."""
    return {
        "tourVersion": GUIDED_TOUR_VERSION,
        "shouldAutoLaunch": not state.completed and not state.dismissed,
        "state": state.model_dump(by_alias=True),
        "steps": [step.model_dump(by_alias=True) for step in GUIDED_TOUR_STEPS],
    }
