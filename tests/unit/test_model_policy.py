"""Unit tests for strict Gemini Live model allowlist and ban enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest
from core_hub.config import HubSettings, VoiceMode, validate_live_model_id
from pydantic import ValidationError
from shared_contracts.security_types import ALLOWED_LIVE_MODELS, BANNED_LIVE_MODELS

BANNED_FIXTURES: tuple[str, ...] = (
    "gemini-2.0-flash-live-001",
    "gemini-2.0-flash-live-preview-04-09",
    "gemini-2.5-flash-native-audio-preview",
    "gemini-2.5-flash-native-audio-preview-09-2025",
    "gemini-3.1-flash-live-preview",
)

TEXT_ONLY_GENERATE_CONTENT_MODELS: tuple[str, ...] = (
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-2.0-flash",
    "gemini-1.5-pro",
    "gemini-1.5-flash",
    "gemini-3.0-pro",
    "gpt-4o",
    "",
    "   ",
)


def test_hub_settings_defaults_to_allowed_gemini_3_8_live_models() -> None:
    settings = HubSettings()
    assert settings.primary_model == "gemini-3.8-live"
    assert settings.escalation_model == "gemini-3.8-live-extended-thinking"
    assert settings.primary_model in ALLOWED_LIVE_MODELS
    assert settings.escalation_model in ALLOWED_LIVE_MODELS
    assert settings.rtt_threshold_ms == 1500.0
    assert settings.local_only_mode is False
    assert VoiceMode.FAST.value == "fast"
    assert VoiceMode.EXTENDED_THINKING.value == "extended_thinking"


def test_banned_models_match_canonical_fixtures() -> None:
    assert set(BANNED_FIXTURES) == set(BANNED_LIVE_MODELS)
    for banned in BANNED_FIXTURES:
        with pytest.raises(ValidationError):
            HubSettings(primary_model=banned)
        with pytest.raises(ValidationError):
            HubSettings(escalation_model=banned)
        with pytest.raises(ValueError):
            validate_live_model_id(banned)


@pytest.mark.parametrize("text_model", TEXT_ONLY_GENERATE_CONTENT_MODELS)
def test_text_only_and_unknown_models_rejected_in_hub_settings(text_model: str) -> None:
    with pytest.raises(ValidationError):
        HubSettings(primary_model=text_model)
    with pytest.raises(ValidationError):
        HubSettings(escalation_model=text_model)
    with pytest.raises(ValueError):
        validate_live_model_id(text_model)


def test_from_env_enforces_model_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_FAST_MODEL", "gemini-3.8-live")
    monkeypatch.setenv("GEMINI_THINKING_MODEL", "gemini-3.8-live-extended-thinking")
    monkeypatch.setenv("LOCAL_ONLY_MODE", "true")
    monkeypatch.setenv("OMNI_RTT_THRESHOLD_MS", "1500.0")
    settings = HubSettings.from_env()
    assert settings.primary_model == "gemini-3.8-live"
    assert settings.escalation_model == "gemini-3.8-live-extended-thinking"
    assert settings.local_only_mode is True

    monkeypatch.setenv("GEMINI_FAST_MODEL", "gemini-2.5-flash-native-audio-preview")
    with pytest.raises(ValidationError):
        HubSettings.from_env()


def test_core_hub_source_contains_no_banned_model_literals() -> None:
    core_hub_dir = Path(__file__).resolve().parents[2] / "core-hub" / "core_hub"
    for py_file in core_hub_dir.glob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        for banned in BANNED_FIXTURES:
            assert banned not in content, f"Banned literal {banned} found in {py_file.name}"
