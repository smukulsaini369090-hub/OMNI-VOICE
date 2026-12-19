"""Unit and integration tests for the Live 10-Step Guided Tour and persistence."""

from __future__ import annotations

import importlib.util
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import render_operator_console_html
from core_hub.memory_store import SCHEMA_VERSION, AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.rate_limit import compute_script_csp_sources
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
_BANNED_COPY_WORDS = (
    "seamless",
    "elevate",
    "empower",
    "unlock",
    "cutting-edge",
    "next-gen",
    "revolutionize",
    "delve",
)
_EXPECTED_STEP_IDS = (
    "welcome_overview",
    "connect_ai_brain",
    "audio_and_mic_setup",
    "voice_controls_and_bargein",
    "first_live_command",
    "security_and_tier2_gate",
    "reminders_and_routines",
    "local_knowledge_rag",
    "pair_android_phone",
    "hud_tray_and_diagnostics",
)


class _DomCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.classes: set[str] = set()
        self.tags: set[str] = set()
        self.inline_event_attrs: list[str] = []
        self.external_srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        attr_map = dict(attrs)
        if attr_map.get("id"):
            self.ids.add(str(attr_map["id"]))
        cls = attr_map.get("class")
        if cls:
            self.classes.update(part for part in cls.split() if part)
        for key, val in attrs:
            if key.lower().startswith("on"):
                self.inline_event_attrs.append(f"{tag}.{key}")
            if key.lower() in {"src", "href"} and val:
                low = val.lower()
                if tag in {"script", "link"} and (
                    low.startswith("http://")
                    or low.startswith("https://")
                    or low.startswith("//")
                ):
                    self.external_srcs.append(f"{tag}.{key}={val}")


def _selector_exists(dom: _DomCollector, selector: str) -> bool:
    sel = selector.strip()
    if sel.startswith("#"):
        return sel[1:] in dom.ids
    if sel.startswith("."):
        return sel[1:] in dom.classes
    return sel in dom.tags


def test_guided_tour_spec_steps_selectors_copy_and_csp() -> None:
    from core_hub.onboarding_tour import (
        GUIDED_TOUR_STEPS,
        GUIDED_TOUR_VERSION,
        TourStateUpdateRequest,
    )

    assert GUIDED_TOUR_VERSION == "1.0"
    assert len(GUIDED_TOUR_STEPS) == 10
    assert tuple(step.step_id for step in GUIDED_TOUR_STEPS) == _EXPECTED_STEP_IDS

    html = render_operator_console_html("2.10.0")
    dom = _DomCollector()
    dom.feed(html)

    assert "console-tour-launch-btn" in dom.ids
    assert "tour-root" in dom.ids
    assert "tour-popover" in dom.ids
    assert dom.inline_event_attrs == []
    assert dom.external_srcs == []

    lower_html = html.lower()
    assert "innerhtml" not in lower_html
    assert "outerhtml" not in lower_html
    assert "insertadjacenthtml" not in lower_html
    assert not re.search(r"\beval\s*\(", lower_html)
    assert "cdn." not in lower_html

    for word in _BANNED_COPY_WORDS:
        assert word not in lower_html, f"Banned marketing word {word!r} in console HTML"

    for step in GUIDED_TOUR_STEPS:
        assert _selector_exists(dom, step.target_selector), (
            f"Missing selector {step.target_selector!r} for step {step.step_id!r}"
        )
        for lang_copy in (step.en, step.hi):
            combined = " ".join(
                (
                    lang_copy.title,
                    lang_copy.what_to_click,
                    lang_copy.why_it_matters,
                    lang_copy.pro_tip,
                )
            ).lower()
            assert combined.strip()
            for word in _BANNED_COPY_WORDS:
                assert word not in combined, (
                    f"Banned word {word!r} in tour step {step.step_id!r}"
                )

    brain_step = next(s for s in GUIDED_TOUR_STEPS if s.step_id == "connect_ai_brain")
    assert brain_step.en.external_link_url == "https://aistudio.google.com/apikey"
    assert "ollama" in brain_step.en.what_to_click.lower()
    assert "ollama" in brain_step.hi.what_to_click.lower()

    csp_srcs = compute_script_csp_sources(html)
    assert any(src.startswith("'sha256-") for src in csp_srcs)

    # Strict Pydantic validation checks
    with pytest.raises(ValidationError):
        TourStateUpdateRequest.model_validate({"unknownField": True})
    with pytest.raises(ValidationError):
        TourStateUpdateRequest.model_validate({"currentStepIndex": -1})
    with pytest.raises(ValidationError):
        TourStateUpdateRequest.model_validate({"currentStepIndex": 10})
    with pytest.raises(ValidationError):
        TourStateUpdateRequest.model_validate({"language": "fr"})
    with pytest.raises(ValidationError):
        TourStateUpdateRequest.model_validate({"completedStepIds": ["fake_step"]})


async def test_guided_tour_api_auth_validation_and_sqlite_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "tour.db"
    settings = HubSettings(
        sqlite_db_path=db_path,
        audit_log_path=tmp_path / "audit.jsonl",
        secret_vault_path=tmp_path / "secrets.enc",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
    )
    store = AsyncSQLiteMemoryStore(db_path)
    orch = OmniOrchestrator(settings=settings, memory_store=store)
    await store.initialize()
    try:
        assert await store.get_schema_version() == SCHEMA_VERSION

        app = create_app(
            settings=settings,
            orchestrator=orch,
            probe_keys_on_start=False,
            enable_mdns_on_start=False,
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8765",
        ) as client:
            # Cross-site GET and forged UI token GET must be blocked by auth guard
            cross_site_get = await client.get(
                "/api/onboarding/tour",
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert cross_site_get.status_code == 403
            bad_tok_get = await client.get(
                "/api/onboarding/tour",
                headers={"X-Omni-UI-Token": "invalid-token"},
            )
            assert bad_tok_get.status_code == 401

            # Fetch UI token from rendered /
            root_resp = await client.get("/", headers={"Accept": "text/html"})
            assert root_resp.status_code == 200
            tok_match = re.search(
                r'<meta\s+name="omni-ui-token"\s+content="([^"]+)"',
                root_resp.text,
            )
            assert tok_match is not None
            headers = {
                "X-Omni-UI-Token": tok_match.group(1),
                "Origin": "http://127.0.0.1:8765",
            }

            # Fresh state auto-launches
            fresh = await client.get("/api/onboarding/tour", headers=headers)
            assert fresh.status_code == 200
            body = fresh.json()
            assert body["tourVersion"] == "1.0"
            assert body["shouldAutoLaunch"] is True
            assert body["state"]["completed"] is False
            assert body["state"]["dismissed"] is False
            assert body["state"]["currentStepIndex"] == 0
            assert body["state"]["language"] == "en"
            assert len(body["steps"]) == 10
            assert "GEMINI_API_KEY" not in fresh.text
            assert "AIza" not in fresh.text

            # Strict schema rejects extra fields / bad language / unknown step IDs
            bad_extra = await client.put(
                "/api/onboarding/tour",
                headers=headers,
                json={"extraKey": 123},
            )
            assert bad_extra.status_code == 422

            bad_lang = await client.put(
                "/api/onboarding/tour",
                headers=headers,
                json={"language": "es"},
            )
            assert bad_lang.status_code == 422

            bad_step = await client.put(
                "/api/onboarding/tour",
                headers=headers,
                json={"completedStepIds": ["not_real"]},
            )
            assert bad_step.status_code == 422

            # Cross-origin mutation rejected
            bad_origin = await client.put(
                "/api/onboarding/tour",
                headers={"X-Omni-UI-Token": tok_match.group(1), "Origin": "https://evil.example"},
                json={"language": "hi"},
            )
            assert bad_origin.status_code == 403

            # Valid partial progress update persists
            upd = await client.put(
                "/api/onboarding/tour",
                headers=headers,
                json={
                    "language": "hi",
                    "currentStepIndex": 4,
                    "completedStepIds": ["welcome_overview", "connect_ai_brain"],
                },
            )
            assert upd.status_code == 200
            upd_body = upd.json()
            assert upd_body["state"]["language"] == "hi"
            assert upd_body["state"]["currentStepIndex"] == 4
            assert upd_body["state"]["completedStepIds"] == ["welcome_overview", "connect_ai_brain"]
            assert upd_body["shouldAutoLaunch"] is True

            # Finish tour -> auto-launch disabled and persisted in operator_settings
            done = await client.put(
                "/api/onboarding/tour",
                headers=headers,
                json={"completed": True, "currentStepIndex": 9},
            )
            assert done.status_code == 200
            assert done.json()["shouldAutoLaunch"] is False
    finally:
        await store.close()

    # Re-open SQLite DB cleanly to prove cross-restart persistence without schema bump
    store2 = AsyncSQLiteMemoryStore(db_path)
    await store2.initialize()
    try:
        assert await store2.get_schema_version() == 2
        persisted = await store2.get_onboarding_tour_state()
        assert persisted is not None
        assert persisted["completed"] is True
        assert persisted["language"] == "hi"
    finally:
        await store2.close()


def test_tray_app_open_setup_guide_deep_link_and_menu_item() -> None:
    tray_path = REPO_ROOT / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("omni_tray_tour_test", tray_path)
    assert spec is not None and spec.loader is not None
    tray_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = tray_mod
    spec.loader.exec_module(tray_mod)

    hub_client = tray_mod.TrayHubClient(
        hub_url="http://127.0.0.1:8765",
        bearer_token="test-token",
    )
    controller = tray_mod.OmniTrayApplication(
        hub_url="http://127.0.0.1:8765",
        client=hub_client,
    )
    with patch.object(tray_mod.webbrowser, "open") as mock_open:
        controller.open_setup_guide()
        mock_open.assert_called_once_with("http://127.0.0.1:8765/?tour=1")

    menu = controller.build_menu()
    labels: list[str] = []
    for item in menu.items:
        txt = item.text
        labels.append(txt(item) if callable(txt) else str(txt))
    assert "Open Setup Guide" in labels
