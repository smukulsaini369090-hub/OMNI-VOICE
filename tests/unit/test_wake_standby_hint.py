"""TDD unit and contract tests for dynamic Wake Standby Popup / Hint."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import render_operator_console_html
from core_hub.hud import render_floating_hud_html
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.rate_limit import compute_script_csp_sources
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_floating_hud() -> Any:
    target = REPO_ROOT / "scripts" / "floating_hud.py"
    spec = importlib.util.spec_from_file_location("omni_hud_wake_hint_test", target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class _HtmlSecurityCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.inline_events: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if attr_map.get("id"):
            self.ids.add(str(attr_map["id"]))
        for k, _ in attrs:
            if k.lower().startswith("on"):
                self.inline_events.append(f"{tag}.{k}")


def test_format_wake_phrase_label_parses_onnx_and_honest_fallback() -> None:
    from audio_pipeline.wake_word import (
        OpenWakeWordOnnxBackend,
        WakeWordEngine,
        format_wake_phrase_label,
    )

    assert format_wake_phrase_label(["models/openwakeword/hey_jarvis_v0.1.onnx"]) == "Hey Jarvis"
    assert format_wake_phrase_label([Path("hey_mycroft_v0.1.onnx")]) == "Hey Mycroft"
    assert format_wake_phrase_label(["alexa-v2.0.3.onnx"]) == "Alexa"
    assert (
        format_wake_phrase_label(
            ["hey_jarvis_v0.1.onnx", "hey_mycroft_v0.1.onnx", "alexa_v0.1.onnx"]
        )
        == "Hey Jarvis, Hey Mycroft"
    )
    assert format_wake_phrase_label([], energy_fallback=False) == "Hey OMNI"
    assert (
        format_wake_phrase_label(["hey_jarvis_v0.1.onnx"], energy_fallback=True)
        == "Hey OMNI"
    )
    # Path traversal and weird punctuation must be stripped cleanly to safe basename text
    sanitized = format_wake_phrase_label(["../../etc/passwd/../hey_omni_!@#_v1.2.onnx"])
    assert ".." not in sanitized
    assert "/" not in sanitized
    assert sanitized == "Hey Omni"

    # Unloaded ONNX backend must honestly report fallback phrase instead of "Hey Jarvis"
    backend = OpenWakeWordOnnxBackend(model_paths=["models/openwakeword/missing_jarvis_v0.1.onnx"])
    assert backend.available is False
    assert backend.active_wake_phrase == "Hey OMNI"
    engine = WakeWordEngine(backend=backend)
    assert engine.active_wake_phrase == "Hey OMNI"


def test_health_and_ws_ui_snapshot_emit_wake_phrase_and_listening_mode(tmp_path: Path) -> None:
    settings = HubSettings(
        sqlite_db_path=tmp_path / "wake.db",
        audit_log_path=tmp_path / "audit.jsonl",
        secret_vault_path=tmp_path / "secrets.enc",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
        wake_word_model_paths=(),
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    orch = OmniOrchestrator(settings=settings, memory_store=store)
    app = create_app(
        settings=settings,
        orchestrator=orch,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        h_json = health.json()
        assert h_json["listeningMode"] == "wake_word"
        assert h_json["wakePhrase"] == "Hey OMNI"

        with client.websocket_connect("/ws/ui") as ws:
            snap = json.loads(ws.receive_text())
            assert snap["type"] == "state_snapshot"
            assert snap["listeningMode"] == "wake_word"
            assert snap["wakePhrase"] == "Hey OMNI"


def test_native_floating_hud_dynamic_wake_standby_hint_gating() -> None:
    hud = _load_floating_hud()
    st = hud.HudState()
    assert len(st.bars) == 7

    # Snapshot hydrates listening_mode and wake_phrase dynamically
    st = hud.reduce_hud_event(
        st,
        {
            "type": "state_snapshot",
            "fsmState": "IDLE_WAKEWORD",
            "listeningMode": "wake_word",
            "wakePhrase": "Hey Jarvis",
            "muted": False,
            "paused": False,
            "localOnly": False,
            "activeModel": "gemini-3.8-live",
        },
        now_mono=10.0,
    )
    geom = hud.compute_hud_geometry(st)
    assert (geom.width, geom.height) == (368, 58)
    tone, label, sub = hud.classify_hud_tone_and_label(st)
    assert tone == hud.HudTone.IDLE
    assert label == "Wake Standby"
    assert sub == 'Say "Hey Jarvis"'

    # Offline unmuted/unpaused wake_word standby also shows live wake phrase
    st_off = hud.reduce_hud_event(
        st,
        {
            "type": "state_snapshot",
            "fsmState": "IDLE_WAKEWORD",
            "listeningMode": "wake_word",
            "wakePhrase": "Hey Mycroft",
            "localOnly": True,
        },
        now_mono=11.0,
    )
    _, _, sub_off = hud.classify_hud_tone_and_label(st_off)
    assert sub_off == 'Say "Hey Mycroft"'

    # Auto-hides / swaps immediately on LISTENING, muted, paused, direct_talk, or approval
    st_listen = hud.reduce_hud_event(
        st, {"type": "state_snapshot", "fsmState": "LISTENING"}, now_mono=12.0
    )
    assert hud.classify_hud_tone_and_label(st_listen)[2] == "gemini-3.8-live"

    st_muted = hud.reduce_hud_event(
        st, {"type": "state_snapshot", "muted": True}, now_mono=12.0
    )
    assert "Say " not in hud.classify_hud_tone_and_label(st_muted)[2]

    st_paused = hud.reduce_hud_event(
        st, {"type": "state_snapshot", "paused": True}, now_mono=12.0
    )
    assert "Say " not in hud.classify_hud_tone_and_label(st_paused)[2]

    st_direct = hud.reduce_hud_event(
        st, {"type": "state_snapshot", "listeningMode": "direct_talk"}, now_mono=12.0
    )
    assert "Say " not in hud.classify_hud_tone_and_label(st_direct)[2]

    st_approval = hud.reduce_hud_event(
        st,
        {
            "type": "tier2_challenge",
            "toolName": "system.power",
            "summary": "Restart now?",
            "ttlSeconds": 15.0,
        },
        now_mono=12.0,
    )
    assert "Say " not in hud.classify_hud_tone_and_label(st_approval)[2]


def test_console_and_web_hud_markup_csp_and_omni_data_truth() -> None:
    console_html = render_operator_console_html("2.11.0")
    hud_html = render_floating_hud_html("2.11.0")

    c_dom = _HtmlSecurityCollector()
    c_dom.feed(console_html)
    assert "wake-standby-hint" in c_dom.ids
    assert "wake-hint-direct-btn" in c_dom.ids
    assert "wake-hint-dismiss-btn" in c_dom.ids
    assert c_dom.inline_events == []

    h_dom = _HtmlSecurityCollector()
    h_dom.feed(hud_html)
    assert h_dom.inline_events == []

    for doc in (console_html, hud_html):
        low = doc.lower()
        assert "innerhtml" not in low
        assert "outerhtml" not in low
        assert "insertadjacenthtml" not in low
        assert not re.search(r"\beval\s*\(", low)
        assert any(s.startswith("'sha256-") for s in compute_script_csp_sources(doc))

    assert "Wake Standby Active" in console_html
    assert "bolkar activate karein" in console_html
    assert "to activate" in hud_html

    omni_data = (REPO_ROOT / "web" / "src" / "data" / "omniData.ts").read_text(encoding="utf-8")
    assert "Hey Jarvis" in omni_data
    assert "awaits 'Hey OMNI'" not in omni_data
