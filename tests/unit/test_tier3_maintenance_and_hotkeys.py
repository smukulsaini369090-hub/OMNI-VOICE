"""Tests for Tier-3 maintenance: v2.6.0 sync, hotkey collision diagnostics, and tray updater."""

from __future__ import annotations

import importlib.util
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

import httpx
from audio_pipeline.hotkeys import (
    HOTKEY_ACTION_DEFAULTS,
    DesktopHotkeyManager,
    HotkeyCollision,
    HotkeyRegistrationStatus,
    pick_suggested_hotkey_fallback,
)
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML
from core_hub.version import get_app_version
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_tray_module() -> Any:
    target = REPO_ROOT / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("omni_tray_tier3_test", target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["omni_tray_tier3_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_python_and_android_versions_synced_260() -> None:
    """pyproject.toml, tray resolver, Hub resolver, and Android default align at 2.10.1."""
    tray = _load_tray_module()
    pyproject_ver = str(
        tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
            "version"
        ]
    )
    assert pyproject_ver == "2.10.1"
    assert get_app_version() == "2.10.1"
    assert tray.resolve_local_tray_version(REPO_ROOT / "pyproject.toml") == "2.10.1"

    gradle_txt = (
        REPO_ROOT / "mcp-adapters" / "android" / "app" / "build.gradle.kts"
    ).read_text(encoding="utf-8")
    assert '?: "2.10.1"' in gradle_txt


def test_pick_suggested_hotkey_fallback_avoids_used_and_blocked() -> None:
    """Fallback picker always selects a valid free combo distinct from active bindings."""
    used = dict(HOTKEY_ACTION_DEFAULTS)
    pick_x = pick_suggested_hotkey_fallback("pushToInterrupt", used)
    assert pick_x == "ctrl+alt+x"

    pick_next = pick_suggested_hotkey_fallback(
        "pushToInterrupt", used, blocked_combos=["ctrl+alt+x"]
    )
    assert pick_next == "alt+shift+x"


def test_hotkey_collision_diagnostics_exposed_in_api_ws_and_one_click_fixed(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Core Hub reports hotkey collisions and clears them via PUT /api/settings/accessibility."""
    import core_hub.app as app_mod

    class _CollidingBinder:
        def __init__(self) -> None:
            self.status = HotkeyRegistrationStatus(
                enabled=False,
                requested=0,
                registered=0,
            )

        def start(self, **kwargs: Any) -> bool:
            bindings = dict(kwargs.get("bindings") or HOTKEY_ACTION_DEFAULTS)
            requested = len(bindings)
            collisions: list[HotkeyCollision] = []
            registered_actions: list[str] = []
            for act, combo in bindings.items():
                if combo == "ctrl+shift+x":
                    collisions.append(
                        HotkeyCollision(
                            action=act,
                            label="Interrupt Speech",
                            combo=combo,
                            suggested_combo=pick_suggested_hotkey_fallback(act, bindings),
                            reason="Interrupt Speech (ctrl+shift+x) is claimed by another app.",
                            win32_error_code=1409,
                        )
                    )
                else:
                    registered_actions.append(act)
            self.status = HotkeyRegistrationStatus(
                enabled=True,
                requested=requested,
                registered=len(registered_actions),
                registered_actions=tuple(registered_actions),
                collisions=tuple(collisions),
            )
            return bool(registered_actions)

        def stop(self) -> None:
            return None

    def _patched_mgr(*args: Any, **kwargs: Any) -> DesktopHotkeyManager:
        kwargs["binder"] = _CollidingBinder()
        return DesktopHotkeyManager(*args, **kwargs)

    monkeypatch.setattr(app_mod, "DesktopHotkeyManager", _patched_mgr)

    settings = HubSettings(
        sqlite_db_path=tmp_path / "hk_diag.db",
        secret_vault_path=None,
        audit_log_path=tmp_path / "actions.jsonl",
        enable_hotkeys=True,
        auto_register_host_spoke=False,
        local_only_mode=True,
    )
    app = create_app(settings=settings)
    headers = {"Origin": "http://testserver"}

    assert "hotkey-collision-banner" in OPERATOR_CONSOLE_HTML
    assert "a11y-conflict-badge" in OPERATOR_CONSOLE_HTML
    assert "renderHotkeyDiagnostics" in OPERATOR_CONSOLE_HTML

    with TestClient(app) as client:
        health = client.get("/health").json()
        hk_stat = health["hotkeyStatus"]
        assert hk_stat["requested"] == 5
        assert hk_stat["registered"] == 4
        assert hk_stat["partial"] is True
        assert len(hk_stat["collisions"]) == 1
        col = hk_stat["collisions"][0]
        assert col["action"] == "pushToInterrupt"
        assert col["combo"] == "ctrl+shift+x"
        assert col["suggestedCombo"] == "ctrl+alt+x"

        # WS UI snapshot also includes hotkeyStatus
        with client.websocket_connect("/ws/ui") as ws:
            snap = json.loads(ws.receive_text())
            assert snap["hotkeyStatus"]["partial"] is True
            assert snap["hotkeyStatus"]["collisions"][0]["action"] == "pushToInterrupt"

        # Simulate 1-click Console fix replacing ctrl+shift+x with ctrl+alt+x
        new_hotkeys = dict(HOTKEY_ACTION_DEFAULTS)
        new_hotkeys["pushToInterrupt"] = col["suggestedCombo"]
        put_resp = client.put(
            "/api/settings/accessibility",
            headers=headers,
            json={
                "highContrast": False,
                "fontScale": 100,
                "verboseAudioReadback": False,
                "hotkeys": new_hotkeys,
            },
        )
        assert put_resp.status_code == 200
        updated_hk = put_resp.json()["hotkeyStatus"]
        assert updated_hk["registered"] == 5
        assert updated_hk["partial"] is False
        assert updated_hk["collisions"] == []


def test_tray_github_update_checker_and_host_security(monkeypatch: Any) -> None:
    """Tray update checker validates GitHub URLs, picks Windows assets, and updates menus."""
    tray = _load_tray_module()

    assert tray.parse_semver_tuple("v2.7.1") == (2, 7, 1)
    assert tray.is_allowed_github_update_url("https://api.github.com/repos/a/b/releases/latest")
    assert not tray.is_allowed_github_update_url("http://github.com/evil")
    assert not tray.is_allowed_github_update_url("https://github.com.evil.example/foo")
    assert not tray.is_allowed_github_update_url("https://user:pass@github.com/a/b")

    # 1. Newer release v2.7.0 found -> skips APK and picks Windows zip asset
    def _mock_handler_new(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "tag_name": "v2.7.0",
                "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.7.0",
                "assets": [
                    {
                        "name": "omni-voice-android-spoke-2.7.0.apk",
                        "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.0/app.apk",
                    },
                    {
                        "name": "omni-voice-windows-portable-2.7.0.zip",
                        "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.0/win.zip",
                    },
                ],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(_mock_handler_new)) as client:
        res_new = tray.check_for_hub_updates("2.6.0", http_client=client)
    assert res_new.status == "update_available"
    assert res_new.tag_name == "v2.7.0"
    assert res_new.asset_name == "omni-voice-windows-portable-2.7.0.zip"

    # Prefer Windows .exe Setup installer over portable .zip when both are present
    res_exe_pref = tray.parse_github_release_update(
        {
            "tag_name": "v2.7.1",
            "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.7.1",
            "assets": [
                {
                    "name": "omni-voice-android-spoke-2.7.1.apk",
                    "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.1/app.apk",
                },
                {
                    "name": "omni-voice-windows-portable-2.7.1.zip",
                    "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.1/win.zip",
                },
                {
                    "name": "omni-voice-windows-setup-2.7.1.exe",
                    "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.1/setup.exe",
                },
            ],
        },
        installed_version="2.7.0",
    )
    assert res_exe_pref.status == "update_available"
    assert res_exe_pref.asset_name == "omni-voice-windows-setup-2.7.1.exe"
    assert (
        res_exe_pref.asset_download_url
        == "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.1/setup.exe"
    )

    # 2. Same version v2.6.0 -> up_to_date
    res_same = tray.parse_github_release_update(
        {"tag_name": "v2.6.0", "html_url": "https://github.com/a/b/releases/tag/v2.6.0"},
        installed_version="2.6.0",
    )
    assert res_same.status == "up_to_date"

    # 3. Tray controller updates label, notifies, and opens release page safely on click
    opened_urls: list[str] = []
    monkeypatch.setattr(tray.webbrowser, "open", lambda url: opened_urls.append(url) or True)

    class _FakeIcon:
        def __init__(self) -> None:
            self.notified: list[tuple[str, str]] = []
            self.menu_updates = 0

        def notify(self, msg: str, title: str) -> None:
            self.notified.append((title, msg))

        def update_menu(self) -> None:
            self.menu_updates += 1

    hub_client = tray.TrayHubClient(hub_url="https://127.0.0.1:8765", bearer_token="tok")
    app_ctrl = tray.OmniTrayApplication(
        hub_url="https://127.0.0.1:8765",
        client=hub_client,
        installed_version="2.6.0",
        update_checker=lambda _ver: res_new,
    )
    fake_icon = _FakeIcon()
    app_ctrl._icon = fake_icon
    assert app_ctrl.update_menu_label() == "Check for Hub Updates (v2.6.0)"

    app_ctrl.check_for_hub_updates_now(notify=True)
    assert app_ctrl.update_menu_label() == "Update Available: Download v2.7.0"
    assert len(fake_icon.notified) == 1
    assert "v2.7.0" in fake_icon.notified[0][0]

    app_ctrl.handle_check_for_updates_click()
    assert opened_urls == [res_new.release_url]
    hub_client.close()
