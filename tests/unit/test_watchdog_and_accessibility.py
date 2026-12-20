"""TDD tests for Deliverables 3, 4, and 5: Watchdog, Accessibility, Releases, & 2.5.0 Sync."""

from __future__ import annotations

import asyncio
import importlib.util
import shutil
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from audio_pipeline.hotkeys import DesktopHotkeyManager, parse_hotkey_combo, validate_hotkey_map
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.live_client import LiveSessionClient
from core_hub.memory_store import AccessibilitySettingsRecord, AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.version import resolve_app_version
from fastapi.testclient import TestClient
from shared_contracts import OsPlatform

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_tray_watchdog_policy() -> type[Any]:
    tray_path = REPO_ROOT / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("omni_tray_app_mod", tray_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    cls: type[Any] = mod.HubWatchdogPolicy
    return cls


def test_watchdog_policy_backoff_healthy_reset_and_safety_halt() -> None:
    """Watchdog skips restart on exit 0, uses 2->5->10->30s backoff, halts at 5/120s."""
    fake_now = [100.0]
    policy_cls = _load_tray_watchdog_policy()
    policy = policy_cls(clock=lambda: fake_now[0])

    # Clean exit code 0 never restarts
    clean_dec = policy.record_exit(returncode=0, uptime_s=5.0)
    assert clean_dec.should_restart is False
    assert clean_dec.reason == "clean_exit"

    # Crash #1 -> 2s, Crash #2 -> 5s, Crash #3 -> 10s, Crash #4 -> 30s
    delays: list[float] = []
    for _ in range(4):
        d = policy.record_exit(returncode=1, uptime_s=3.0)
        assert d.should_restart is True
        delays.append(d.delay_s)
        fake_now[0] += 10.0
    assert delays == [2.0, 5.0, 10.0, 30.0]

    # Crash #5 within 120s window -> triggers safety halt
    halted = policy.record_exit(returncode=1, uptime_s=2.0)
    assert halted.should_restart is False
    assert halted.reason == "safety_halt"

    # Explicit reset restores operation; uptime >= 60s resets backoff back to 2.0s
    policy.reset()
    d1 = policy.record_exit(returncode=1, uptime_s=4.0)
    assert d1.delay_s == 2.0
    fake_now[0] += 150.0  # advance past crash window and healthy uptime >= 60s
    d2 = policy.record_exit(returncode=1, uptime_s=75.0)
    assert d2.should_restart is True
    assert d2.delay_s == 2.0


async def test_start_omni_voice_ps1_watchdog_hygiene_and_ps51_parse() -> None:
    """start_omni_voice.ps1 includes PS 5.1-safe Watchdog/NoWatchdog flags and passes AST parser."""
    ps1_path = REPO_ROOT / "start_omni_voice.ps1"
    ps1_text = ps1_path.read_text(encoding="utf-8")
    assert "[switch]$Watchdog" in ps1_text
    assert "[switch]$NoWatchdog" in ps1_text
    assert "--watchdog" in ps1_text
    assert "--no-watchdog" in ps1_text
    assert "uv run --no-sync" in ps1_text
    assert "??" not in ps1_text

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe:
        parse_cmd = (
            "$errs=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile("
            f"'{ps1_path}',[ref]$null,[ref]$errs); "
            "if($errs -and $errs.Count -gt 0){ $errs | ForEach-Object { $_.Message }; exit 1 }"
        )
        proc = await asyncio.create_subprocess_exec(
            ps_exe,
            "-NoProfile",
            "-Command",
            parse_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=15.0)
        assert proc.returncode == 0, stderr_b.decode() + stdout_b.decode()


def test_hotkey_parser_validation_rejects_reserved_unmodified_and_duplicates() -> None:
    """Hotkey parser enforces safe modifiers, rejects OS-reserved shortcuts and duplicates."""
    parsed = parse_hotkey_combo("Ctrl + Shift + M")
    assert parsed.canonical == "ctrl+shift+m"

    bad_combos = (
        "",
        "m",
        "space",
        "ctrl+alt+del",
        "ctrl+alt+delete",
        "alt+f4",
        "win+l",
        "ctrl+shift+boguskey",
    )
    for bad in bad_combos:
        with pytest.raises(ValueError):
            parse_hotkey_combo(bad)

    with pytest.raises(ValueError, match="Duplicate"):
        validate_hotkey_map(
            {
                "muteToggle": "ctrl+shift+m",
                "pushToTalk": "shift+ctrl+m",
                "pushToInterrupt": "ctrl+shift+x",
                "tier2Approve": "ctrl+shift+y",
                "tier2Cancel": "ctrl+shift+n",
            }
        )

    valid_map = validate_hotkey_map({"muteToggle": "Alt + Shift + M"})
    assert valid_map["muteToggle"] == "alt+shift+m"
    assert valid_map["pushToTalk"] == "ctrl+shift+space"


def test_accessibility_settings_api_hot_reload_and_readback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Accessibility settings persist in SQLite, reject invalid inputs, and reload hotkeys."""
    reconfigured: list[dict[str, str]] = []

    class _FakeBinder:
        def start(self, **kwargs: Any) -> bool:
            reconfigured.append(dict(kwargs.get("bindings", {})))
            return True

        def stop(self) -> None:
            return

    class _NoopLive(LiveSessionClient):
        def __init__(self) -> None:
            self._connected = False
            self._active_model = "gemini-3.8-live"

        @property
        def connected(self) -> bool:
            return self._connected

        @property
        def active_model(self) -> str | None:
            return self._active_model

        async def connect(self, **_kwargs: Any) -> None:
            pass

        async def close(self) -> None:
            pass

    settings = HubSettings(
        host_platform=OsPlatform.WINDOWS,
        sqlite_db_path=tmp_path / "a11y.db",
        secret_vault_path=tmp_path / "vault.bin",
        auto_register_host_spoke=False,
        auto_connect_live=False,
        enable_desktop_audio=False,
        enable_hotkeys=True,
        enable_background_triage=False,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    orch = OmniOrchestrator(
        settings=settings,
        live_client=_NoopLive(),
        memory_store=store,
    )
    app = create_app(settings=settings, orchestrator=orch, probe_keys_on_start=False)

    orig_mgr = DesktopHotkeyManager

    def _patched_mgr(*args: Any, **kwargs: Any) -> DesktopHotkeyManager:
        kwargs["binder"] = _FakeBinder()
        return orig_mgr(*args, **kwargs)

    # Verify HTML controls exist cleanly
    assert "tab-accessibility" in OPERATOR_CONSOLE_HTML
    assert 'data-high-contrast="true"' in OPERATOR_CONSOLE_HTML
    assert "--font-scale" in OPERATOR_CONSOLE_HTML

    import core_hub.app as app_mod

    monkeypatch.setattr(app_mod, "DesktopHotkeyManager", _patched_mgr)
    with TestClient(app) as client:
        res_get = client.get("/api/settings")
        assert res_get.status_code == 200
        a11y = res_get.json()["accessibility"]
        assert a11y["highContrast"] is False
        assert a11y["fontScale"] == 100
        assert a11y["verboseAudioReadback"] is False

        # Reject invalid scale & OS-reserved shortcut
        bad_scale = client.put(
            "/api/settings/accessibility",
            json={
                "highContrast": True,
                "fontScale": 180,
                "verboseAudioReadback": True,
                "hotkeys": a11y["hotkeys"],
            },
        )
        assert bad_scale.status_code == 422

        bad_hk = client.put(
            "/api/settings/accessibility",
            json={
                "highContrast": True,
                "fontScale": 130,
                "verboseAudioReadback": True,
                "hotkeys": {**a11y["hotkeys"], "muteToggle": "ctrl+alt+del"},
            },
        )
        assert bad_hk.status_code == 422

        # Valid save updates SQLite, orchestrator snapshot, & rebinds hotkeys live
        good = client.put(
            "/api/settings/accessibility",
            json={
                "highContrast": True,
                "fontScale": 130,
                "verboseAudioReadback": True,
                "hotkeys": {
                    "muteToggle": "Alt+Shift+M",
                    "pushToTalk": "Ctrl+Shift+Space",
                    "pushToInterrupt": "Ctrl+Shift+X",
                    "tier2Approve": "Ctrl+Shift+Y",
                    "tier2Cancel": "Ctrl+Shift+N",
                },
            },
        )
        assert good.status_code == 200
        updated_a11y = good.json()["accessibility"]
        assert updated_a11y["highContrast"] is True
        assert updated_a11y["fontScale"] == 130
        assert updated_a11y["verboseAudioReadback"] is True
        assert updated_a11y["hotkeys"]["muteToggle"] == "alt+shift+m"
        assert orch.build_ui_snapshot()["accessibility"]["highContrast"] is True
        assert reconfigured and reconfigured[-1]["muteToggle"] == "alt+shift+m"

        # Verbose audio readback emits cue when muted toggles cleanly
        events: list[dict[str, Any]] = []
        orch.subscribe_ui_events(events.append)
        orch.set_muted(True)
        assert any(ev.get("type") == "accessibility_readback" for ev in events)

        # Reset accessibility restores clean defaults
        rst = client.post("/api/settings/reset", json={"section": "accessibility"})
        assert rst.status_code == 200
        rst_a11y = rst.json()["accessibility"]
        assert rst_a11y["highContrast"] is False
        assert rst_a11y["fontScale"] == 100
    assert isinstance(AccessibilitySettingsRecord(), AccessibilitySettingsRecord)


def test_release_and_ci_workflows_valid_yaml_and_version_sync() -> None:
    """Verify .github/workflows/release.yml, ci.yml, and 2.10.2 single-source version parity."""
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    rel_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert ci_path.is_file()
    assert rel_path.is_file()

    ci_doc = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    rel_doc = yaml.safe_load(rel_path.read_text(encoding="utf-8"))
    assert isinstance(ci_doc, dict) and "jobs" in ci_doc
    assert "android-unit-tests" in ci_doc["jobs"]
    assert "web-showcase-build" in ci_doc["jobs"]
    assert isinstance(rel_doc, dict) and "jobs" in rel_doc

    rel_text = rel_path.read_text(encoding="utf-8")
    assert "softprops/action-gh-release@v3" in rel_text
    assert "SHA256SUMS.txt" in rel_text
    assert "omni-voice-setup.iss" in rel_text
    assert "release-assets/*.exe" in rel_text
    assert "build-android-apk" in rel_doc["jobs"]
    assert "build-windows-portable" in rel_doc["jobs"]
    assert "publish-release" in rel_doc["jobs"]

    pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert str(pyproject_data["project"]["version"]) == "2.10.2"
    assert resolve_app_version(REPO_ROOT / "pyproject.toml") == "2.10.2"
    assert "v2.10.2" in render_operator_console_html("2.10.2")
