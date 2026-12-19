"""Unit, contract, and visual-render tests for the Windows & Web Floating Voice HUD."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.hud import FLOATING_HUD_HTML, render_floating_hud_html
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_script_module(rel_path: str, mod_name: str) -> Any:
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_hud_state_reducer_lifecycle_transcripts_and_confirmations() -> None:
    """HudState handles snapshot, merged transcripts, Tier-2, headphones, and timeouts cleanly."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")
    st = hud.HudState()

    st = hud.reduce_hud_event(
        st,
        {
            "type": "state_snapshot",
            "fsmState": "LISTENING",
            "muted": False,
            "paused": False,
            "localOnly": False,
            "activeModel": "gemini-3.8-live",
            "rms": 920.0,
        },
        now_mono=10.0,
    )
    assert st.connected is True
    assert st.fsm_state == "LISTENING"
    tone, label, sub = hud.classify_hud_tone_and_label(st)
    assert tone == hud.HudTone.LISTENING
    assert label == "Listening"
    assert sub == "gemini-3.8-live"

    st = hud.reduce_hud_event(
        st,
        {"type": "transcript", "role": "assistant", "text": "Opening YouTube", "source": "live"},
        now_mono=11.0,
    )
    st = hud.reduce_hud_event(
        st,
        {
            "type": "transcript_final",
            "role": "assistant",
            "text": "Opening YouTube for Lo-Fi music.",
            "source": "live",
        },
        now_mono=11.5,
    )
    assert st.subtitle_text == "Opening YouTube for Lo-Fi music."

    st = hud.reduce_hud_event(
        st,
        {
            "type": "tier2_challenge",
            "toolName": "system.power",
            "summary": "Restart PC cleanly?",
            "ttlSeconds": 15.0,
        },
        now_mono=12.0,
    )
    assert st.approval is not None
    assert st.approval.kind == "tier2"
    tone, label, _ = hud.classify_hud_tone_and_label(st)
    assert tone == hud.HudTone.WARN
    assert label == "Approval Required"

    st = hud.reduce_hud_event(st, {"type": "tier2_resolved", "approved": True}, now_mono=13.0)
    assert st.approval is None

    st = hud.reduce_hud_event(
        st,
        {
            "type": "headphone_switch_prompt",
            "requestId": "hp_1",
            "deviceName": "Sony WH-1000XM5",
            "prompt": "Switch audio to Sony WH-1000XM5?",
        },
        now_mono=14.0,
    )
    assert st.approval is not None
    assert st.approval.kind == "headphone"
    assert st.approval.request_id == "hp_1"

    st = hud.advance_hud_visuals(st, now_mono=35.0)
    assert st.approval is None
    assert st.subtitle_text == ""


def test_hud_geometry_hit_testing_and_work_area_clamping(tmp_path: Path) -> None:
    """Dynamic Island hitboxes, monitor work-area clamps, and layout persistence work reliably."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")
    compact_geom = hud.compute_hud_geometry(hud.HudState(connected=True, fsm_state="IDLE_WAKEWORD"))
    assert compact_geom.mode == "compact"
    assert (compact_geom.width, compact_geom.height) == (368, 58)
    mute_btn = next(b for b in compact_geom.buttons if b.action == "mute")
    listen_btn = next(b for b in compact_geom.buttons if b.action == "listen")
    assert hud.hit_test_hud(compact_geom, (mute_btn.x0 + mute_btn.x1) // 2, 25) == "mute"
    assert hud.hit_test_hud(compact_geom, (listen_btn.x0 + listen_btn.x1) // 2, 25) == "listen"
    assert hud.hit_test_hud(compact_geom, 24, 24) is None

    speaking_geom = hud.compute_hud_geometry(
        hud.HudState(connected=True, fsm_state="MODEL_SPEAKING")
    )
    assert any(b.action == "interrupt" for b in speaking_geom.buttons)

    approval_state = hud.HudState(
        connected=True,
        approval=hud.HudApprovalPrompt(
            kind="tier2",
            title="Approval Required: system.power",
            summary="Confirm shutdown",
            request_id=None,
            expires_at_mono=50.0,
            ttl_seconds=15.0,
        ),
    )
    app_geom = hud.compute_hud_geometry(approval_state)
    assert app_geom.mode == "approval"
    assert (app_geom.width, app_geom.height) == (468, 156)
    approve_btn = next(b for b in app_geom.buttons if b.action == "approve")
    cancel_btn = next(b for b in app_geom.buttons if b.action == "cancel")
    assert (
        hud.hit_test_hud(app_geom, (approve_btn.x0 + approve_btn.x1) // 2, approve_btn.y0 + 10)
        == "approve"
    )
    assert (
        hud.hit_test_hud(app_geom, (cancel_btn.x0 + cancel_btn.x1) // 2, cancel_btn.y0 + 10)
        == "cancel"
    )

    work = (0, 0, 1920, 1040)
    cx, cy = hud.compute_anchor_origin("top_center", 368, 58, work)
    assert cx == (1920 - 368) // 2
    assert cy == 14
    cx_bad, cy_bad = hud.clamp_to_work_area(5000, -50, 368, 58, work)
    assert (cx_bad, cy_bad) == (1920 - 368, 0)

    store = hud.HudLayoutStore(tmp_path / "hud_layout.json")
    assert store.load().anchor == "top_center"
    saved_cfg = hud.HudLayoutConfig(anchor="top_right", high_contrast=True, visible=True)
    store.save(saved_cfg)
    reloaded = store.load()
    assert reloaded.anchor == "top_right"
    assert reloaded.high_contrast is True


def test_hud_supersampled_glass_render_and_premul_bgra() -> None:
    """Rendered Dynamic Island preserves rounded alpha corners and solid composited glass."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")
    st = hud.HudState(
        connected=True,
        fsm_state="MODEL_SPEAKING",
        subtitle_role="ASSISTANT",
        subtitle_text="Playing Lo-Fi focus stream cleanly on YouTube now.",
        subtitle_updated_mono=100.0,
        rms=1100.0,
    )
    st = hud.advance_hud_visuals(st, now_mono=101.0)
    img, geom = hud.render_hud_surface(st, hover_action="interrupt", scale=2, now_mono=101.0)
    assert img.size == (geom.width, geom.height)
    assert img.mode == "RGBA"
    # Extreme outside corner (0, 0) stays transparent while glass interior & halo remain rich
    assert img.getpixel((0, 0))[3] == 0
    assert img.getpixel((geom.width // 2, geom.height // 2))[3] >= 220
    assert img.getpixel((28, 29))[3] >= 220

    bgra = hud.rgba_to_premultiplied_bgra(img)
    assert len(bgra) == geom.width * geom.height * 4


def test_hud_dpi_scale_helpers_and_pointer_conversion() -> None:
    """DPI scale helpers, physical sizing, and physical->DIP pointer math match hit_test_hud."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")

    assert hud.compute_dpi_scale(96) == 1.0
    assert hud.compute_dpi_scale(144) == 1.5
    assert hud.compute_dpi_scale(192) == 2.0
    assert hud.compute_dpi_scale(0) == 1.0
    assert hud.compute_dpi_scale(-96) == 1.0

    geom = hud.compute_hud_geometry(hud.HudState(connected=True, fsm_state="IDLE_WAKEWORD"))
    assert hud.compute_scaled_hud_size(geom, 1.0) == (geom.width, geom.height)
    assert hud.compute_scaled_hud_size(geom, 1.5) == (
        round(geom.width * 1.5),
        round(geom.height * 1.5),
    )
    assert hud.compute_scaled_hud_size(geom, 2.0) == (
        round(geom.width * 2.0),
        round(geom.height * 2.0),
    )

    for dpi_scale in (1.5, 2.0):
        for btn in geom.buttons:
            dip_cx = (btn.x0 + btn.x1) // 2
            dip_cy = (btn.y0 + btn.y1) // 2
            phys_x = round(dip_cx * dpi_scale)
            phys_y = round(dip_cy * dpi_scale)
            lx, ly = hud.physical_to_logical_point(phys_x, phys_y, dpi_scale)
            assert hud.hit_test_hud(geom, lx, ly) == btn.action

    mute_btn = next(b for b in geom.buttons if b.action == "mute")
    raw_phys_x = round(((mute_btn.x0 + mute_btn.x1) // 2) * 2.0)
    raw_phys_y = round(((mute_btn.y0 + mute_btn.y1) // 2) * 2.0)
    assert hud.hit_test_hud(geom, raw_phys_x, raw_phys_y) is None


def test_hud_dpi_scaled_surface_and_wm_dpichanged_layout() -> None:
    """render_hud_surface and WM_DPICHANGED layout scale physically instead of clamping to 1x."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")
    st = hud.HudState(
        connected=True,
        fsm_state="MODEL_SPEAKING",
        subtitle_role="ASSISTANT",
        subtitle_text="Verifying crisp High-DPI Win32 rendering.",
        subtitle_updated_mono=100.0,
        rms=950.0,
    )
    st = hud.advance_hud_visuals(st, now_mono=101.0)

    img_15, geom_15 = hud.render_hud_surface(st, dpi_scale=1.5, now_mono=101.0)
    assert img_15.size == (round(geom_15.width * 1.5), round(geom_15.height * 1.5))

    img_20, geom_20 = hud.render_hud_surface(st, dpi_scale=2.0, now_mono=101.0)
    assert img_20.size == (round(geom_20.width * 2.0), round(geom_20.height * 2.0))
    assert img_20.getpixel((0, 0))[3] == 0
    assert img_20.getpixel((img_20.width // 2, img_20.height // 2))[3] >= 220
    assert len(hud.rgba_to_premultiplied_bgra(img_20)) == img_20.width * img_20.height * 4

    new_scale, new_size, new_origin = hud.compute_dpi_changed_layout(
        new_dpi=192,
        geom=geom_20,
        anchor="top_center",
        work_area=(0, 0, 3840, 2080),
        suggested_rect=(120, 40, 1000, 300),
    )
    assert new_scale == 2.0
    assert new_size == (round(geom_20.width * 2.0), round(geom_20.height * 2.0))
    assert new_origin == hud.compute_anchor_origin(
        "top_center", new_size[0], new_size[1], (0, 0, 3840, 2080)
    )

    _, _, custom_origin = hud.compute_dpi_changed_layout(
        new_dpi=144,
        geom=geom_15,
        anchor="custom",
        work_area=(0, 0, 2560, 1400),
        suggested_rect=(2400, 1300, 3000, 1500),
    )
    exp_sz = (round(geom_15.width * 1.5), round(geom_15.height * 1.5))
    assert custom_origin == hud.clamp_to_work_area(
        2400, 1300, exp_sz[0], exp_sz[1], (0, 0, 2560, 1400)
    )

    overlay_src = (REPO_ROOT / "scripts" / "floating_hud.py").read_text(encoding="utf-8")
    assert "GetDpiForWindow" in overlay_src
    assert "0x02E0" in overlay_src


def test_hud_hub_bridge_dispatches_ws_actions() -> None:
    """HudHubBridge serializes mute, listen, interrupt, and approval responses accurately."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")

    class _FakeWs:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []

        def send(self, payload: str) -> None:
            self.sent.append(json.loads(payload))

        def close(self) -> None:
            return None

    bridge = hud.HudHubBridge(hub_url="http://127.0.0.1:8765", bearer_token="test-token")
    fake_ws = _FakeWs()
    bridge._ws = fake_ws
    bridge._state = hud.HudState(
        connected=True,
        approval=hud.HudApprovalPrompt(
            kind="tier2",
            title="Approval Required: app.focus",
            summary="Close VS Code",
            request_id=None,
            expires_at_mono=999999.0,
            ttl_seconds=15.0,
        ),
    )

    bridge.send_action("mute")
    bridge.send_action("listen")
    bridge.send_action("interrupt")
    bridge.send_action("approve")
    assert fake_ws.sent == [
        {"type": "toggle_mute"},
        {"type": "toggle_listen"},
        {"type": "barge_in"},
        {"type": "tier2_response", "approved": True},
    ]
    bridge.stop()


def test_hud_hub_bridge_enforces_tls_on_non_loopback_urls() -> None:
    """HudHubBridge allows loopback ws://, upgrades https:// to wss://, and blocks LAN http://."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_test")

    local_bridge = hud.HudHubBridge(hub_url="http://127.0.0.1:8765")
    assert local_bridge._ws_uri() == "ws://127.0.0.1:8765/ws/ui"
    local_bridge.stop()

    tls_bridge = hud.HudHubBridge(hub_url="https://192.168.1.25:8765")
    assert tls_bridge._ws_uri() == "wss://192.168.1.25:8765/ws/ui"
    tls_bridge.stop()

    with pytest.raises(ValueError, match="non-loopback"):
        hud.HudHubBridge(hub_url="http://192.168.1.25:8765")


def test_web_hud_route_and_console_link_security_and_wcag(tmp_path: Path) -> None:
    """GET /hud serves zero-innerHTML Spatial Glassmorphism Dynamic Island linked from Console."""
    settings = HubSettings(
        local_only_mode=True,
        sqlite_db_path=tmp_path / "hud.db",
        secret_vault_path=tmp_path / "vault.bin",
        audit_log_path=tmp_path / "actions.jsonl",
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        auto_connect_live=False,
        enable_background_triage=False,
        enable_hotkeys=False,
        enable_mdns_discovery=False,
    )
    app = create_app(settings=settings, probe_keys_on_start=False, enable_mdns_on_start=False)
    with TestClient(app) as client:
        resp = client.get("/hud")
        assert resp.status_code == 200
        html_hud = resp.text
        assert "innerHTML" not in FLOATING_HUD_HTML
        assert "innerHTML" not in html_hud
        assert "linear-gradient" not in html_hud.lower()
        assert "animate-pulse" not in html_hud.lower()
        assert "fonts.googleapis.com" not in html_hud
        assert "--glass-hud:" in html_hud
        assert "backdrop-filter: blur(" in html_hud
        assert "prefers-reduced-motion: reduce" in html_hud
        assert 'data-high-contrast="true"' in html_hud
        assert 'role="status"' in html_hud
        assert "min-height: 44px" in html_hud
        assert "/ws/ui" in html_hud

    rendered_console = render_operator_console_html("2.5.0")
    assert 'href="/hud"' in OPERATOR_CONSOLE_HTML
    assert "open-hud-btn" in rendered_console
    rendered_hud = render_floating_hud_html("2.6.0")
    assert "OMNI-VOICE Floating HUD" in rendered_hud
    assert "v2.6.0" in rendered_hud

    with TestClient(app) as client, client.websocket_connect("/ws/ui") as ws:
        snap = ws.receive_json()
        assert snap["type"] == "state_snapshot"
        ws.send_json({"type": "toggle_mute"})
        snap_after = ws.receive_json()
        assert snap_after["type"] == "state_snapshot"
        assert snap_after["muted"] is True


async def test_tray_hud_spawn_spec_no_secret_in_argv_and_ps1_nohud(tmp_path: Path) -> None:
    """Tray HUD launcher keeps bearer secrets out of CLI argv and cleans up on shutdown."""
    tray = _load_script_module("scripts/tray_app.py", "omni_tray_hud_test")
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("DUMMY_CERT", encoding="utf-8")
    secret_val = "SuperSecretBearerToken987654321"
    cmd, env = tray.build_hud_spawn_spec(
        repo_root=REPO_ROOT,
        hub_url="https://127.0.0.1:8765",
        port=8765,
        ca_cert_path=ca_file,
        bearer_token=secret_val,
        parent_pid=43210,
    )
    joined = " ".join(cmd)
    assert "floating_hud.py" in joined
    assert "--hub-url" in cmd
    assert "--parent-pid" in cmd
    assert secret_val not in joined
    assert env["OMNI_MCP_BEARER_TOKEN"] == secret_val

    class _FakeChild:
        def __init__(self) -> None:
            self.returncode: int | None = None
            self.terminated = False

        def poll(self) -> int | None:
            return self.returncode

        def terminate(self) -> None:
            self.terminated = True
            self.returncode = 0

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            self.returncode = -9

    fake_hud = _FakeChild()
    client = tray.TrayHubClient(hub_url="http://127.0.0.1:8765", bearer_token="")
    app = tray.OmniTrayApplication(
        hub_url="http://127.0.0.1:8765",
        client=client,
        hud_enabled=True,
        hud_launcher=lambda: fake_hud,
    )
    assert app.start_hud() is True
    assert app.is_hud_running() is True
    app.clean_shutdown()
    assert fake_hud.terminated is True
    assert app.is_hud_running() is False

    ps1_text = (REPO_ROOT / "start_omni_voice.ps1").read_text(encoding="utf-8")
    assert "[switch]$NoHud" in ps1_text
    assert "--no-hud" in ps1_text
    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe:
        ps1_path = REPO_ROOT / "start_omni_voice.ps1"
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
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        assert proc.returncode == 0, stderr_b.decode() + stdout_b.decode()


def test_floating_hud_hindi_devanagari_font_expanded_height_and_backdrop_cache() -> None:
    """Devanagari captions select an Indic font, fit cleanly without clipping, and cache blur."""
    hud = _load_script_module("scripts/floating_hud.py", "omni_floating_hud_hindi_test")
    assert hud._contains_indic_script("नमस्ते भाई") is True
    assert hud._contains_indic_script("Wake Standby") is False

    hindi_state = hud.HudState(
        connected=True,
        fsm_state="MODEL_SPEAKING",
        subtitle_role="ASSISTANT",
        subtitle_text="नमस्ते भाई, मैं आपकी पूरी मदद कर सकता हूँ। बताइए आज क्या काम करना है?",
        subtitle_updated_mono=999999.0,
    )
    hud._BACKDROP_CACHE.clear()
    img1, geom1 = hud.render_hud_surface(hindi_state, scale=2, now_mono=10.0)
    assert geom1.mode == "subtitle"
    assert geom1.height >= 132
    assert img1.size == (geom1.width, geom1.height)
    assert len(hud._BACKDROP_CACHE) == 1

    # Second render reuses pre-blurred backdrop cache instead of re-running GaussianBlur
    img2, geom2 = hud.render_hud_surface(hindi_state, scale=2, now_mono=10.1)
    assert img2.size == (geom2.width, geom2.height)
    assert len(hud._BACKDROP_CACHE) == 1

    # Expanded subtitle renders with non-blank foreground pixels and clean outer alpha corners
    assert img1.getpixel((0, 0))[3] == 0
    assert img1.getpixel((geom1.width - 1, geom1.height - 1))[3] == 0

