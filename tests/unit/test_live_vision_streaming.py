"""Unit and integration tests for opt-in ~1 FPS Live Screen & Camera Vision Streaming."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import ALLOWED_LIVE_MODELS, HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML
from core_hub.hud import FLOATING_HUD_HTML
from core_hub.live_client import LiveSessionClient
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION
from core_hub.vision_stream import (
    DesktopScreenGrabber,
    VisionCaptureResult,
    parse_vision_voice_command,
    validate_jpeg_payload,
)
from fastapi.testclient import TestClient
from PIL import Image
from security_policy import PrivacyFilter
from shared_contracts import ConfirmationOrigin

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_jpeg_bytes(
    width: int = 320,
    height: int = 180,
    color: tuple[int, int, int] = (24, 96, 180),
) -> bytes:
    img = Image.new("RGB", (width, height), color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=75)
    return buf.getvalue()


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.wall = 1_760_000_000.0

    def monotonic(self) -> float:
        return self.now

    def time(self) -> float:
        return self.wall


class _DummyLiveSession:
    def __init__(self) -> None:
        self.video_blobs: list[Any] = []
        self.client_contents: list[Any] = []
        self.context_updates: list[dict[str, Any]] = []

    async def send_realtime_input(self, **kwargs: Any) -> None:
        if "video" in kwargs and kwargs["video"] is not None:
            self.video_blobs.append(kwargs["video"])

    async def send_context_update(
        self,
        *,
        system_instruction: str | None = None,
        tools: list[Any] | None = None,
    ) -> None:
        self.context_updates.append({"system_instruction": system_instruction, "tools": tools})

    async def send_client_content(self, *, turns: Any = None, turn_complete: bool = True) -> None:
        self.client_contents.append({"turns": turns, "turn_complete": turn_complete})

    async def send_tool_response(self, **kwargs: Any) -> None:
        return None

    async def receive(self) -> Any:
        if False:
            yield None

    async def close(self) -> None:
        return None


class _FakeScreenFrameProvider:
    def __init__(self) -> None:
        self.proc = "Code.exe"
        self.title = "main.py - Visual Studio Code"
        self.grab_calls = 0

    async def capture_frame(
        self,
        privacy_filter: PrivacyFilter,
        *,
        max_dimension_px: int,
        jpeg_quality: int,
        max_payload_bytes: int,
    ) -> VisionCaptureResult:
        decision = privacy_filter.check_window(self.proc, self.title)
        if not decision.allowed:
            return VisionCaptureResult(
                allowed=False,
                window_title=self.title,
                process_name=self.proc,
                blocked_reason=decision.reason,
                matched_rule=decision.matched_rule,
            )
        self.grab_calls += 1
        jpeg = _make_jpeg_bytes(640, 360)
        assert len(jpeg) <= max_payload_bytes
        return VisionCaptureResult(
            allowed=True,
            jpeg_bytes=jpeg,
            width=640,
            height=360,
            window_title=self.title,
            process_name=self.proc,
        )


def _build_orchestrator(
    tmp_path: Path,
    *,
    clock: _FakeClock | None = None,
    provider: _FakeScreenFrameProvider | None = None,
    connected: bool = True,
    auto_stop_s: float = 900.0,
) -> tuple[OmniOrchestrator, _DummyLiveSession]:
    settings = HubSettings(
        gemini_api_key="AIzaSyTestLiveVisionKey1234567890",
        sqlite_db_path=tmp_path / "vision_test.db",
        secret_vault_path=None,
        audit_log_path=tmp_path / "actions.jsonl",
        streamable_http_bearer_token="test-vision-bearer-token-12345678",
        enable_mdns_discovery=False,
        vision_auto_stop_seconds=auto_stop_s,
    )
    session = _DummyLiveSession()
    live_client = LiveSessionClient(settings)
    live_client._session = session
    live_client._active_model = ALLOWED_LIVE_MODELS[0]
    if not connected:
        live_client._session = None

    orch = OmniOrchestrator(
        settings=settings,
        live_client=live_client,
        screen_frame_provider=provider,
    )
    if clock is not None:
        orch._policy_engine.nonce_manager._clock = clock.monotonic
        orch._policy_engine.nonce_manager._wall_clock = clock.time
    return orch, session


def _load_script_module(rel_path: str, mod_name: str) -> Any:
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_desktop_screen_grabber_fail_closed_and_toctou_privacy() -> None:
    """DesktopScreenGrabber checks PrivacyFilter before and after pixel read and downscales JPEG."""
    pf = PrivacyFilter()
    grab_calls = 0

    def _safe_grab(_bbox: tuple[int, int, int, int]) -> Image.Image:
        nonlocal grab_calls
        grab_calls += 1
        return Image.new("RGB", (1920, 1080), (40, 120, 220))

    # 1. Pre-capture block (banking window) must NEVER invoke grab_region
    blocked_grabber = DesktopScreenGrabber(
        foreground_provider=lambda: (
            "chrome.exe",
            "HDFC Bank NetBanking - Chrome",
            (0, 0, 1920, 1080),
        ),
        grab_region=_safe_grab,
    )
    import asyncio

    blocked_res = asyncio.run(blocked_grabber.capture_frame(pf))
    assert blocked_res.allowed is False
    assert grab_calls == 0
    assert blocked_res.jpeg_bytes is None

    # 2. Occluding sensitive popup over safe window must block BEFORE grabbing pixels
    occluded_grabber = DesktopScreenGrabber(
        foreground_provider=lambda: ("Code.exe", "app.py - Visual Studio Code", (0, 0, 1920, 1080)),
        grab_region=_safe_grab,
        overlap_checker=lambda _bbox, _pf: "Occluding sensitive window 'Bitwarden' overlaps view",
    )
    occ_res = asyncio.run(occluded_grabber.capture_frame(pf))
    assert occ_res.allowed is False
    assert grab_calls == 0
    assert "Bitwarden" in (occ_res.blocked_reason or "")

    # 3. Post-capture TOCTOU switch must discard pixels and block
    toctou_calls = 0

    def _toctou_fg() -> tuple[str | None, str | None, tuple[int, int, int, int] | None]:
        nonlocal toctou_calls
        toctou_calls += 1
        if toctou_calls == 1:
            return ("Code.exe", "app.py - VS Code", (0, 0, 1920, 1080))
        return ("KeePass.exe", "KeePass Vault", (0, 0, 1920, 1080))

    toctou_grabber = DesktopScreenGrabber(
        foreground_provider=_toctou_fg,
        grab_region=_safe_grab,
    )
    toctou_res = asyncio.run(toctou_grabber.capture_frame(pf))
    assert toctou_res.allowed is False
    assert toctou_res.jpeg_bytes is None

    # 4. Safe foreground captures cleanly and scales <= 1024px longest edge
    safe_grabber = DesktopScreenGrabber(
        foreground_provider=lambda: ("Code.exe", "main.py - VS Code", (0, 0, 1920, 1080)),
        grab_region=_safe_grab,
    )
    ok_res = asyncio.run(safe_grabber.capture_frame(pf, max_dimension_px=1024, jpeg_quality=75))
    assert ok_res.allowed is True
    assert ok_res.width == 1024
    assert ok_res.height == 576
    assert ok_res.jpeg_bytes is not None
    validate_jpeg_payload(ok_res.jpeg_bytes, verify_decode=True)


def test_parse_vision_voice_command_distinguishes_share_from_regular_commands() -> None:
    """Voice phrase parser matches Hinglish/English toggles without stealing tool commands."""
    assert parse_vision_voice_command("Screen share shuru kar") == "screen"
    assert parse_vision_voice_command("Please start live screen sharing") == "screen"
    assert parse_vision_voice_command("Camera share chalu karo") == "camera"
    assert parse_vision_voice_command("Screen share band kar") == "off"
    assert parse_vision_voice_command("Stop live vision stream") == "off"

    # Existing regular commands must NOT be hijacked
    assert parse_vision_voice_command("Camera kholo") is None
    assert parse_vision_voice_command("Screen pe Downloads likha hai click kar") is None
    assert parse_vision_voice_command("Volume 40 percent kar") is None


@pytest.mark.asyncio
async def test_orchestrator_screen_vision_privacy_pause_resume_and_timeout(tmp_path: Path) -> None:
    """Orchestrator stays off by default, pauses on sensitive windows, and auto-stops."""
    clock = _FakeClock()
    provider = _FakeScreenFrameProvider()
    orch, live_session = _build_orchestrator(
        tmp_path, clock=clock, provider=provider, auto_stop_s=30.0
    )

    try:
        # Strict opt-in default: OFF
        assert orch.vision_mode == "off"
        assert orch.vision_active is False
        assert (
            "send_realtime_input" in DEFAULT_SYSTEM_INSTRUCTION
            or "Live Screen Share" in DEFAULT_SYSTEM_INSTRUCTION
        )

        await orch.set_vision_mode("screen", source="test")
        assert orch.vision_mode == "screen"

        # Wait briefly for at least 1 loop tick or invoke deterministic tick
        sent_ok = await orch._capture_and_forward_screen_tick()
        assert sent_ok is True
        assert len(live_session.video_blobs) >= 1
        assert live_session.video_blobs[-1].mime_type == "image/jpeg"
        assert orch.vision_privacy_paused is False

        # Simulate switching to sensitive banking/incognito window
        pre_grabs = provider.grab_calls
        pre_blobs = len(live_session.video_blobs)
        provider.proc = "msedge.exe"
        provider.title = "InPrivate - Login Password Vault"
        clock.now += 1.2
        blocked_tick = await orch._capture_and_forward_screen_tick()
        assert blocked_tick is False
        assert orch.vision_privacy_paused is True
        assert orch.vision_active is False
        assert provider.grab_calls == pre_grabs
        assert len(live_session.video_blobs) == pre_blobs

        # Switch back to non-sensitive window -> resumes automatically!
        provider.proc = "Code.exe"
        provider.title = "orchestrator.py - VS Code"
        clock.now += 1.2
        resumed_tick = await orch._capture_and_forward_screen_tick()
        assert resumed_tick is True
        assert orch.vision_privacy_paused is False
        assert len(live_session.video_blobs) > pre_blobs

        # Offline / local-only mode pauses forwarding cleanly
        await orch.set_local_only(True)
        assert orch.vision_active is False
        assert (orch.build_ui_snapshot()["visionPausedReason"] or "").startswith("Offline Ollama")

        await orch.set_local_only(False)

        # Auto-stop safety timeout stops continuous sharing back to off
        clock.now += 35.0
        timeout_tick = await orch._capture_and_forward_screen_tick()
        assert timeout_tick is False
        assert orch.vision_mode == "off"
    finally:
        await orch.close()


@pytest.mark.asyncio
async def test_orchestrator_voice_toggle_screen_share(tmp_path: Path) -> None:
    """Trusted mic transcript toggles live screen share on and off cleanly."""
    provider = _FakeScreenFrameProvider()
    orch, live_session = _build_orchestrator(tmp_path, provider=provider)
    try:
        handled_on = await orch.handle_user_transcript(
            "Screen share shuru kar",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert handled_on is True
        assert orch.vision_mode == "screen"
        assert len(live_session.client_contents) == 1

        handled_off = await orch.handle_user_transcript(
            "Screen share band kar",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert handled_off is True
        assert orch.vision_mode == "off"
    finally:
        await orch.close()


def test_app_ws_audio_camera_stream_and_ws_ui_controls(tmp_path: Path) -> None:
    """Hub /ws/audio rejects unsolicited frames, accepts opt-in JPEGs <=1 FPS, and syncs UI."""
    clock = _FakeClock()
    provider = _FakeScreenFrameProvider()
    orch, live_session = _build_orchestrator(tmp_path, clock=clock, provider=provider)
    settings = orch.settings
    app = create_app(settings=settings, orchestrator=orch)
    headers = {"Authorization": f"Bearer {settings.streamable_http_bearer_token}"}
    sample_jpeg_b64 = base64.b64encode(_make_jpeg_bytes(480, 360)).decode("ascii")

    with TestClient(app) as client:
        health_initial = client.get("/health").json()
        assert health_initial["visionMode"] == "off"
        assert health_initial["visionActive"] is False

        with client.websocket_connect("/ws/audio", headers=headers) as ws_audio:
            # 1. Unsolicited camera video_frame while visionMode == off must fail closed
            ws_audio.send_text(
                json.dumps(
                    {
                        "type": "video_frame",
                        "mimeType": "image/jpeg",
                        "dataBase64": sample_jpeg_b64,
                        "facing": "back",
                    }
                )
            )
            ack_unsolicited = json.loads(ws_audio.receive_text())
            assert ack_unsolicited["type"] == "video_frame_ack"
            assert ack_unsolicited["ok"] is False

            # 2. Android opts into camera vision mode
            ws_audio.send_text(json.dumps({"type": "vision_control", "mode": "camera"}))
            ctrl_ack = json.loads(ws_audio.receive_text())
            assert ctrl_ack["type"] == "vision_control_ack"
            assert ctrl_ack["ok"] is True
            assert ctrl_ack["visionMode"] == "camera"

            # 3. Invalid non-JPEG bytes must be rejected cleanly
            ws_audio.send_text(
                json.dumps(
                    {
                        "type": "video_frame",
                        "mimeType": "image/jpeg",
                        "dataBase64": base64.b64encode(b"not-a-jpeg-file-at-all").decode("ascii"),
                    }
                )
            )
            bad_ack = json.loads(ws_audio.receive_text())
            assert bad_ack["type"] == "video_frame_ack"
            assert bad_ack["ok"] is False

            # 4. Valid camera JPEG streams through to Gemini Live
            ws_audio.send_text(
                json.dumps(
                    {
                        "type": "video_frame",
                        "mimeType": "image/jpeg",
                        "dataBase64": sample_jpeg_b64,
                        "facing": "front",
                    }
                )
            )
            ok_ack = json.loads(ws_audio.receive_text())
            assert ok_ack["type"] == "video_frame_ack"
            assert ok_ack["ok"] is True
            assert ok_ack["framesSent"] == 1
            assert len(live_session.video_blobs) == 1

            # 5. Immediate burst frame within <0.85s is throttled cleanly without forwarding
            ws_audio.send_text(
                json.dumps(
                    {
                        "type": "video_frame",
                        "mimeType": "image/jpeg",
                        "dataBase64": sample_jpeg_b64,
                    }
                )
            )
            throttled_ack = json.loads(ws_audio.receive_text())
            assert throttled_ack["ok"] is False
            assert throttled_ack.get("throttled") is True
            assert len(live_session.video_blobs) == 1

            # 6. Advancing monotonic clock allows next 1 FPS frame cleanly
            clock.now += 1.05
            ws_audio.send_text(
                json.dumps(
                    {
                        "type": "video_frame",
                        "mimeType": "image/jpeg",
                        "dataBase64": sample_jpeg_b64,
                    }
                )
            )
            ws_audio.send_text(json.dumps({"type": "ping"}))
            pong = json.loads(ws_audio.receive_text())
            assert pong["type"] == "pong"
            assert orch.vision_frames_sent == 2

        # Disconnecting Android /ws/audio automatically stops camera mode cleanly!
        health_after_disconnect = client.get("/health").json()
        assert health_after_disconnect["visionMode"] == "off"

        # /ws/ui toggle_screen_share toggles screen mode cleanly
        with client.websocket_connect("/ws/ui") as ws_ui:
            initial = json.loads(ws_ui.receive_text())
            assert initial["visionMode"] == "off"
            ws_ui.send_text(json.dumps({"type": "toggle_screen_share"}))
            updated = json.loads(ws_ui.receive_text())
            assert updated["visionMode"] == "screen"
            ws_ui.send_text(json.dumps({"type": "toggle_screen_share"}))
            stopped = json.loads(ws_ui.receive_text())
            assert stopped["visionMode"] == "off"


def test_console_hud_and_tray_vision_surfaces() -> None:
    """Console, Web HUD, Native HUD, and Tray reflect live vision & privacy status."""
    assert "toggle-vision-btn" in OPERATOR_CONSOLE_HTML
    assert "vision-status-badge" in OPERATOR_CONSOLE_HTML
    assert "hud-vision-btn" in FLOATING_HUD_HTML
    assert "innerHTML" not in FLOATING_HUD_HTML

    hud = _load_script_module("scripts/floating_hud.py", "omni_hud_vision_test")
    tray = _load_script_module("scripts/tray_app.py", "omni_tray_vision_test")

    st = hud.HudState()
    st = hud.reduce_hud_event(
        st,
        {
            "type": "state_snapshot",
            "fsmState": "LISTENING",
            "visionMode": "screen",
            "visionPrivacyPaused": True,
            "visionBlockedReason": "Blocked sensitive window",
            "visionFramesSent": 7,
        },
    )
    assert st.vision_mode == "screen"
    assert st.vision_privacy_paused is True
    assert st.vision_frames_sent == 7
    tone, label, _ = hud.classify_hud_tone_and_label(st)
    assert tone == hud.HudTone.WARN
    assert label == "Privacy Paused"

    geom = hud.compute_hud_geometry(st)
    vis_btn = next(b for b in geom.buttons if b.action == "vision")
    vis_cx = (vis_btn.x0 + vis_btn.x1) // 2
    vis_cy = (vis_btn.y0 + vis_btn.y1) // 2
    assert hud.hit_test_hud(geom, vis_cx, vis_cy) == "vision"
    img, _ = hud.render_hud_surface(st, scale=2)
    assert img.size == (geom.width, geom.height)

    class _FakeWs:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []

        def send(self, text: str) -> None:
            self.sent.append(json.loads(text))

    bridge = hud.HudHubBridge(hub_url="https://127.0.0.1:8765", bearer_token="tok")
    fake_ws = _FakeWs()
    bridge._ws = fake_ws
    bridge.send_action("vision")
    assert fake_ws.sent[-1] == {"type": "toggle_screen_share"}

    snap = tray.determine_tray_visual_state(
        {
            "status": "ok",
            "fsmState": "LISTENING",
            "visionMode": "screen",
            "visionPrivacyPaused": False,
        }
    )
    assert snap.vision_mode == "screen"
    assert "[Vision Live]" in snap.tooltip
