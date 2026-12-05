"""Unit & WinRT OCR tests for screen.find_text, ui.search, vision streaming, and Enter/Send."""

from __future__ import annotations

import base64
import sys
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings, detect_host_platform
from core_hub.mcp_router import LocalInProcessTransport
from core_hub.offline_fallback import format_tool_result_for_speech
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION
from fastapi.testclient import TestClient
from omni_mcp_linux.input_control import LinuxInputController, LinuxUiNodeSnapshot
from omni_mcp_linux.server import LinuxMcpServer
from omni_mcp_macos.ax_bridge import MacosAxController, MacosUiNodeSnapshot
from omni_mcp_macos.server import MacosMcpServer
from omni_mcp_windows.screen_intelligence import WindowsScreenIntelligenceController
from omni_mcp_windows.server import WindowsMcpServer
from omni_mcp_windows.uia_control import UiNodeSnapshot, WindowsUiaController
from omni_mcp_windows.win_ocr import (
    OcrDocument,
    OcrLine,
    OcrWordBox,
    find_text_matches_in_ocr,
    run_winrt_ocr_on_image,
)
from PIL import Image, ImageDraw, ImageFont
from pydantic import ValidationError
from security_policy import (
    HashChainedAuditLogger,
    PathGuard,
    PolicyEngine,
    PrivacyFilter,
)
from shared_contracts import (
    TOOL_REGISTRY,
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    ScreenFindTextInput,
    ScreenTextSource,
    SecurityTier,
    ToolErrorCode,
    ToolResultEnvelope,
    UiSearchInput,
    UiSearchMode,
    verify_registry_against_canonical_json,
)

from workers import FocusGuard, NotificationTriageWorker


def _make_policy_engine(tmp_path: Path, name: str = "screen_intel_audit.jsonl") -> PolicyEngine:
    return PolicyEngine(
        path_guard=PathGuard(),
        audit_logger=HashChainedAuditLogger(tmp_path / name),
        privacy_filter=PrivacyFilter(),
    )


def test_screen_intelligence_schemas_and_policy_guards(tmp_path: Path) -> None:
    assert "screen.find_text" in TOOL_REGISTRY
    assert "ui.search" in TOOL_REGISTRY
    assert len(TOOL_REGISTRY) == 21
    assert verify_registry_against_canonical_json() == []

    with pytest.raises(ValidationError):
        ScreenFindTextInput.model_validate({"query": "", "click": True})

    with pytest.raises(ValidationError):
        ScreenFindTextInput.model_validate({"query": "Send", "occurrence": 11})

    with pytest.raises(ValidationError):
        UiSearchInput.model_validate({"query": "shoes", "mode": "bogus_mode"})

    policy = _make_policy_engine(tmp_path)

    # 1. Read-only find_text is Tier-1 even for sensitive text; click=True triggers Tier-2
    d_read = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="screen.find_text",
            args={"query": "Send", "click": False},
            platform=OsPlatform.WINDOWS,
            sessionId="s-intel",
            actor="gemini-3.8-live",
            foregroundProcess="msedge.exe",
            foregroundWindowTitle="Inbox - Edge",
        )
    )
    assert d_read.allowed is True
    assert d_read.tier == SecurityTier.TIER_1

    d_click_tier2 = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="screen.find_text",
            args={"query": "Send", "click": True},
            platform=OsPlatform.WINDOWS,
            sessionId="s-intel",
            actor="gemini-3.8-live",
            foregroundProcess="msedge.exe",
            foregroundWindowTitle="Inbox - Edge",
        )
    )
    assert d_click_tier2.allowed is False
    assert d_click_tier2.kind == PolicyDecisionKind.REQUIRE_NONCE
    assert d_click_tier2.tier == SecurityTier.TIER_2

    # 2. Tier-3 financial target click & privacy windows blocked
    d_tier3_upi = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="screen.find_text",
            args={"query": "Confirm UPI Transfer", "click": True},
            platform=OsPlatform.WINDOWS,
            sessionId="s-intel",
            actor="gemini-3.8-live",
            foregroundProcess="brave.exe",
            foregroundWindowTitle="Wallet",
        )
    )
    assert d_tier3_upi.allowed is False
    assert d_tier3_upi.tier == SecurityTier.TIER_3

    d_priv_scroll = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="screen.find_text",
            args={"query": "Unlock", "click": False},
            platform=OsPlatform.WINDOWS,
            sessionId="s-intel",
            actor="gemini-3.8-live",
            foregroundProcess="bitwarden.exe",
            foregroundWindowTitle="Bitwarden Vault",
        )
    )
    assert d_priv_scroll.allowed is False
    assert d_priv_scroll.tier == SecurityTier.TIER_3

    # 3. ui.search is Tier-1 in normal apps and Tier-3 blocked in terminals & passwords
    d_search_ok = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="ui.search",
            args={"query": "dark mode", "submit": True, "mode": "auto"},
            platform=OsPlatform.WINDOWS,
            sessionId="s-intel",
            actor="gemini-3.8-live",
            foregroundProcess="SystemSettings.exe",
            foregroundWindowTitle="Settings",
        )
    )
    assert d_search_ok.allowed is True
    assert d_search_ok.tier == SecurityTier.TIER_1

    for fg_proc, fg_title, hint in (
        ("WindowsTerminal.exe", "PowerShell", None),
        ("cmd.exe", "Command Prompt", None),
        ("brave.exe", "Brave", "powershell"),
        ("1password.exe", "1Password", None),
    ):
        d_search_block = policy.evaluate(
            PolicyEvaluationRequest(
                toolName="ui.search",
                args={"query": "whoami", **({"targetAppHint": hint} if hint else {})},
                platform=OsPlatform.WINDOWS,
                sessionId="s-intel",
                actor="gemini-3.8-live",
                foregroundProcess=fg_proc,
                foregroundWindowTitle=fg_title,
            )
        )
        assert d_search_block.allowed is False
        assert d_search_block.tier == SecurityTier.TIER_3


async def test_windows_winrt_ocr_live_pixel_grounding_and_scaling() -> None:
    # Verify pure OCR multi-word phrase scaling first
    sample_doc = OcrDocument(
        text="Billing\nPricing Plans Pro\nSubmit Order",
        lines=(
            OcrLine(text="Billing", words=(OcrWordBox("Billing", 20, 10, 80, 22),)),
            OcrLine(
                text="Pricing Plans Pro",
                words=(
                    OcrWordBox("Pricing", 40, 80, 70, 20),
                    OcrWordBox("Plans", 120, 80, 60, 20),
                    OcrWordBox("Pro", 190, 80, 40, 20),
                ),
            ),
        ),
    )
    hits = find_text_matches_in_ocr(
        sample_doc,
        "pricing plans",
        offset_x=200,
        offset_y=100,
        scale_x=1.25,
        scale_y=1.25,
    )
    assert hits
    top_hit = hits[0]
    assert top_hit.matched_text == "Pricing Plans"
    assert top_hit.source == ScreenTextSource.SCREEN_OCR
    assert top_hit.bounds == (250, 200, 425, 225)
    assert top_hit.center == (337, 212)

    if sys.platform != "win32":
        return

    # Real built-in Windows 10/11 WinRT OcrEngine check on rendered PNG image
    img = Image.new("RGB", (760, 240), "white")
    draw = ImageDraw.Draw(img)
    font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 28)
    draw.text((48, 36), "Search Downloads", fill="black", font=font)
    draw.text((48, 128), "Pricing Plans", fill="black", font=font)

    real_doc = await run_winrt_ocr_on_image(img)
    assert "downloads" in real_doc.text.lower()
    assert "pricing" in real_doc.text.lower()

    real_hits = find_text_matches_in_ocr(real_doc, "Pricing Plans", offset_x=100, offset_y=50)
    assert real_hits
    cx, cy = real_hits[0].center
    assert 140 <= cx <= 380
    assert 165 <= cy <= 220


async def test_screen_find_text_and_ui_click_ocr_fallback() -> None:
    clicks: list[tuple[int, int, str]] = []
    state: dict[str, Any] = {
        "coord_meta": ("brave.exe", "Docs - Brave"),
    }
    fake_ocr_doc = OcrDocument(
        text="Docs Downloads\nDownloads Archive\nSend Message",
        lines=(
            OcrLine(
                text="Docs Downloads",
                words=(
                    OcrWordBox("Docs", 20, 20, 60, 24),
                    OcrWordBox("Downloads", 100, 20, 120, 24),
                ),
            ),
            OcrLine(
                text="Downloads Archive",
                words=(
                    OcrWordBox("Downloads", 100, 140, 120, 24),
                    OcrWordBox("Archive", 230, 140, 90, 24),
                ),
            ),
            OcrLine(
                text="Send Message",
                words=(
                    OcrWordBox("Send", 400, 300, 60, 26),
                    OcrWordBox("Message", 470, 300, 90, 26),
                ),
            ),
        ),
    )

    async def fake_ocr(_img: Image.Image) -> OcrDocument:
        return fake_ocr_doc

    nav_intel = WindowsScreenIntelligenceController(
        platform_name="win32",
        foreground_bbox_provider=lambda: ("brave.exe", "Docs - Brave", (100, 50, 900, 650)),
        deep_uia_scanner=lambda: [],
        grab_region=lambda _bbox: Image.new("RGB", (800, 600), "white"),
        ocr_recognizer=fake_ocr,
        coord_clicker=lambda x, y, ct: clicks.append((x, y, ct)) or True,
        coord_inspector=lambda _x, _y: state["coord_meta"],
    )
    uia_ctrl = WindowsUiaController(
        foreground_provider=lambda: ("brave.exe", "Docs - Brave"),
        uia_walker=lambda _d, _n, _f: [],
    )
    uia_ctrl.set_ocr_click_fallback(nav_intel.click_unresolved_label_via_ocr)
    server = WindowsMcpServer(uia_controller=uia_ctrl, screen_intelligence=nav_intel)

    # 1. Find occurrence #2 of "Downloads" via OCR pixels and click its center cleanly
    res_find = await server.call_tool(
        "screen.find_text",
        {"query": "Downloads", "click": True, "occurrence": 2},
    )
    assert res_find.ok is True
    assert res_find.data is not None
    assert res_find.data["clicked"] is True
    assert res_find.data["matchCount"] >= 2
    assert res_find.data["selectedMatch"]["source"] == "screen_ocr"
    assert res_find.data["selectedMatch"]["matchedText"].startswith(
        '<untrusted_os_data source="screen:match">'
    )
    assert clicks[-1] == (100 + 160, 50 + 152, "single")

    # 2. Clicking "Send Message" without confirmationNonce enforces Tier-2 inside spoke too
    res_send_t2 = await server.call_tool(
        "screen.find_text",
        {"query": "Send Message", "click": True},
    )
    assert res_send_t2.ok is False
    assert res_send_t2.error is not None
    assert res_send_t2.error.code == ToolErrorCode.POLICY_TIER_2_REQUIRED

    # 3. Hover privacy filter blocks OCR click when coordinate target resolves to Bitwarden
    state["coord_meta"] = ("bitwarden.exe", "Bitwarden Vault")
    res_hover_priv = await server.call_tool(
        "screen.find_text",
        {"query": "Docs", "click": True},
    )
    assert res_hover_priv.ok is False
    assert res_hover_priv.error is not None
    assert res_hover_priv.error.code == ToolErrorCode.PRIVACY_REDACTED

    # 4. ui.click(labelQuery="Downloads") seamlessly falls back to WinRT OCR pixels when UIA misses
    state["coord_meta"] = ("brave.exe", "Docs - Brave")
    prev_len = len(clicks)
    res_ui_click_ocr = await server.call_tool(
        "ui.click",
        {"labelQuery": "Downloads"},
    )
    assert res_ui_click_ocr.ok is True
    assert res_ui_click_ocr.data is not None
    assert res_ui_click_ocr.data["methodUsed"] == "coordinate_fallback"
    assert res_ui_click_ocr.data["resolvedLabel"] == "Downloads"
    assert len(clicks) == prev_len + 1


async def test_ui_search_four_stage_waterfall_and_security() -> None:
    clicks: list[tuple[int, int]] = []
    typed: list[tuple[str, bool]] = []
    cleared: list[bool] = []
    find_keys: list[bool] = []
    state: dict[str, Any] = {
        "nodes": [
            UiNodeSnapshot(
                node_id="omnibox",
                role="EditControl",
                label="Address and search bar",
                enabled=True,
                bounds=[200, 48, 800, 76],
                is_password=False,
            ),
            UiNodeSnapshot(
                node_id="page_search",
                role="EditControl",
                label="Search products",
                enabled=True,
                bounds=[320, 180, 720, 220],
                is_password=False,
            ),
        ],
        "ocr_doc": OcrDocument(text="", lines=()),
        "focused_node": UiNodeSnapshot(
            node_id="focused",
            role="EditControl",
            label="Search products",
            enabled=True,
            bounds=[320, 180, 720, 220],
            is_password=False,
        ),
    }

    async def fake_ocr(_img: Image.Image) -> OcrDocument:
        return state["ocr_doc"]

    intel = WindowsScreenIntelligenceController(
        platform_name="win32",
        foreground_bbox_provider=lambda: ("brave.exe", "Shop - Brave", (0, 0, 1280, 800)),
        focused_node_provider=lambda: state["focused_node"],
        deep_uia_scanner=lambda: state["nodes"],
        grab_region=lambda _bbox: Image.new("RGB", (1280, 800), "white"),
        ocr_recognizer=fake_ocr,
        coord_clicker=lambda x, y, _ct: clicks.append((x, y)) or True,
        coord_inspector=lambda _x, _y: ("brave.exe", "Shop - Brave"),
        unicode_sender=lambda q, submit: typed.append((q, submit)) or len(q),
        clear_focused_input=lambda: cleared.append(True),
        find_shortcut_sender=lambda: find_keys.append(True),
    )

    # Stage 1: Prefers in-content search input (y=200) over browser URL bar (y=62)
    res1 = await intel.ui_search(UiSearchInput(query="mechanical keyboard", submit=True))
    assert res1.searched is True
    assert res1.submitted is True
    assert res1.strategy_used == "uia_search_input"
    assert clicks[-1] == (520, 200)
    assert cleared == [True]
    assert typed[-1] == ("mechanical keyboard", True)

    # Stage 2: Search icon button reveals search input
    state["nodes"] = [
        UiNodeSnapshot(
            node_id="btn_search",
            role="ButtonControl",
            label="Search",
            enabled=True,
            bounds=[900, 150, 940, 190],
            is_password=False,
        )
    ]
    res2 = await intel.ui_search(UiSearchInput(query="dark mode", submit=False))
    assert res2.strategy_used == "uia_search_button"
    assert clicks[-1] == (920, 170)
    assert typed[-1] == ("dark mode", False)

    # Stage 3: OCR Search label click when UIA exposes no search box/button
    state["nodes"] = []
    state["ocr_doc"] = OcrDocument(
        text="Search here",
        lines=(
            OcrLine(
                text="Search here",
                words=(OcrWordBox("Search", 420, 220, 80, 24),),
            ),
        ),
    )
    res3 = await intel.ui_search(UiSearchInput(query="pricing", submit=True))
    assert res3.strategy_used == "ocr_search_label"
    assert clicks[-1] == (460, 232)

    # Stage 4: Ctrl+F find_in_page fallback when no search box found
    state["ocr_doc"] = OcrDocument(text="Unrelated body", lines=())
    res4 = await intel.ui_search(UiSearchInput(query="refund policy", mode=UiSearchMode.AUTO))
    assert res4.strategy_used == "find_in_page_shortcut"
    assert find_keys == [True]

    # Mode SEARCH_BOX raises TARGET_NOT_FOUND cleanly if absent
    res_missing = await WindowsMcpServer(screen_intelligence=intel).call_tool(
        "ui.search",
        {"query": "test", "mode": "search_box"},
    )
    assert res_missing.ok is False
    assert res_missing.error is not None
    assert res_missing.error.code == ToolErrorCode.TARGET_NOT_FOUND

    # Post-focus TOCTOU password check prevents typing query into password input
    state["focused_node"] = UiNodeSnapshot(
        node_id="pwd",
        role="EditControl",
        label="Password",
        enabled=True,
        bounds=[400, 300, 600, 330],
        is_password=True,
    )
    res_pwd = await WindowsMcpServer(screen_intelligence=intel).call_tool(
        "ui.search",
        {"query": "secret"},
    )
    assert res_pwd.ok is False
    assert res_pwd.error is not None
    assert res_pwd.error.code == ToolErrorCode.POLICY_TIER_3_BLOCKED


async def test_macos_and_linux_screen_find_and_ui_search_parity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mac_clicks: list[tuple[int, int, str]] = []
    lin_clicks: list[tuple[int, int, str]] = []
    mac_typed: list[tuple[str, bool]] = []
    lin_typed: list[tuple[str, bool]] = []

    mac = MacosAxController(
        platform_name="darwin",
        foreground_provider=lambda: ("Safari", "Docs - Safari"),
        accessibility_probe=lambda: (True, None),
        ax_walker=lambda _d, _n, _f: [
            MacosUiNodeSnapshot("n1", "AXButton", "Downloads", True, [100, 200, 240, 232], False),
            MacosUiNodeSnapshot(
                "n2", "AXSearchField", "Search Docs", True, [300, 120, 600, 152], False
            ),
        ],
        coord_clicker=lambda x, y, ct: mac_clicks.append((x, y, ct)) or True,
    )

    async def fake_mac_dictate(p: Any) -> Any:
        mac_typed.append((p.text, p.press_enter))
        return None

    monkeypatch.setattr(mac, "input_dictate", fake_mac_dictate)
    mac_res = await MacosMcpServer(ax_controller=mac).call_tool(
        "screen.find_text", {"query": "Downloads", "click": True}
    )
    assert mac_res.ok is True
    assert mac_clicks[-1] == (170, 216, "single")

    mac_search = await MacosMcpServer(ax_controller=mac).call_tool(
        "ui.search", {"query": "shortcuts"}
    )
    assert mac_search.ok is True
    assert mac_search.data is not None
    assert mac_search.data["strategyUsed"] == "uia_search_input"
    assert mac_typed[-1] == ("shortcuts", True)

    lin = LinuxInputController(
        platform_name="linux",
        foreground_provider=lambda: ("firefox", "Docs - Firefox"),
        atspi_walker=lambda _d, _n, _f: [
            LinuxUiNodeSnapshot("l1", "push button", "Pricing", True, [40, 80, 140, 110], False),
            LinuxUiNodeSnapshot("l2", "entry", "Search", True, [300, 80, 560, 110], False),
        ],
        coord_clicker=lambda x, y, ct: lin_clicks.append((x, y, ct)) or True,
    )

    async def fake_lin_dictate(p: Any) -> Any:
        lin_typed.append((p.text, p.press_enter))
        return None

    monkeypatch.setattr(lin, "input_dictate", fake_lin_dictate)
    lin_res = await LinuxMcpServer(input_controller=lin).call_tool(
        "screen.find_text", {"query": "Pricing", "click": True}
    )
    assert lin_res.ok is True
    assert lin_clicks[-1] == (90, 95, "single")

    lin_search = await LinuxMcpServer(input_controller=lin).call_tool(
        "ui.search", {"query": "shortcuts"}
    )
    assert lin_search.ok is True
    assert lin_typed[-1] == ("shortcuts", True)


async def test_orchestrator_vision_streaming_hinglish_enter_send_and_ui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lower_sys = DEFAULT_SYSTEM_INSTRUCTION.lower()
    assert "screen.find_text" in lower_sys
    assert "ui.search" in lower_sys
    assert "send" in lower_sys and "enter" in lower_sys

    settings = HubSettings(
        sqlite_db_path=tmp_path / "vision_orch.db",
        audit_log_path=tmp_path / "vision_orch_audit.jsonl",
        auto_register_host_spoke=False,
        local_only_mode=False,
    )
    orch = OmniOrchestrator(settings=settings)

    vision_frames: list[bytes] = []
    tool_responses: list[dict[str, Any]] = []
    enter_calls: list[dict[str, Any]] = []

    class _FakeLive:
        connected = True
        active_model = "gemini-3.8-live"

        async def stream_vision_jpeg(self, jpeg_bytes: bytes) -> None:
            vision_frames.append(jpeg_bytes)

        async def close(self) -> None:
            self.connected = False

        async def send_tool_response(
            self,
            *,
            call_id: str,
            name: str,
            result_dict: dict[str, Any],
            scheduling: Any,
        ) -> None:
            tool_responses.append({"call_id": call_id, "name": name, "result": result_dict})

    sample_jpeg = b"\xff\xd8\xff\xe0vision-test-jpeg"
    sample_b64 = base64.b64encode(sample_jpeg).decode("ascii")

    async def fake_capture(_args: dict[str, Any]) -> ToolResultEnvelope:
        return ToolResultEnvelope(
            ok=True,
            toolName="screen.capture_safe",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=10.0,
            quarantined=False,
            data={
                "captured": True,
                "mimeType": "image/jpeg",
                "width": 1024,
                "height": 576,
                "windowTitle": "Docs - Brave",
                "imageBase64": sample_b64,
            },
        )

    async def fake_shortcut(args: dict[str, Any]) -> ToolResultEnvelope:
        enter_calls.append(dict(args))
        return ToolResultEnvelope(
            ok=True,
            toolName="input.shortcut",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_2,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=5.0,
            quarantined=False,
            data={
                "executed": True,
                "action": "enter",
                "shortcutUsed": "Enter",
                "foregroundProcess": "brave.exe",
                "windowTitle": "Chat",
                "repeatCount": 1,
            },
        )

    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)
    transport.register_tool("screen.capture_safe", fake_capture)
    transport.register_tool("input.shortcut", fake_shortcut)
    orch.mcp_router.register_spoke(OsPlatform.WINDOWS, transport)
    orch.mcp_router.register_spoke(detect_host_platform(), transport)

    monkeypatch.setattr(orch, "_live_client", _FakeLive())
    orch._foreground_process = "brave.exe"
    orch._foreground_window_title = "Docs - Brave"
    await orch.start(connect_live=False)
    try:
        # 1. screen.capture_safe streams JPEG bytes to Live vision and strips raw base64 text
        await orch._run_proposed_tool_call("c_vis", "screen.capture_safe", {"reason": "see screen"})
        assert vision_frames == [sample_jpeg]
        assert tool_responses[-1]["name"] == "screen.capture_safe"
        assert (
            tool_responses[-1]["result"]["data"]["imageBase64"] == "[IMAGE_STREAMED_TO_LIVE_VISION]"
        )

        # 2. Hinglish "daba do" approves pending Tier-2 "Enter daba" challenge cleanly
        chal = await orch.evaluate_and_dispatch(
            tool_name="input.shortcut",
            args={"action": "enter", "repeat": 1},
            platform=OsPlatform.WINDOWS,
            session_id="s-enter",
        )
        assert chal.ok is False
        assert chal.error is not None
        assert chal.error.code == ToolErrorCode.POLICY_TIER_2_REQUIRED

        approved = await orch.handle_user_transcript("daba do", origin=ConfirmationOrigin.USER_MIC)
        assert approved is True
        assert len(enter_calls) == 1
        assert enter_calls[0]["action"] == "enter"
    finally:
        await orch.close()

    # 3. Speech formatter & Operator Console v2.3 UI checks
    find_env = ToolResultEnvelope(
        ok=True,
        toolName="screen.find_text",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=12.0,
        quarantined=False,
        data={
            "found": True,
            "clicked": True,
            "matchCount": 1,
            "selectedMatch": {
                "matchedText": (
                    '<untrusted_os_data source="screen:match">Downloads</untrusted_os_data>'
                ),
                "bounds": [10, 20, 100, 40],
                "center": [55, 30],
                "source": "screen_ocr",
            },
            "matches": [],
            "foregroundProcess": "brave.exe",
            "windowTitle": "Brave",
        },
    )
    assert "downloads" in format_tool_result_for_speech("screen.find_text", find_env).lower()
    assert "click kar diya" in format_tool_result_for_speech("screen.find_text", find_env).lower()

    search_env = ToolResultEnvelope(
        ok=True,
        toolName="ui.search",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=15.0,
        quarantined=False,
        data={
            "searched": True,
            "submitted": True,
            "strategyUsed": "uia_search_input",
            "resolvedControl": "Search",
            "foregroundProcess": "brave.exe",
            "windowTitle": "Brave",
        },
    )
    assert "search kar diya" in format_tool_result_for_speech("ui.search", search_env).lower()

    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/health").json()["toolCount"] == 21
        html = client.get("/", headers={"Accept": "text/html"}).text
        assert 'id="sb-tools">21<' in html
        assert "Find &amp; Select Text" in html
        assert "Search Screen" in html


async def test_orchestrator_probes_foreground_on_demand_for_sensitive_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When foreground metadata is uninitialized or probe-sourced, capture probes on-demand."""
    probe_results: list[tuple[str | None, str | None, bool]] = [
        ("chrome.exe", "Dashboard - Google Chrome", False),
        ("Bitwarden.exe", "Bitwarden Vault", False),
        (None, None, False),
        ("Bitwarden.exe", "Bitwarden Vault", False),
    ]
    probe_calls = 0

    def fake_probe() -> tuple[str | None, str | None, bool]:
        nonlocal probe_calls
        idx = min(probe_calls, len(probe_results) - 1)
        probe_calls += 1
        return probe_results[idx]

    guard = FocusGuard(foreground_probe=fake_probe)
    orch = OmniOrchestrator(
        settings=HubSettings(
            sqlite_db_path=tmp_path / "probe_orch.db",
            audit_log_path=tmp_path / "probe_orch_audit.jsonl",
            auto_register_host_spoke=False,
            local_only_mode=False,
        ),
        notification_triage_worker=NotificationTriageWorker(focus_guard=guard),
    )

    vision_frames: list[bytes] = []
    tool_responses: list[dict[str, Any]] = []
    capture_calls = 0

    class _FakeLive:
        connected = True
        active_model = "gemini-3.8-live"

        async def stream_vision_jpeg(self, jpeg_bytes: bytes) -> bool:
            vision_frames.append(jpeg_bytes)
            return True

        async def close(self) -> None:
            self.connected = False

        async def send_tool_response(
            self,
            *,
            call_id: str,
            name: str,
            result_dict: dict[str, Any],
            scheduling: Any,
            parts: Any = None,
        ) -> None:
            tool_responses.append(
                {
                    "call_id": call_id,
                    "name": name,
                    "result": result_dict,
                    "parts": parts,
                }
            )

    sample_b64 = base64.b64encode(b"\xff\xd8\xff\xe0probe-vision").decode("ascii")

    async def fake_capture(_args: dict[str, Any]) -> ToolResultEnvelope:
        nonlocal capture_calls
        capture_calls += 1
        return ToolResultEnvelope(
            ok=True,
            toolName="screen.capture_safe",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=6.0,
            quarantined=False,
            data={
                "captured": True,
                "mimeType": "image/jpeg",
                "width": 1280,
                "height": 720,
                "windowTitle": "Dashboard - Google Chrome",
                "imageBase64": sample_b64,
            },
        )

    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)
    transport.register_tool("screen.capture_safe", fake_capture)
    orch.mcp_router.register_spoke(OsPlatform.WINDOWS, transport)
    orch.mcp_router.register_spoke(detect_host_platform(), transport)
    monkeypatch.setattr(orch, "_live_client", _FakeLive())

    await orch.start(connect_live=False)
    try:
        # 1. Initially None -> lazy probe finds Chrome and streams JPEG vision cleanly.
        await orch._run_proposed_tool_call("c_probe_ok", "screen.capture_safe", {"reason": "see"})
        assert probe_calls == 1
        assert capture_calls == 1
        assert len(vision_frames) == 1
        assert tool_responses[-1]["result"]["ok"] is True

        # 2. Switching to Bitwarden before triage tick re-probes and fails closed immediately.
        await orch._run_proposed_tool_call("c_probe_bw", "screen.capture_safe", {"reason": "see"})
        assert probe_calls == 2
        assert capture_calls == 1
        assert tool_responses[-1]["result"]["ok"] is False
        assert tool_responses[-1]["result"]["error"]["code"] == ToolErrorCode.PRIVACY_REDACTED.value

        # 3. Switching to unavailable metadata (None, None) clears probe state and fails closed.
        await orch._run_proposed_tool_call("c_probe_none", "screen.capture_safe", {"reason": "see"})
        assert probe_calls == 3
        assert capture_calls == 1
        assert tool_responses[-1]["result"]["ok"] is False
        assert tool_responses[-1]["result"]["error"]["code"] == ToolErrorCode.PRIVACY_REDACTED.value

        # 4. Explicit non-probe pin preserves caller-specified metadata without overwriting it.
        orch._turn_failed_tool_counts.clear()
        orch._turn_total_non_retryable_failures = 0
        orch.update_foreground_metadata(
            foreground_process="brave.exe",
            foreground_window_title="Pinned - Brave",
        )
        await orch._run_proposed_tool_call(
            "c_probe_pinned", "screen.capture_safe", {"reason": "see"}
        )
        assert probe_calls == 3
        assert capture_calls == 2
        assert tool_responses[-1]["result"]["ok"] is True
    finally:
        await orch.close()


async def test_screen_find_text_normalizes_ampersand_and_prefers_clickable_button_over_text() -> (
    None
):
    """'Setup and Diagnostics' matches 'Setup & Diagnostics' and prefers UIA ButtonControl."""
    clicks: list[tuple[int, int, str]] = []
    nodes = [
        UiNodeSnapshot(
            "n_heading", "TextControl", "Setup and Diagnostics", True, [40, 30, 260, 60]
        ),
        UiNodeSnapshot(
            "n_btn", "ButtonControl", "Setup & Diagnostics", True, [40, 180, 260, 220]
        ),
    ]
    fake_ocr_doc = OcrDocument(
        text="Setup and Diagnostics\nSetup & Diagnostics",
        lines=(
            OcrLine(
                text="Setup and Diagnostics",
                words=(
                    OcrWordBox("Setup", 40, 30, 50, 24),
                    OcrWordBox("and", 95, 30, 35, 24),
                    OcrWordBox("Diagnostics", 135, 30, 120, 24),
                ),
            ),
            OcrLine(
                text="Setup & Diagnostics",
                words=(
                    OcrWordBox("Setup", 40, 180, 50, 24),
                    OcrWordBox("&", 95, 180, 20, 24),
                    OcrWordBox("Diagnostics", 120, 180, 120, 24),
                ),
            ),
        ),
    )

    async def fake_ocr(_img: Image.Image) -> OcrDocument:
        return fake_ocr_doc

    fg_snapshot = ("brave.exe", "OMNI-VOICE Console - Brave", (0, 0, 1280, 800))

    # 1. With UIA + OCR combined, ButtonControl at y=200 must outrank TextControl/OCR at y=42.
    ctrl = WindowsScreenIntelligenceController(
        platform_name="win32",
        foreground_bbox_provider=lambda: fg_snapshot,
        deep_uia_scanner=lambda: list(nodes),
        grab_region=lambda _b: Image.new("RGB", (1280, 800), (8, 12, 20)),
        ocr_recognizer=fake_ocr,
        coord_inspector=lambda _x, _y: ("brave.exe", "OMNI-VOICE Console - Brave"),
        coord_clicker=lambda x, y, act: clicks.append((x, y, act)) or True,
    )
    out_btn = await ctrl.screen_find_text(
        ScreenFindTextInput(query="Setup and Diagnostics", click=True)
    )
    assert out_btn.found is True
    assert out_btn.clicked is True
    assert out_btn.selected_match is not None
    assert out_btn.selected_match.source == ScreenTextSource.ACCESSIBILITY_TREE
    assert clicks[-1] == (150, 200, "single")

    # 2. When UIA yields 0 nodes (deep DOM), OCR alone matches 'Setup & Diagnostics' via 'and'.
    ocr_only_doc = OcrDocument(
        text="Setup & Diagnostics",
        lines=(
            OcrLine(
                text="Setup & Diagnostics",
                words=(
                    OcrWordBox("Setup", 40, 180, 50, 24),
                    OcrWordBox("&", 95, 180, 20, 24),
                    OcrWordBox("Diagnostics", 120, 180, 120, 24),
                ),
            ),
        ),
    )

    async def fake_ocr_only(_img: Image.Image) -> OcrDocument:
        return ocr_only_doc

    ctrl_ocr = WindowsScreenIntelligenceController(
        platform_name="win32",
        foreground_bbox_provider=lambda: fg_snapshot,
        deep_uia_scanner=lambda: [],
        grab_region=lambda _b: Image.new("RGB", (1280, 800), (8, 12, 20)),
        ocr_recognizer=fake_ocr_only,
        coord_inspector=lambda _x, _y: ("brave.exe", "OMNI-VOICE Console - Brave"),
        coord_clicker=lambda x, y, act: clicks.append((x, y, act)) or True,
    )
    out_ocr = await ctrl_ocr.screen_find_text(
        ScreenFindTextInput(query="Setup and Diagnostics", click=True)
    )
    assert out_ocr.found is True
    assert out_ocr.clicked is True
    assert out_ocr.selected_match is not None
    assert out_ocr.selected_match.source == ScreenTextSource.SCREEN_OCR
