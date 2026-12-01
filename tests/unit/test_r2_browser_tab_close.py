"""TDD regression tests for R2 browser.control tab closing (close_tab & close_youtube_tab)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from core_hub.offline_fallback import format_tool_result_for_speech
from omni_mcp_linux.input_control import LinuxInputController, LinuxToolError, LinuxWindowSnapshot
from omni_mcp_macos.ax_bridge import MacosAxController, MacosToolError, MacosWindowSnapshot
from omni_mcp_windows.browser_control import VK_CONTROL, WindowsBrowserController
from omni_mcp_windows.server import WindowsMcpServer
from omni_mcp_windows.uia_control import (
    WindowSnapshot,
    WindowsToolError,
    _find_browser_tab_node,
)
from security_policy import HashChainedAuditLogger, PathGuard, PolicyEngine, PrivacyFilter
from shared_contracts import (
    TOOL_REGISTRY,
    BrowserControlAction,
    BrowserControlInput,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
    compile_live_function_declarations,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_PATH = REPO_ROOT / "SCHEMAS.json"
ANDROID_TOOL_REGISTRY_PATH = (
    REPO_ROOT
    / "mcp-adapters"
    / "android"
    / "app"
    / "src"
    / "main"
    / "kotlin"
    / "com"
    / "omnivoice"
    / "spoke"
    / "ToolRegistry.kt"
)

VK_MEDIA_PLAY_PAUSE = 0xB3


def _make_policy_engine(tmp_path: Path, name: str = "r2_audit.jsonl") -> PolicyEngine:
    return PolicyEngine(
        path_guard=PathGuard(),
        audit_logger=HashChainedAuditLogger(tmp_path / name),
        privacy_filter=PrivacyFilter(),
    )


def test_browser_control_enum_contract_and_live_declarations_parity() -> None:
    canonical = json.loads(SCHEMAS_PATH.read_text(encoding="utf-8"))
    tools_by_name = {tool["name"]: tool for tool in canonical["tools"]}
    bc_schema = tools_by_name["browser.control"]
    expected_actions = [
        "youtube_search_play",
        "youtube_control",
        "close_tab",
        "close_youtube_tab",
        "reopen_closed_tab",
        "switch_tab",
        "new_private_window",
        "open_bookmarks",
        "open_history",
    ]

    assert bc_schema["inputSchema"]["properties"]["action"]["enum"] == expected_actions
    assert bc_schema["outputSchema"]["additionalProperties"] is False
    assert bc_schema["outputSchema"]["required"] == [
        "executed",
        "action",
        "browser",
        "targetUrl",
        "detail",
    ]
    assert [member.value for member in BrowserControlAction] == expected_actions
    assert TOOL_REGISTRY["browser.control"].description == bc_schema["description"]

    kt_src = ANDROID_TOOL_REGISTRY_PATH.read_text(encoding="utf-8")
    assert '"close_tab"' in kt_src
    assert '"close_youtube_tab"' in kt_src
    assert '"close_tab", "close_youtube_tab" ->' in kt_src
    assert bc_schema["description"] in kt_src

    decls = compile_live_function_declarations()
    bc_decl = next(d for d in decls if d["name"] == "browser.control")
    assert bc_decl["parameters"]["properties"]["action"]["enum"] == expected_actions


async def test_windows_close_youtube_tab_multi_window_no_blind_media_toggle() -> None:
    sent_chords: list[list[tuple[int, bool]]] = []
    focused_hwnds: list[int] = []
    tab_actor_calls: list[tuple[int, str, str]] = []

    windows = [
        WindowSnapshot(
            hwnd=101,
            process_name="brave.exe",
            title="New Tab - Brave",
            bounds=(0, 0, 1280, 800),
        ),
        WindowSnapshot(
            hwnd=202,
            process_name="chrome.exe",
            title="Docs - Google Chrome",
            bounds=(0, 0, 1280, 800),
        ),
    ]

    def fake_tab_actor(win: WindowSnapshot, needle: str, action: str) -> str | None:
        tab_actor_calls.append((win.hwnd, needle, action))
        if win.hwnd == 202 and "youtube" in needle.lower():
            return "Arijit Singh - YouTube"
        return None

    ctrl = WindowsBrowserController(
        platform_name="win32",
        window_lister=lambda: windows,
        window_actor=lambda hwnd, _act: (focused_hwnds.append(hwnd), True)[1],
        key_chord_sender=lambda chord: sent_chords.append(chord),
        browser_tab_actor=fake_tab_actor,
    )
    server = WindowsMcpServer(browser_controller=ctrl)

    res = await server.call_tool("browser.control", {"action": "close_youtube_tab"})
    assert res.ok is True
    assert res.data is not None
    assert res.data["executed"] is True
    assert res.data["action"] == "close_youtube_tab"
    assert res.data["browser"] == "chrome"
    assert res.data["targetUrl"] is None
    assert "Arijit Singh - YouTube" in str(res.data["detail"])
    assert (202, "youtube", "close") in tab_actor_calls

    # Never blindly emit VK_MEDIA_PLAY_PAUSE (0xB3) or 'K' toggle-on
    flat_vks = [vk for chord in sent_chords for vk, _up in chord]
    assert VK_MEDIA_PLAY_PAUSE not in flat_vks
    assert ord("K") not in flat_vks


async def test_windows_close_youtube_tab_missing_returns_target_not_found() -> None:
    sent_chords: list[list[tuple[int, bool]]] = []
    focused_hwnds: list[int] = []

    windows = [
        WindowSnapshot(
            hwnd=101,
            process_name="brave.exe",
            title="GitHub Dashboard - Brave",
            bounds=(0, 0, 1280, 800),
        ),
    ]

    ctrl = WindowsBrowserController(
        platform_name="win32",
        window_lister=lambda: windows,
        window_actor=lambda hwnd, _act: (focused_hwnds.append(hwnd), True)[1],
        key_chord_sender=lambda chord: sent_chords.append(chord),
        browser_tab_actor=lambda _win, _needle, _act: None,
    )

    with pytest.raises(WindowsToolError) as exc_info:
        await ctrl.execute(BrowserControlInput(action="close_youtube_tab"))

    assert exc_info.value.code == ToolErrorCode.TARGET_NOT_FOUND
    assert exc_info.value.retryable is False
    assert sent_chords == []
    assert focused_hwnds == []


async def test_windows_close_tab_modes_and_privacy_filter_guard() -> None:
    sent_chords: list[list[tuple[int, bool]]] = []
    focused_hwnds: list[int] = []

    mixed_windows = [
        WindowSnapshot(
            hwnd=10,
            process_name="brave.exe",
            title="New Private - Brave",
            bounds=(0, 0, 1280, 800),
        ),
        WindowSnapshot(
            hwnd=20,
            process_name="brave.exe",
            title="Reddit Feed - Brave",
            bounds=(0, 0, 1280, 800),
        ),
    ]

    ctrl = WindowsBrowserController(
        platform_name="win32",
        window_lister=lambda: mixed_windows,
        window_actor=lambda hwnd, _act: (focused_hwnds.append(hwnd), True)[1],
        key_chord_sender=lambda chord: sent_chords.append(chord),
        tab_switcher=lambda hwnd, q: (
            (True, "Reddit Feed") if hwnd == 20 and "reddit" in q.lower() else (False, None)
        ),
    )

    # 1. tabQuery skips Private window (10) and closes Reddit tab in non-private window (20)
    out_q = await ctrl.execute(BrowserControlInput(action="close_tab", tabQuery="Reddit"))
    assert out_q.executed is True
    assert out_q.action == "close_tab"
    assert focused_hwnds[-1] == 20
    assert (VK_CONTROL, False) in sent_chords[-1]
    assert (ord("W"), False) in sent_chords[-1]

    # 2. tabQuery miss raises TARGET_NOT_FOUND without closing unrelated tab
    sent_chords.clear()
    with pytest.raises(WindowsToolError) as exc_miss:
        await ctrl.execute(BrowserControlInput(action="close_tab", tabQuery="StackOverflow"))
    assert exc_miss.value.code == ToolErrorCode.TARGET_NOT_FOUND
    assert sent_chords == []

    # 3. tabIndex sends Ctrl+<index> then Ctrl+W on non-private window
    sent_chords.clear()
    out_idx = await ctrl.execute(BrowserControlInput(action="close_tab", tabIndex=3))
    assert out_idx.executed is True
    assert len(sent_chords) == 2
    assert (ord("3"), False) in sent_chords[0]
    assert (VK_CONTROL, False) in sent_chords[1]
    assert (ord("W"), False) in sent_chords[1]

    # 4. Active tab (no tabQuery/tabIndex) sends Ctrl+W on non-private window
    sent_chords.clear()
    out_active = await ctrl.execute(BrowserControlInput(action="close_tab"))
    assert out_active.executed is True
    assert len(sent_chords) == 1
    assert (VK_CONTROL, False) in sent_chords[0]
    assert (ord("W"), False) in sent_chords[0]

    # 5. Only private/banking windows -> PRIVACY_REDACTED
    private_only = [
        WindowSnapshot(
            hwnd=99,
            process_name="chrome.exe",
            title="HDFC Bank NetBanking - Incognito - Google Chrome",
            bounds=(0, 0, 1280, 800),
        )
    ]
    priv_ctrl = WindowsBrowserController(
        platform_name="win32",
        window_lister=lambda: private_only,
        window_actor=lambda hwnd, _act: (focused_hwnds.append(hwnd), True)[1],
        key_chord_sender=lambda chord: sent_chords.append(chord),
    )
    sent_chords.clear()
    with pytest.raises(WindowsToolError) as exc_priv:
        await priv_ctrl.execute(BrowserControlInput(action="close_youtube_tab"))
    assert exc_priv.value.code == ToolErrorCode.PRIVACY_REDACTED
    assert sent_chords == []


def test_uia_find_browser_tab_node_skips_document_subtree() -> None:
    class FakeNode:
        def __init__(
            self,
            role: str,
            ctype: int,
            name: str,
            children: list[FakeNode] | None = None,
        ) -> None:
            self.ControlTypeName = role
            self.ControlType = ctype
            self.Name = name
            self._children = children or []

        def GetChildren(self) -> list[FakeNode]:
            return self._children

    dom_flood = [FakeNode("TextControl", 50020, f"DOM item {i}") for i in range(350)]
    doc_node = FakeNode("DocumentControl", 50030, "Webpage", dom_flood)
    yt_tab = FakeNode("TabItemControl", 50019, "Arijit Singh - YouTube")
    tab_strip = FakeNode("TabControl", 50018, "Tabs", [yt_tab])
    root = FakeNode("WindowControl", 50032, "Brave", [doc_node, tab_strip])

    found = _find_browser_tab_node(root, "youtube", extra_needle="arijit")
    assert found is not None
    assert found[1] == "Arijit Singh - YouTube"

    not_found = _find_browser_tab_node(root, "youtube", extra_needle="nonexistent")
    assert not_found is None


async def test_macos_and_linux_close_tab_parity_and_tier3_before_unsupported() -> None:
    mac_closed: list[tuple[int, str]] = []
    mac_windows = [
        MacosWindowSnapshot(
            window_id=1,
            pid=111,
            title="New Private Window - Brave Browser",
            process_name="Brave Browser",
            bounds=(0, 0, 1280, 800),
        ),
        MacosWindowSnapshot(
            window_id=2,
            pid=222,
            title="Music Mix - YouTube - Google Chrome",
            process_name="Google Chrome",
            bounds=(0, 0, 1280, 800),
        ),
    ]
    mac_ctrl = MacosAxController(
        platform_name="darwin",
        window_lister=lambda: mac_windows,
        window_actor=lambda _wid, _pid, _act: True,
        tab_closer=lambda win, needle: (
            (mac_closed.append((win.window_id, needle)), (True, win.title))[1]
            if needle in win.title.lower() or not needle
            else (False, None)
        ),
    )
    mac_res = await mac_ctrl.browser_control(BrowserControlInput(action="close_youtube_tab"))
    assert mac_res.executed is True
    assert mac_res.action == "close_youtube_tab"
    assert mac_res.browser == "chrome"
    assert mac_closed == [(2, "youtube")]

    with pytest.raises(MacosToolError) as mac_miss:
        await mac_ctrl.browser_control(
            BrowserControlInput(action="close_tab", tabQuery="GitHub Issues")
        )
    assert mac_miss.value.code == ToolErrorCode.TARGET_NOT_FOUND

    mac_active = await mac_ctrl.browser_control(BrowserControlInput(action="close_tab"))
    assert mac_active.executed is True
    assert mac_active.action == "close_tab"

    mac_priv_only = MacosAxController(
        platform_name="darwin",
        window_lister=lambda: [mac_windows[0]],
        window_actor=lambda _wid, _pid, _act: True,
        tab_closer=lambda _win, _needle: (True, "Should Not Close"),
    )
    with pytest.raises(MacosToolError) as mac_priv_err:
        await mac_priv_only.browser_control(BrowserControlInput(action="close_youtube_tab"))
    assert mac_priv_err.value.code == ToolErrorCode.PRIVACY_REDACTED

    lin_closed: list[tuple[str, str]] = []
    lin_windows = [
        LinuxWindowSnapshot(
            window_id="0x10",
            pid=333,
            title="InPrivate - Microsoft Edge",
            process_name="msedge",
            bounds=(0, 0, 1280, 800),
        ),
        LinuxWindowSnapshot(
            window_id="0x20",
            pid=444,
            title="Coding Beats - YouTube - Brave",
            process_name="brave-browser",
            bounds=(0, 0, 1280, 800),
        ),
    ]
    lin_ctrl = LinuxInputController(
        platform_name="linux",
        window_lister=lambda: lin_windows,
        window_actor=lambda _wid, _act: True,
        tab_closer=lambda win, needle: (
            (lin_closed.append((win.window_id, needle)), (True, win.title))[1]
            if needle in win.title.lower() or not needle
            else (False, None)
        ),
    )
    lin_res = await lin_ctrl.browser_control(BrowserControlInput(action="close_youtube_tab"))
    assert lin_res.executed is True
    assert lin_res.action == "close_youtube_tab"
    assert lin_res.browser == "brave"
    assert lin_closed == [("0x20", "youtube")]

    with pytest.raises(LinuxToolError) as lin_miss:
        await lin_ctrl.browser_control(
            BrowserControlInput(action="close_tab", tabQuery="Jira Board")
        )
    assert lin_miss.value.code == ToolErrorCode.TARGET_NOT_FOUND

    lin_active = await lin_ctrl.browser_control(BrowserControlInput(action="close_tab"))
    assert lin_active.executed is True
    assert lin_active.action == "close_tab"

    lin_priv_only = LinuxInputController(
        platform_name="linux",
        window_lister=lambda: [lin_windows[0]],
        window_actor=lambda _wid, _act: True,
        tab_closer=lambda _win, _needle: (True, "Should Not Close"),
    )
    with pytest.raises(LinuxToolError) as lin_priv_err:
        await lin_priv_only.browser_control(BrowserControlInput(action="close_youtube_tab"))
    assert lin_priv_err.value.code == ToolErrorCode.PRIVACY_REDACTED

    # Non-native host without custom tab_closer: Tier-3 check runs BEFORE UNSUPPORTED_ON_PLATFORM
    mac_win32 = MacosAxController(platform_name="win32")
    lin_win32 = LinuxInputController(platform_name="win32")
    with pytest.raises(MacosToolError) as mac_t3:
        await mac_win32.browser_control(
            BrowserControlInput(action="close_tab", tabQuery="chrome://settings/passwords")
        )
    assert mac_t3.value.code == ToolErrorCode.POLICY_TIER_3_BLOCKED

    with pytest.raises(LinuxToolError) as lin_t3:
        await lin_win32.browser_control(
            BrowserControlInput(action="close_tab", tabQuery="file:///etc/passwd")
        )
    assert lin_t3.value.code == ToolErrorCode.POLICY_TIER_3_BLOCKED

    with pytest.raises(MacosToolError) as mac_unsup:
        await mac_win32.browser_control(BrowserControlInput(action="close_youtube_tab"))
    assert mac_unsup.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM

    with pytest.raises(LinuxToolError) as lin_unsup:
        await lin_win32.browser_control(BrowserControlInput(action="close_youtube_tab"))
    assert lin_unsup.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM


def test_policy_engine_tier1_close_tab_preserves_tier2_and_tier3(tmp_path: Path) -> None:
    policy = _make_policy_engine(tmp_path)

    for act in ("close_tab", "close_youtube_tab"):
        dec = policy.evaluate(
            PolicyEvaluationRequest(
                toolName="browser.control",
                args={"action": act},
                platform=OsPlatform.WINDOWS,
                sessionId="r2_policy",
                actor="gemini-3.8-live",
            )
        )
        assert dec.allowed is True
        assert dec.kind == PolicyDecisionKind.ALLOW
        assert dec.tier == SecurityTier.TIER_1

    # Tier-2 preserved on app.focus(action="close") for unsaved-state apps
    dec_app_close = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="app.focus",
            args={"targetQuery": "chrome", "action": "close"},
            platform=OsPlatform.WINDOWS,
            sessionId="r2_policy",
            actor="gemini-3.8-live",
        )
    )
    assert dec_app_close.allowed is False
    assert dec_app_close.kind == PolicyDecisionKind.REQUIRE_NONCE
    assert dec_app_close.tier == SecurityTier.TIER_2

    # Tier-3 preserved on protected processes and unsafe browser args
    dec_sec_proc = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="app.focus",
            args={"targetQuery": "MsMpEng.exe", "action": "close"},
            platform=OsPlatform.WINDOWS,
            sessionId="r2_policy",
            actor="gemini-3.8-live",
        )
    )
    assert dec_sec_proc.allowed is False
    assert dec_sec_proc.kind == PolicyDecisionKind.DENY_TIER_3

    dec_bad_query = policy.evaluate(
        PolicyEvaluationRequest(
            toolName="browser.control",
            args={"action": "close_tab", "tabQuery": "file:///C:/Windows/System32"},
            platform=OsPlatform.WINDOWS,
            sessionId="r2_policy",
            actor="gemini-3.8-live",
        )
    )
    assert dec_bad_query.allowed is False
    assert dec_bad_query.kind == PolicyDecisionKind.DENY_TIER_3


def test_offline_fallback_speech_formatting_for_close_tab_actions() -> None:
    ok_yt = ToolResultEnvelope(
        ok=True,
        toolName="browser.control",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=2.0,
        quarantined=False,
        data={
            "executed": True,
            "action": "close_youtube_tab",
            "browser": "brave",
            "targetUrl": None,
            "detail": "Closed tab: Arijit Singh - YouTube",
        },
    )
    speech_yt = format_tool_result_for_speech("browser.control", ok_yt)
    assert "youtube" in speech_yt.lower()
    assert "band" in speech_yt.lower()

    ok_tab = ToolResultEnvelope(
        ok=True,
        toolName="browser.control",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=2.0,
        quarantined=False,
        data={
            "executed": True,
            "action": "close_tab",
            "browser": "chrome",
            "targetUrl": None,
            "detail": "Closed tab: GitHub",
        },
    )
    speech_tab = format_tool_result_for_speech("browser.control", ok_tab)
    assert "tab" in speech_tab.lower()
    assert "band" in speech_tab.lower()

    err_miss = ToolResultEnvelope(
        ok=False,
        toolName="browser.control",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=1.0,
        quarantined=False,
        error=ToolError(
            code=ToolErrorCode.TARGET_NOT_FOUND,
            message="No open YouTube tab found",
            retryable=False,
        ),
    )
    speech_err = format_tool_result_for_speech("browser.control", err_miss)
    assert "youtube tab" in speech_err.lower()
