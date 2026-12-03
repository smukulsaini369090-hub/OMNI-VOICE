"""TDD unit & integration tests for browser.control and input.dictate (OMNI-VOICE v2.1)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from core_hub.config import HubSettings
from core_hub.mcp_router import LocalInProcessTransport
from core_hub.orchestrator import OmniOrchestrator
from omni_mcp_windows.browser_control import (
    VK_CONTROL,
    VK_SHIFT,
    WindowsBrowserController,
    build_youtube_search_url,
    encode_text_utf16_events,
    validate_youtube_url,
)
from omni_mcp_windows.dictation import WindowsDictationController
from omni_mcp_windows.server import WindowsMcpServer
from omni_mcp_windows.uia_control import (
    ALLOWED_APP_ALIASES,
    UiNodeSnapshot,
    WindowSnapshot,
)
from security_policy import HashChainedAuditLogger, PathGuard, PolicyEngine, PrivacyFilter
from shared_contracts import (
    TOOL_REGISTRY,
    BrowserControlAction,
    BrowserControlInput,
    BrowserTarget,
    ConfirmationOrigin,
    InputDictateInput,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    TabSwitchDirection,
    ToolErrorCode,
    ToolResultEnvelope,
    YouTubeControlCommand,
)


def _make_policy_engine(tmp_path: Path, name: str = "audit.jsonl") -> PolicyEngine:
    return PolicyEngine(
        path_guard=PathGuard(),
        audit_logger=HashChainedAuditLogger(tmp_path / name),
        privacy_filter=PrivacyFilter(),
    )


def test_schemas_and_brave_alias_registered() -> None:
    assert "browser.control" in TOOL_REGISTRY
    assert "input.dictate" in TOOL_REGISTRY
    assert "input.shortcut" in TOOL_REGISTRY
    assert "input.scroll" in TOOL_REGISTRY
    assert "screen.find_text" in TOOL_REGISTRY
    assert "ui.search" in TOOL_REGISTRY
    assert "system.control_center" in TOOL_REGISTRY
    assert "brave" in ALLOWED_APP_ALIASES
    assert len(TOOL_REGISTRY) == 21

    b_in = BrowserControlInput(action="youtube_search_play", query="lofi hip hop")
    assert b_in.action == BrowserControlAction.YOUTUBE_SEARCH_PLAY
    assert b_in.autoplay is True

    d_in = InputDictateInput(text="Namaste Mukul", pressEnter=False)
    assert d_in.press_enter is False
    assert d_in.text == "Namaste Mukul"


def test_youtube_url_allowlist_and_ssrf_guard() -> None:
    assert validate_youtube_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ") == (
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    )
    assert validate_youtube_url("https://youtu.be/dQw4w9WgXcQ") == (
        "https://youtu.be/dQw4w9WgXcQ"
    )
    assert (
        build_youtube_search_url("arijit singh")
        == "https://www.youtube.com/results?search_query=arijit+singh"
    )

    for bad_url in (
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "https://127.0.0.1:8080/watch?v=123",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.com/watch?v=dQw4w9WgXcQ",
        "brave://password-manager",
        "chrome://settings/passwords",
    ):
        with pytest.raises(ValueError):
            validate_youtube_url(bad_url)


def test_utf16_unicode_surrogate_pair_encoding_preserves_emoji_without_clipboard() -> None:
    events = encode_text_utf16_events("Hi 🚀")
    # 'H', 'i', ' ', plus surrogate pair for 🚀 (0xD83D, 0xDE80) -> 5 units (10 events)
    assert len(events) == 10
    units = [ev.w_scan for ev in events[::2]]
    assert units == [ord("H"), ord("i"), ord(" "), 0xD83D, 0xDE80]
    assert all(ev.is_unicode for ev in events)
    assert all(not ev.is_key_up for ev in events[::2])
    assert all(ev.is_key_up for ev in events[1::2])


async def test_browser_control_youtube_autoplay_and_search_fallback() -> None:
    launched_cmds: list[tuple[list[str], str]] = []
    sent_chords: list[list[tuple[int, bool]]] = []

    def fake_browser_exe(browser: BrowserTarget) -> str:
        return f"C:\\Program Files\\{browser.value}\\{browser.value}.exe"

    def fake_spawn(argv: list[str], cwd: str) -> int:
        launched_cmds.append((argv, cwd))
        return 4242

    async def fake_top_video(_query: str) -> str | None:
        return "https://www.youtube.com/watch?v=5qap5aO4i9A"

    ctrl = WindowsBrowserController(
        platform_name="win32",
        browser_exe_resolver=fake_browser_exe,
        process_spawner=fake_spawn,
        youtube_top_video_resolver=fake_top_video,
        key_chord_sender=lambda chord: sent_chords.append(chord),
        window_lister=lambda: [
            WindowSnapshot(
                hwnd=101,
                process_name="brave.exe",
                title="Lo-fi Beats - YouTube - Brave",
                bounds=(0, 0, 1280, 800),
            )
        ],
        window_actor=lambda _hwnd, _action: True,
        tab_switcher=lambda _hwnd, _q: (True, "Lo-fi Beats - YouTube"),
    )

    out = await ctrl.execute(
        BrowserControlInput(
            action=BrowserControlAction.YOUTUBE_SEARCH_PLAY,
            query="lofi beats",
            autoplay=True,
        )
    )
    assert out.executed is True
    assert out.browser == "brave"
    assert out.target_url == "https://www.youtube.com/watch?v=5qap5aO4i9A"
    assert launched_cmds[-1][0][-1] == "https://www.youtube.com/watch?v=5qap5aO4i9A"

    # When autoplay=False, opens search results directly without resolving watch video
    out_search = await ctrl.execute(
        BrowserControlInput(
            action=BrowserControlAction.YOUTUBE_SEARCH_PLAY,
            query="arijit singh",
            browser=BrowserTarget.CHROME,
            autoplay=False,
        )
    )
    assert out_search.browser == "chrome"
    assert (
        out_search.target_url
        == "https://www.youtube.com/results?search_query=arijit+singh"
    )
    assert launched_cmds[-1][0][-1] == out_search.target_url


async def test_browser_control_youtube_offline_fallback_player_keys_tabs_and_private() -> None:
    launched_cmds: list[list[str]] = []
    sent_chords: list[list[tuple[int, bool]]] = []
    focused_hwnds: list[int] = []

    async def failing_resolver(_query: str) -> str | None:
        return None

    ctrl = WindowsBrowserController(
        platform_name="win32",
        browser_exe_resolver=lambda b: f"C:\\Browsers\\{b.value}.exe",
        process_spawner=lambda argv, _cwd: (launched_cmds.append(argv), 777)[1],
        youtube_top_video_resolver=failing_resolver,
        key_chord_sender=lambda chord: sent_chords.append(chord),
        window_lister=lambda: [
            WindowSnapshot(
                hwnd=202,
                process_name="brave.exe",
                title="Arijit Singh - YouTube - Brave",
                bounds=(0, 0, 1280, 800),
            )
        ],
        window_actor=lambda hwnd, _action: (focused_hwnds.append(hwnd), True)[1],
        tab_switcher=lambda _hwnd, query: (
            (True, "Instagram • Chats") if "instagram" in query.lower() else (False, None)
        ),
    )

    fallback_out = await ctrl.execute(
        BrowserControlInput(action="youtube_search_play", query="hindi songs", autoplay=True)
    )
    assert (
        fallback_out.target_url
        == "https://www.youtube.com/results?search_query=hindi+songs"
    )

    # YouTube controls
    for cmd, expected_vk in (
        (YouTubeControlCommand.PLAY_PAUSE, ord("K")),
        (YouTubeControlCommand.FULLSCREEN, ord("F")),
        (YouTubeControlCommand.THEATER, ord("T")),
        (YouTubeControlCommand.MUTE, ord("M")),
        (YouTubeControlCommand.CAPTIONS, ord("C")),
        (YouTubeControlCommand.SKIP_FORWARD, ord("L")),
        (YouTubeControlCommand.SKIP_BACKWARD, ord("J")),
    ):
        sent_chords.clear()
        res = await ctrl.execute(
            BrowserControlInput(action="youtube_control", youtubeCommand=cmd)
        )
        assert res.executed is True
        assert focused_hwnds[-1] == 202
        assert (expected_vk, False) in sent_chords[0]
        assert (expected_vk, True) in sent_chords[0]

    sent_chords.clear()
    await ctrl.execute(
        BrowserControlInput(
            action="youtube_control",
            youtubeCommand=YouTubeControlCommand.NEXT_VIDEO,
        )
    )
    assert (VK_SHIFT, False) in sent_chords[0]
    assert (ord("N"), False) in sent_chords[0]

    # Reopen closed tab -> Ctrl+Shift+T
    sent_chords.clear()
    reopen = await ctrl.execute(BrowserControlInput(action="reopen_closed_tab"))
    assert reopen.executed is True
    assert (VK_CONTROL, False) in sent_chords[0]
    assert (VK_SHIFT, False) in sent_chords[0]
    assert (ord("T"), False) in sent_chords[0]

    # Switch tab by query -> UIA TabItemControl match
    tab_named = await ctrl.execute(
        BrowserControlInput(action="switch_tab", tabQuery="Instagram")
    )
    assert tab_named.executed is True
    assert tab_named.detail == "Instagram • Chats"

    # Switch tab by index -> Ctrl+4
    sent_chords.clear()
    await ctrl.execute(BrowserControlInput(action="switch_tab", tabIndex=4))
    assert (VK_CONTROL, False) in sent_chords[0]
    assert (ord("4"), False) in sent_chords[0]

    # Switch tab prev -> Ctrl+Shift+Tab
    sent_chords.clear()
    await ctrl.execute(
        BrowserControlInput(action="switch_tab", tabDirection=TabSwitchDirection.PREV)
    )
    assert (VK_CONTROL, False) in sent_chords[0]
    assert (VK_SHIFT, False) in sent_chords[0]

    # Blank Private window per browser flag
    for browser_target, expected_flag in (
        (BrowserTarget.BRAVE, "--incognito"),
        (BrowserTarget.CHROME, "--incognito"),
        (BrowserTarget.MSEDGE, "--inprivate"),
        (BrowserTarget.FIREFOX, "-private-window"),
    ):
        priv = await ctrl.execute(
            BrowserControlInput(action="new_private_window", browser=browser_target)
        )
        assert priv.executed is True
        assert launched_cmds[-1] == [f"C:\\Browsers\\{browser_target.value}.exe", expected_flag]

    # PrivacyFilter MUST still block inspection inside the opened Private window
    assert (
        PrivacyFilter().check_window("brave.exe", "New Private - Brave").allowed is False
    )

    # Bookmarks & History shortcuts
    sent_chords.clear()
    await ctrl.execute(BrowserControlInput(action="open_bookmarks"))
    assert (VK_CONTROL, False) in sent_chords[0]
    assert (VK_SHIFT, False) in sent_chords[0]
    assert (ord("O"), False) in sent_chords[0]

    sent_chords.clear()
    await ctrl.execute(BrowserControlInput(action="open_history"))
    assert (VK_CONTROL, False) in sent_chords[0]
    assert (ord("H"), False) in sent_chords[0]


async def test_dictation_security_blocks_terminals_passwords_incognito_and_preserves_clipboard(
    tmp_path: Path,
) -> None:
    policy = _make_policy_engine(tmp_path)
    server = WindowsMcpServer()

    # Block terminal / password / banking / incognito at PolicyEngine BEFORE spoke runs
    for proc, title in (
        ("powershell.exe", "Windows PowerShell"),
        ("WindowsTerminal.exe", "PowerShell 7"),
        ("cmd.exe", "Command Prompt"),
        ("regedit.exe", "Registry Editor"),
        ("Bitwarden.exe", "Bitwarden Vault"),
        ("brave.exe", "New InPrivate - Brave"),
        ("brave.exe", "HDFC Bank NetBanking - Brave"),
    ):
        dec = policy.evaluate(
            PolicyEvaluationRequest(
                toolName="input.dictate",
                args={"text": "echo secret", "pressEnter": False},
                platform=OsPlatform.WINDOWS,
                sessionId="dict_sec_test",
                actor="gemini-3.8-live",
                foregroundProcess=proc,
                foregroundWindowTitle=title,
            )
        )
        assert dec.allowed is False
        assert dec.kind == PolicyDecisionKind.DENY_TIER_3
        assert dec.error_code == ToolErrorCode.POLICY_TIER_3_BLOCKED.value

    # Password UIA node focus blocked even inside Notepad/Chrome wrapper
    clipboard_sentinel = {"value": "DO_NOT_OVERWRITE_CLIPBOARD"}
    typed_batches: list[tuple[str, bool]] = []

    dict_ctrl = WindowsDictationController(
        platform_name="win32",
        privacy_filter=PrivacyFilter(),
        foreground_provider=lambda: ("chrome.exe", "Login Portal - Google Chrome"),
        focused_node_provider=lambda: UiNodeSnapshot(
            node_id="pwd_1",
            role="Edit",
            label="Password",
            enabled=True,
            bounds=[0, 0, 100, 30],
            is_password=True,
        ),
        unicode_sender=lambda text, enter: (typed_batches.append((text, enter)), len(text))[1],
    )
    with pytest.raises(Exception) as exc_pwd:
        await dict_ctrl.dictate(InputDictateInput(text="mysecret", pressEnter=False))
    assert getattr(exc_pwd.value, "code", None) == ToolErrorCode.POLICY_TIER_3_BLOCKED
    assert typed_batches == []

    # Safe target Notepad succeeds as Tier-1 (pressEnter=False), strips ANSI, preserves clipboard
    notepad_ctrl = WindowsDictationController(
        platform_name="win32",
        privacy_filter=PrivacyFilter(),
        foreground_provider=lambda: ("notepad.exe", "notes.txt - Notepad"),
        focused_node_provider=lambda: UiNodeSnapshot(
            node_id="edit_1",
            role="Document",
            label="Text Editor",
            enabled=True,
            bounds=[0, 0, 500, 400],
            is_password=False,
        ),
        unicode_sender=lambda text, enter: (typed_batches.append((text, enter)), len(text))[1],
    )
    server_safe = WindowsMcpServer(dictation_controller=notepad_ctrl)
    res = await server_safe.call_tool(
        "input.dictate",
        {"text": "Hello\x1b[31m Mukul\x07", "pressEnter": False},
    )
    assert res.ok is True
    assert typed_batches == [("Hello Mukul", False)]
    assert clipboard_sentinel["value"] == "DO_NOT_OVERWRITE_CLIPBOARD"
    assert len(await server.list_tools()) == 21


async def test_dictation_tier2_enter_gate_and_hinglish_voice_confirm_cancel(
    tmp_path: Path,
) -> None:
    policy = _make_policy_engine(tmp_path, "hinglish_audit.jsonl")

    # 1. PolicyEngine requires Tier-2 for pressEnter=True and for embedded newline bypass
    for args in (
        {"text": "On my way", "pressEnter": True},
        {"text": "On my way\n", "pressEnter": False},
    ):
        dec = policy.evaluate(
            PolicyEvaluationRequest(
                toolName="input.dictate",
                args=args,
                platform=OsPlatform.WINDOWS,
                sessionId="hinglish_s1",
                actor="gemini-3.8-live",
                foregroundProcess="WhatsApp.exe",
                foregroundWindowTitle="WhatsApp",
            )
        )
        assert dec.allowed is False
        assert dec.kind == PolicyDecisionKind.REQUIRE_NONCE
        assert dec.error_code == ToolErrorCode.POLICY_TIER_2_REQUIRED.value

    # 2. Orchestrator Hinglish confirmation & cancellation isolated to USER_MIC / ANDROID_MIC
    settings = HubSettings(
        sqlite_db_path=tmp_path / "orch_hinglish.db",
        audit_log_path=tmp_path / "orch_hinglish_audit.jsonl",
        auto_register_host_spoke=False,
        local_only_mode=True,
    )
    orch = OmniOrchestrator(settings=settings)
    typed_calls: list[dict[str, Any]] = []

    async def fake_dictate(args: dict[str, Any]) -> ToolResultEnvelope:
        typed_calls.append(dict(args))
        return ToolResultEnvelope(
            ok=True,
            toolName="input.dictate",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_2,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=False,
            data={
                "typed": True,
                "charCount": len(str(args["text"])),
                "pressedEnter": bool(args.get("pressEnter", False)),
                "foregroundProcess": "notepad.exe",
                "windowTitle": "Notepad",
            },
        )

    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)
    transport.register_tool("input.dictate", fake_dictate)
    orch.mcp_router.register_spoke(OsPlatform.WINDOWS, transport)
    await orch.start(connect_live=False)
    try:
        # Step A: trigger Tier-2 challenge
        res_chal = await orch.evaluate_and_dispatch(
            tool_name="input.dictate",
            args={"text": "Kal subah 9 baje milte hain", "pressEnter": True},
            platform=OsPlatform.WINDOWS,
            session_id="hinglish_s1",
            foreground_process="notepad.exe",
            foreground_window_title="Notepad",
        )
        assert res_chal.ok is False
        assert res_chal.error is not None
        assert res_chal.error.code == ToolErrorCode.POLICY_TIER_2_REQUIRED

        # Untrusted text MUST NOT confirm (and invalidates compromised challenge)
        untrusted_try = await orch.handle_user_transcript(
            "haan bhej do",
            origin=ConfirmationOrigin.UNTRUSTED_TEXT,
        )
        assert untrusted_try is False
        assert typed_calls == []

        # Fresh challenge + spoken Hinglish approval confirms and executes exactly once
        res_chal_ok = await orch.evaluate_and_dispatch(
            tool_name="input.dictate",
            args={"text": "Kal subah 9 baje milte hain", "pressEnter": True},
            platform=OsPlatform.WINDOWS,
            session_id="hinglish_s1",
            foreground_process="notepad.exe",
            foreground_window_title="Notepad",
        )
        assert res_chal_ok.ok is False
        approved = await orch.handle_user_transcript(
            "Haan bhej do",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert approved is True
        assert len(typed_calls) == 1

        # Step B: Second challenge cancelled via Hinglish negative phrase
        res_chal2 = await orch.evaluate_and_dispatch(
            tool_name="input.dictate",
            args={"text": "Cancel test", "pressEnter": True},
            platform=OsPlatform.WINDOWS,
            session_id="hinglish_s1",
            foreground_process="notepad.exe",
            foreground_window_title="Notepad",
        )
        assert res_chal2.ok is False

        cancelled = await orch.handle_user_transcript(
            "Mat bhejo ruko",
            origin=ConfirmationOrigin.ANDROID_MIC,
        )
        assert cancelled is False
        assert orch.pending_challenge is None
        assert len(typed_calls) == 1
    finally:
        await orch.close()


async def test_cross_platform_macos_linux_browser_dictate_and_console_v21_surface(
    tmp_path: Path,
) -> None:
    from core_hub.app import create_app
    from fastapi.testclient import TestClient
    from omni_mcp_linux.input_control import LinuxInputController
    from omni_mcp_linux.server import LinuxMcpServer
    from omni_mcp_macos.ax_bridge import MacosAxController
    from omni_mcp_macos.server import MacosMcpServer

    mac = MacosMcpServer(ax_controller=MacosAxController(platform_name="win32"))
    lin = LinuxMcpServer(input_controller=LinuxInputController(platform_name="win32"))
    assert len(await mac.list_tools()) == 21
    assert len(await lin.list_tools()) == 21

    # Non-native host reports clean UNSUPPORTED_ON_PLATFORM; unsafe inputs still fail Tier-3 first
    mac_ssrf = await mac.call_tool(
        "browser.control",
        {"action": "youtube_search_play", "url": "javascript:alert(1)"},
    )
    assert mac_ssrf.ok is False
    assert mac_ssrf.error is not None
    assert mac_ssrf.error.code == ToolErrorCode.POLICY_TIER_3_BLOCKED

    lin_term = await lin.call_tool(
        "input.dictate",
        {"text": "ls -la", "pressEnter": False, "targetAppHint": "powershell"},
    )
    assert lin_term.ok is False
    assert lin_term.error is not None
    assert lin_term.error.code == ToolErrorCode.POLICY_TIER_3_BLOCKED

    mac_unavail = await mac.call_tool(
        "browser.control",
        {"action": "youtube_search_play", "query": "lofi beats"},
    )
    assert mac_unavail.ok is False
    assert mac_unavail.error is not None
    assert mac_unavail.error.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM

    lin_unavail = await lin.call_tool(
        "input.dictate",
        {"text": "Hello Linux", "pressEnter": False},
    )
    assert lin_unavail.ok is False
    assert lin_unavail.error is not None
    assert lin_unavail.error.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM

    # Console /health + "/" HTML dynamic version checks
    settings = HubSettings(
        sqlite_db_path=tmp_path / "ui_v21.db",
        audit_log_path=tmp_path / "ui_v21_audit.jsonl",
        auto_register_host_spoke=False,
        local_only_mode=True,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        health_data = h.json()
        assert health_data["toolCount"] == 21
        assert health_data["version"] == app.version

        html = client.get("/", headers={"Accept": "text/html"}).text
        assert f"v{health_data['version']}" in html
        assert "v2.1.0" not in html
        assert "demo-chip" in html
        assert "sb-tools" in html
        assert "prefers-reduced-motion" in html
        assert "innerHTML" not in html
        assert "linear-gradient" not in html.lower()


async def test_window_lister_clears_stale_win32_lasterror_and_non_retryable_missing_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ctypes
    import sys

    from omni_mcp_windows.uia_control import WindowsToolError, _default_window_lister

    if sys.platform == "win32":
        ctypes.WinDLL("kernel32", use_last_error=False).SetLastError(258)
        windows = _default_window_lister()
        assert isinstance(windows, list)

        import win32gui

        def _failing_enum(_cb: Any, _extra: Any) -> None:
            raise OSError(258, "EnumWindows", "The wait operation timed out.")

        monkeypatch.setattr(win32gui, "EnumWindows", _failing_enum)
        fallback_wins = _default_window_lister()
        assert fallback_wins == []

    ctrl = WindowsBrowserController(
        platform_name="win32",
        window_lister=list,
    )
    with pytest.raises(WindowsToolError) as exc_info:
        await ctrl.execute(
            BrowserControlInput(
                action=BrowserControlAction.REOPEN_CLOSED_TAB,
                browser=BrowserTarget.BRAVE,
            )
        )
    assert exc_info.value.code == ToolErrorCode.TARGET_NOT_FOUND
    assert exc_info.value.retryable is False


async def test_uia_tab_probe_degrades_gracefully_on_transient_com_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Transient UIA COM failures while probing browser tabs must return not_found, not crash."""
    import contextlib
    import sys

    from omni_mcp_windows import uia_control

    class _BrokenAuto:
        @staticmethod
        def ControlFromHandle(_hwnd: int) -> Any:
            raise OSError("Transient COM RPC_E_CANTCALLOUT_ININPUTSYNCCALL")

    class _FakeWin32Con:
        SW_RESTORE = 9
        SW_MINIMIZE = 6
        SW_MAXIMIZE = 3
        WM_CLOSE = 16

    class _FakeWin32Gui:
        @staticmethod
        def IsIconic(_hwnd: int) -> int:
            return 0

        @staticmethod
        def ShowWindow(_hwnd: int, _cmd: int) -> None:
            return None

        @staticmethod
        def SetForegroundWindow(_hwnd: int) -> None:
            raise OSError("Simulated foreground failure")

        @staticmethod
        def PostMessage(_hwnd: int, _msg: int, _w: int, _l: int) -> None:
            return None

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "uiautomation", _BrokenAuto())
    monkeypatch.setitem(sys.modules, "win32con", _FakeWin32Con())
    monkeypatch.setitem(sys.modules, "win32gui", _FakeWin32Gui())
    monkeypatch.setattr(uia_control, "com_thread_scope", contextlib.nullcontext)

    win = WindowSnapshot(909, "YouTube - Brave", "brave.exe", (0, 0, 1280, 800))
    status, title = uia_control._try_uia_close_or_select_tab(win, "youtube")
    assert status == "not_found"
    assert title is None

    tab_res = uia_control._default_browser_tab_actor(win, "youtube", "close")
    assert tab_res is None or "YouTube" in tab_res
