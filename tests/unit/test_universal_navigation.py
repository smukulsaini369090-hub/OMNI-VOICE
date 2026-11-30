"""Unit & cross-platform tests for universal keyboard/window/virtual-desktop shortcuts & scroll."""

from __future__ import annotations

import asyncio
import types
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.offline_fallback import format_tool_result_for_speech
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION
from fastapi.testclient import TestClient
from omni_mcp_linux.dbus_bridge import LinuxToolError
from omni_mcp_linux.input_control import LinuxInputController
from omni_mcp_linux.server import LinuxMcpServer
from omni_mcp_macos.ax_bridge import MacosAxController, MacosToolError
from omni_mcp_macos.server import MacosMcpServer
from omni_mcp_windows.browser_control import (
    VK_CONTROL,
    VK_MENU,
    VK_SHIFT,
    VK_TAB,
)
from omni_mcp_windows.navigation import (
    MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_WHEEL,
    VK_DELETE,
    VK_LEFT,
    VK_LWIN,
    VK_NEXT,
    VK_RIGHT,
    WHEEL_DELTA,
    ShortcutKeyStep,
    WindowsNavigationController,
    build_shortcut_steps,
    encode_scroll_wheel_event,
)
from omni_mcp_windows.server import WindowsMcpServer
from omni_mcp_windows.uia_control import UiNodeSnapshot, WindowSnapshot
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
    InputScrollInput,
    InputShortcutInput,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    ScrollDirection,
    SecurityTier,
    ShortcutAction,
    ToolErrorCode,
    ToolResultEnvelope,
    verify_registry_against_canonical_json,
)


def _make_policy_engine(tmp_path: Path, name: str = "nav_audit.jsonl") -> PolicyEngine:
    return PolicyEngine(
        path_guard=PathGuard(),
        audit_logger=HashChainedAuditLogger(tmp_path / name),
        privacy_filter=PrivacyFilter(),
    )


def test_navigation_schemas_and_strict_bounds() -> None:
    assert "input.shortcut" in TOOL_REGISTRY
    assert "input.scroll" in TOOL_REGISTRY
    assert len(TOOL_REGISTRY) == 20
    assert verify_registry_against_canonical_json() == []
    assert len(ShortcutAction) == 31
    assert [d.value for d in ScrollDirection] == ["up", "down", "left", "right"]

    # Disallow unsafe OS escalation chords / raw key strings / out-of-range repeats
    for bad in ("ctrl+alt+del", "win+r", "alt+f4", "exec"):
        with pytest.raises(ValidationError):
            InputShortcutInput.model_validate({"action": bad})

    with pytest.raises(ValidationError):
        InputShortcutInput.model_validate({"action": "alt_tab", "repeat": 6})

    with pytest.raises(ValidationError):
        InputScrollInput.model_validate({"direction": "down", "amount": 21})

    with pytest.raises(ValidationError):
        InputScrollInput.model_validate({"direction": "down", "coordinates": [-5, 100]})

    with pytest.raises(ValidationError):
        InputScrollInput.model_validate({"direction": "down", "coordinates": [100]})


def test_policy_engine_tiers_and_terminal_privacy_guards(tmp_path: Path) -> None:
    policy = _make_policy_engine(tmp_path)

    # 1. Tier-1 allow on safe workspace
    for tool_name, args, fg_proc, fg_title in (
        ("input.shortcut", {"action": "snap_left"}, "brave.exe", "Docs - Brave"),
        ("input.shortcut", {"action": "virtual_desktop_next"}, "explorer.exe", "Desktop"),
        ("input.shortcut", {"action": "copy"}, "notepad.exe", "notes.txt - Notepad"),
        ("input.scroll", {"direction": "down", "amount": 6}, "brave.exe", "Docs - Brave"),
    ):
        d = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name=tool_name,
                args=args,
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                foreground_process=fg_proc,
                foreground_window_title=fg_title,
            )
        )
        assert d.allowed is True, (tool_name, args, d.reason)
        assert d.tier == SecurityTier.TIER_1

    # 2. Tier-2 mandatory confirmation for Enter and Delete Selection
    for risky_action in ("enter", "delete_selection"):
        base_args = {"action": risky_action, "repeat": 1}
        d_req = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="input.shortcut",
                args=base_args,
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                foreground_process="notepad.exe",
                foreground_window_title="draft.txt - Notepad",
            )
        )
        assert d_req.allowed is False
        assert d_req.kind == PolicyDecisionKind.REQUIRE_NONCE
        assert d_req.tier == SecurityTier.TIER_2
        assert d_req.challenge is not None

        # Untrusted text cannot approve
        d_untrusted = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="input.shortcut",
                args={**base_args, "confirmationNonce": d_req.challenge.nonce},
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                confirmation_origin=ConfirmationOrigin.UNTRUSTED_TEXT,
                foreground_process="notepad.exe",
                foreground_window_title="draft.txt - Notepad",
            )
        )
        assert d_untrusted.allowed is False

        # Re-request fresh nonce and approve via USER_MIC
        d_fresh = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="input.shortcut",
                args=base_args,
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                foreground_process="notepad.exe",
                foreground_window_title="draft.txt - Notepad",
            )
        )
        assert d_fresh.challenge is not None
        d_ok = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="input.shortcut",
                args={**base_args, "confirmationNonce": d_fresh.challenge.nonce},
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                confirmation_origin=ConfirmationOrigin.USER_MIC,
                foreground_process="notepad.exe",
                foreground_window_title="draft.txt - Notepad",
            )
        )
        assert d_ok.allowed is True
        assert d_ok.tier == SecurityTier.TIER_2

    # 3. Tier-3 terminal guard blocks editing/enter chords in shells while allowing window switch
    for blocked_action in ("paste", "copy", "cut", "enter", "delete_selection", "save"):
        d_term = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="input.shortcut",
                args={"action": blocked_action},
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                foreground_process="WindowsTerminal.exe",
                foreground_window_title="Windows PowerShell",
            )
        )
        assert d_term.allowed is False
        assert d_term.tier == SecurityTier.TIER_3

    d_hint_term = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="input.shortcut",
            args={"action": "paste", "targetAppHint": "powershell"},
            platform=OsPlatform.WINDOWS,
            session_id="sess-nav",
            actor="test-user",
        )
    )
    assert d_hint_term.allowed is False
    assert d_hint_term.tier == SecurityTier.TIER_3

    # Window/desktop switching and scroll STILL work when a terminal has focus!
    for allowed_from_term in ("alt_tab", "snap_left", "virtual_desktop_next"):
        d_switch = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="input.shortcut",
                args={"action": allowed_from_term},
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                foreground_process="WindowsTerminal.exe",
                foreground_window_title="Windows PowerShell",
            )
        )
        assert d_switch.allowed is True

    d_scroll_term = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="input.scroll",
            args={"direction": "up", "amount": 5},
            platform=OsPlatform.WINDOWS,
            session_id="sess-nav",
            actor="test-user",
            foreground_process="WindowsTerminal.exe",
            foreground_window_title="Windows PowerShell",
        )
    )
    assert d_scroll_term.allowed is True

    # 4. PrivacyFilter blocks ALL shortcuts & scroll on banking / password manager / incognito
    for tool_name, args in (
        ("input.shortcut", {"action": "alt_tab"}),
        ("input.shortcut", {"action": "copy"}),
        ("input.scroll", {"direction": "down", "amount": 5}),
    ):
        d_priv = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name=tool_name,
                args=args,
                platform=OsPlatform.WINDOWS,
                session_id="sess-nav",
                actor="test-user",
                foreground_process="bitwarden.exe",
                foreground_window_title="Bitwarden Vault",
            )
        )
        assert d_priv.allowed is False
        assert d_priv.tier == SecurityTier.TIER_3


def test_win32_shortcut_step_builder_and_scroll_delta_encoding() -> None:
    # Check extended flags on arrows/page/delete & reverse modifier cleanup
    label, snap_steps = build_shortcut_steps(ShortcutAction.SNAP_LEFT)
    assert label == "Win+Left"
    assert snap_steps == [
        ShortcutKeyStep(vk=VK_LWIN, is_key_up=False, is_extended=False),
        ShortcutKeyStep(vk=VK_LEFT, is_key_up=False, is_extended=True),
        ShortcutKeyStep(vk=VK_LEFT, is_key_up=True, is_extended=True),
        ShortcutKeyStep(vk=VK_LWIN, is_key_up=True, is_extended=False),
    ]

    # Multi-modifier reverse key-up: Win+Ctrl+Right releases Ctrl BEFORE Win
    vd_label, vd_steps = build_shortcut_steps(ShortcutAction.VIRTUAL_DESKTOP_NEXT)
    assert vd_label == "Win+Ctrl+Right"
    assert [s.vk for s in vd_steps] == [
        VK_LWIN,
        VK_CONTROL,
        VK_RIGHT,
        VK_RIGHT,
        VK_CONTROL,
        VK_LWIN,
    ]
    assert vd_steps[2].is_extended is True and vd_steps[3].is_extended is True
    assert vd_steps[4].is_key_up is True and vd_steps[5].is_key_up is True

    # Holding Alt across multiple Tab taps for repeat=2 on alt_tab
    at_label, at_steps = build_shortcut_steps(ShortcutAction.ALT_TAB, repeat=2)
    assert at_label == "Alt+Tab"
    assert at_steps == [
        ShortcutKeyStep(vk=VK_MENU, is_key_up=False, is_extended=False),
        ShortcutKeyStep(vk=VK_TAB, is_key_up=False, is_extended=False),
        ShortcutKeyStep(vk=VK_TAB, is_key_up=True, is_extended=False),
        ShortcutKeyStep(vk=VK_TAB, is_key_up=False, is_extended=False),
        ShortcutKeyStep(vk=VK_TAB, is_key_up=True, is_extended=False),
        ShortcutKeyStep(vk=VK_MENU, is_key_up=True, is_extended=False),
    ]

    # Prev window releases Shift before Alt
    _, prev_steps = build_shortcut_steps(ShortcutAction.PREV_WINDOW)
    assert [s.vk for s in prev_steps] == [VK_MENU, VK_SHIFT, VK_TAB, VK_TAB, VK_SHIFT, VK_MENU]

    # Page Down & Delete use KEYEVENTF_EXTENDEDKEY
    _, pg_steps = build_shortcut_steps(ShortcutAction.PAGE_DOWN)
    assert pg_steps[0].vk == VK_NEXT and pg_steps[0].is_extended is True
    _, del_steps = build_shortcut_steps(ShortcutAction.DELETE_SELECTION)
    assert del_steps[0].vk == VK_DELETE and del_steps[0].is_extended is True

    # Scroll deltas encoded into unsigned 32-bit values cleanly
    assert encode_scroll_wheel_event(ScrollDirection.UP, 5) == (
        MOUSEEVENTF_WHEEL,
        5 * WHEEL_DELTA,
    )
    assert encode_scroll_wheel_event(ScrollDirection.DOWN, 5) == (
        MOUSEEVENTF_WHEEL,
        (-5 * WHEEL_DELTA) & 0xFFFFFFFF,
    )
    assert encode_scroll_wheel_event(ScrollDirection.RIGHT, 3) == (
        MOUSEEVENTF_HWHEEL,
        3 * WHEEL_DELTA,
    )
    assert encode_scroll_wheel_event(ScrollDirection.LEFT, 3) == (
        MOUSEEVENTF_HWHEEL,
        (-3 * WHEEL_DELTA) & 0xFFFFFFFF,
    )


async def test_windows_navigation_controller_and_mcp_server_dispatch() -> None:
    sent_steps: list[list[ShortcutKeyStep]] = []
    sent_scrolls: list[tuple[ScrollDirection, int, tuple[int, int] | None]] = []
    focused_calls: list[tuple[int, str]] = []
    state: dict[str, Any] = {
        "fg": ("brave.exe", "News Article - Brave"),
        "node": UiNodeSnapshot(
            node_id="n1",
            role="Edit",
            label="Comment",
            enabled=True,
            bounds=[0, 0, 100, 30],
            is_password=False,
        ),
        "coord": ("brave.exe", "News Article - Brave"),
    }

    nav = WindowsNavigationController(
        platform_name="win32",
        foreground_provider=lambda: state["fg"],
        focused_node_provider=lambda: state["node"],
        window_lister=lambda: [
            WindowSnapshot(
                hwnd=101,
                title="notes.txt - Notepad",
                process_name="notepad.exe",
                bounds=(0, 0, 800, 600),
            ),
            WindowSnapshot(
                hwnd=202,
                title="News Article - Brave",
                process_name="brave.exe",
                bounds=(0, 0, 1280, 900),
            ),
        ],
        window_actor=lambda hwnd, act: focused_calls.append((hwnd, act)) or True,
        shortcut_sender=lambda steps: sent_steps.append(steps),
        scroll_sender=lambda d, amt, coords: sent_scrolls.append((d, amt, coords)),
        coord_inspector=lambda _x, _y: state["coord"],
    )
    server = WindowsMcpServer(navigation_controller=nav)

    # 1. Shortcut with targetAppHint focuses Notepad cleanly and sends Ctrl+V
    res_paste = await server.call_tool(
        "input.shortcut",
        {"action": "paste", "targetAppHint": "notepad"},
    )
    assert res_paste.ok is True
    assert res_paste.data is not None
    assert res_paste.data["shortcutUsed"] == "Ctrl+V"
    assert focused_calls == [(101, "focus")]
    assert len(sent_steps) == 1

    # 2. Password UIA node blocks edit shortcuts even in a normal browser title
    state["node"] = UiNodeSnapshot(
        node_id="pwd",
        role="Edit",
        label="Password",
        enabled=True,
        bounds=[0, 0, 100, 30],
        is_password=True,
    )
    res_pwd = await server.call_tool("input.shortcut", {"action": "copy"})
    assert res_pwd.ok is False
    assert res_pwd.error is not None
    assert res_pwd.error.code == ToolErrorCode.POLICY_TIER_3_BLOCKED

    # 3. Coordinate scroll checks window at hover coordinates and redacts Bitwarden BEFORE scroll
    state["coord"] = ("bitwarden.exe", "Bitwarden")
    res_hover_priv = await server.call_tool(
        "input.scroll",
        {"direction": "down", "amount": 5, "coordinates": [300, 400]},
    )
    assert res_hover_priv.ok is False
    assert res_hover_priv.error is not None
    assert res_hover_priv.error.code == ToolErrorCode.PRIVACY_REDACTED
    assert sent_scrolls == []

    # 4. Safe coordinate scroll dispatches cleanly
    state["coord"] = ("brave.exe", "News Article - Brave")
    res_scroll = await server.call_tool(
        "input.scroll",
        {"direction": "down", "amount": 7, "coordinates": [640, 420]},
    )
    assert res_scroll.ok is True
    assert res_scroll.data is not None
    assert res_scroll.data["coordinatesUsed"] == [640, 420]
    assert sent_scrolls == [(ScrollDirection.DOWN, 7, (640, 420))]


async def test_macos_and_linux_shortcut_and_scroll_drivers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. macOS Quartz dispatch
    quartz_posts: list[tuple[str, Any]] = []
    fake_quartz = types.SimpleNamespace(
        kCGEventFlagMaskCommand=1,
        kCGEventFlagMaskAlternate=2,
        kCGEventFlagMaskControl=4,
        kCGEventFlagMaskShift=8,
        kCGHIDEventTap=0,
        kCGScrollEventUnitLine=1,
        CGEventCreateKeyboardEvent=lambda _src, vk, down: {"kind": "key", "vk": vk, "down": down},
        CGEventSetFlags=lambda ev, flags: ev.update({"flags": flags}),
        CGEventPost=lambda tap, ev: quartz_posts.append(("post", ev)),
        CGWarpMouseCursorPosition=lambda pos: quartz_posts.append(("warp", pos)),
        CGEventCreateScrollWheelEvent=lambda _s, unit, cnt, dy, dx: {
            "kind": "scroll",
            "unit": unit,
            "cnt": cnt,
            "dy": dy,
            "dx": dx,
        },
        CGPreflightScreenCaptureAccess=lambda: True,
    )
    monkeypatch.setattr(
        "omni_mcp_macos.ax_bridge._load_darwin_module",
        lambda name: fake_quartz if name == "Quartz" else None,
    )

    mac = MacosAxController(
        platform_name="darwin",
        foreground_provider=lambda: ("Safari", "Docs"),
        accessibility_probe=lambda: (True, None),
    )
    mac_sc = await mac.input_shortcut(InputShortcutInput(action="snap_left", repeat=1))
    assert mac_sc.executed is True
    assert mac_sc.shortcut_used == "Ctrl+Option+Left"
    mac_scroll = await mac.input_scroll(
        InputScrollInput(direction="down", amount=6, coordinates=[500, 300])
    )
    assert mac_scroll.scrolled is True
    assert ("warp", (500.0, 300.0)) in quartz_posts
    assert any(
        kind == "post"
        and isinstance(ev, dict)
        and ev.get("kind") == "scroll"
        and ev.get("dy") == -6
        for kind, ev in quartz_posts
    )

    with pytest.raises(MacosToolError) as unsupported_exc:
        await mac.input_shortcut(InputShortcutInput(action="new_virtual_desktop"))
    assert unsupported_exc.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM

    # 2. Linux wtype (Wayland) & xdotool (X11)
    spawned: list[tuple[str, ...]] = []

    class _FakeProc:
        returncode = 0

        async def wait(self) -> int:
            return 0

    async def fake_exec(*args: str, **_kwargs: Any) -> _FakeProc:
        spawned.append(tuple(args))
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(
        "omni_mcp_linux.input_control.shutil.which",
        lambda bin_name: f"/usr/bin/{bin_name}" if bin_name in {"wtype", "xdotool"} else None,
    )
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")

    lin = LinuxInputController(
        platform_name="linux",
        foreground_provider=lambda: ("firefox", "ReadMe"),
    )
    lin_sc = await lin.input_shortcut(InputShortcutInput(action="snap_left", repeat=1))
    assert lin_sc.shortcut_used == "Super+Left"
    assert spawned[0] == ("/usr/bin/wtype", "-M", "logo", "-k", "Left", "-m", "logo")

    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    spawned.clear()
    await lin.input_shortcut(InputShortcutInput(action="alt_tab", repeat=2))
    assert spawned[0] == (
        "/usr/bin/xdotool",
        "keydown",
        "Alt_L",
        "key",
        "Tab",
        "key",
        "Tab",
        "keyup",
        "Alt_L",
    )

    spawned.clear()
    await lin.input_scroll(InputScrollInput(direction="right", amount=4, coordinates=[120, 240]))
    assert spawned[0] == ("/usr/bin/xdotool", "mousemove", "--sync", "120", "240")
    assert spawned[1] == ("/usr/bin/xdotool", "click", "--repeat", "4", "7")

    with pytest.raises(LinuxToolError) as lin_priv_exc:
        await LinuxInputController(
            platform_name="linux",
            foreground_provider=lambda: ("keepassxc", "Vault"),
        ).input_scroll(InputScrollInput(direction="down", amount=3))
    assert lin_priv_exc.value.code == ToolErrorCode.PRIVACY_REDACTED

    # Server parity count check for MacosMcpServer & LinuxMcpServer
    assert len(await MacosMcpServer(ax_controller=mac).list_tools()) == 20
    assert len(await LinuxMcpServer(input_controller=lin).list_tools()) == 20


def test_prompts_speech_formatter_and_console_expose_navigation(tmp_path: Path) -> None:
    lower_sys = DEFAULT_SYSTEM_INSTRUCTION.lower()
    assert "input.shortcut" in lower_sys
    assert "input.scroll" in lower_sys
    assert "scroll down" in lower_sys

    sc_env = ToolResultEnvelope(
        ok=True,
        toolName="input.shortcut",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=8.0,
        quarantined=False,
        data={
            "executed": True,
            "action": "snap_left",
            "shortcutUsed": "Win+Left",
            "foregroundProcess": "brave.exe",
            "windowTitle": "Brave",
            "repeatCount": 1,
        },
    )
    assert "left side snap" in format_tool_result_for_speech("input.shortcut", sc_env).lower()

    scroll_env = ToolResultEnvelope(
        ok=True,
        toolName="input.scroll",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.SILENT,
        latencyMs=5.0,
        quarantined=False,
        data={
            "scrolled": True,
            "direction": "down",
            "amount": 5,
            "foregroundProcess": "brave.exe",
            "windowTitle": "Brave",
            "coordinatesUsed": None,
        },
    )
    assert format_tool_result_for_speech("input.scroll", scroll_env) == "Scrolled down."

    app = create_app(
        HubSettings(
            sqlite_db_path=tmp_path / "nav_ui.db",
            audit_log_path=tmp_path / "nav_ui_audit.jsonl",
            auto_register_host_spoke=False,
            local_only_mode=True,
        )
    )
    with TestClient(app) as client:
        assert client.get("/health").json()["toolCount"] == 20
        html = client.get("/", headers={"Accept": "text/html"}).text
        assert "Scroll down kar" in html
        assert "Left side snap kar" in html
        assert 'id="sb-tools">20<' in html
