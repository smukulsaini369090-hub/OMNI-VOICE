"""Universal Windows OS shortcut & scroll driver (input.shortcut, input.scroll)."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from security_policy import (
    PrivacyFilter,
    check_scroll_target_safety,
    check_shortcut_target_safety,
    sanitize_plain_text,
)
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    InputScrollInput,
    InputScrollOutput,
    InputShortcutInput,
    InputShortcutOutput,
    ScrollDirection,
    ShortcutAction,
)

from omni_mcp_windows.browser_control import (
    _INPUT,
    _INPUT_UNION,
    _KEYBDINPUT,
    _MOUSEINPUT,
    INPUT_KEYBOARD,
    KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP,
    VK_CONTROL,
    VK_MENU,
    VK_RETURN,
    VK_SHIFT,
    VK_TAB,
    _dispatch_win32_inputs,
)
from omni_mcp_windows.dictation import (
    FocusedNodeProvider,
    _default_focused_node_provider,
    focus_safe_window_hint,
)
from omni_mcp_windows.uia_control import (
    ForegroundProvider,
    WindowActor,
    WindowLister,
    WindowsToolError,
    get_foreground_window_metadata,
    inspect_window_at_point,
)

INPUT_MOUSE: Final[int] = 0
MOUSEEVENTF_WHEEL: Final[int] = 0x0800
MOUSEEVENTF_HWHEEL: Final[int] = 0x1000
WHEEL_DELTA: Final[int] = 120

VK_ESCAPE: Final[int] = 0x1B
VK_PRIOR: Final[int] = 0x21
VK_NEXT: Final[int] = 0x22
VK_END: Final[int] = 0x23
VK_HOME: Final[int] = 0x24
VK_LEFT: Final[int] = 0x25
VK_UP: Final[int] = 0x26
VK_RIGHT: Final[int] = 0x27
VK_DOWN: Final[int] = 0x28
VK_DELETE: Final[int] = 0x2E
VK_LWIN: Final[int] = 0x5B
VK_OEM_PLUS: Final[int] = 0xBB
VK_OEM_MINUS: Final[int] = 0xBD

_EXTENDED_VKS: Final[frozenset[int]] = frozenset(
    {
        VK_PRIOR,
        VK_NEXT,
        VK_END,
        VK_HOME,
        VK_LEFT,
        VK_UP,
        VK_RIGHT,
        VK_DOWN,
        VK_DELETE,
    }
)

_SHORTCUT_SPEC_MAP: Final[dict[ShortcutAction, tuple[str, tuple[int, ...], int]]] = {
    ShortcutAction.ALT_TAB: ("Alt+Tab", (VK_MENU,), VK_TAB),
    ShortcutAction.PREV_WINDOW: ("Alt+Shift+Tab", (VK_MENU, VK_SHIFT), VK_TAB),
    ShortcutAction.SNAP_LEFT: ("Win+Left", (VK_LWIN,), VK_LEFT),
    ShortcutAction.SNAP_RIGHT: ("Win+Right", (VK_LWIN,), VK_RIGHT),
    ShortcutAction.MAXIMIZE_WINDOW: ("Win+Up", (VK_LWIN,), VK_UP),
    ShortcutAction.MINIMIZE_WINDOW: ("Win+Down", (VK_LWIN,), VK_DOWN),
    ShortcutAction.SHOW_DESKTOP: ("Win+D", (VK_LWIN,), ord("D")),
    ShortcutAction.TASK_VIEW: ("Win+Tab", (VK_LWIN,), VK_TAB),
    ShortcutAction.VIRTUAL_DESKTOP_NEXT: ("Win+Ctrl+Right", (VK_LWIN, VK_CONTROL), VK_RIGHT),
    ShortcutAction.VIRTUAL_DESKTOP_PREV: ("Win+Ctrl+Left", (VK_LWIN, VK_CONTROL), VK_LEFT),
    ShortcutAction.NEW_VIRTUAL_DESKTOP: ("Win+Ctrl+D", (VK_LWIN, VK_CONTROL), ord("D")),
    ShortcutAction.COPY: ("Ctrl+C", (VK_CONTROL,), ord("C")),
    ShortcutAction.PASTE: ("Ctrl+V", (VK_CONTROL,), ord("V")),
    ShortcutAction.CUT: ("Ctrl+X", (VK_CONTROL,), ord("X")),
    ShortcutAction.SELECT_ALL: ("Ctrl+A", (VK_CONTROL,), ord("A")),
    ShortcutAction.UNDO: ("Ctrl+Z", (VK_CONTROL,), ord("Z")),
    ShortcutAction.REDO: ("Ctrl+Y", (VK_CONTROL,), ord("Y")),
    ShortcutAction.FIND: ("Ctrl+F", (VK_CONTROL,), ord("F")),
    ShortcutAction.SAVE: ("Ctrl+S", (VK_CONTROL,), ord("S")),
    ShortcutAction.ESCAPE: ("Escape", (), VK_ESCAPE),
    ShortcutAction.ENTER: ("Enter", (), VK_RETURN),
    ShortcutAction.DELETE_SELECTION: ("Delete", (), VK_DELETE),
    ShortcutAction.PAGE_UP: ("PageUp", (), VK_PRIOR),
    ShortcutAction.PAGE_DOWN: ("PageDown", (), VK_NEXT),
    ShortcutAction.HOME: ("Home", (), VK_HOME),
    ShortcutAction.END: ("End", (), VK_END),
    ShortcutAction.BACK: ("Alt+Left", (VK_MENU,), VK_LEFT),
    ShortcutAction.FORWARD: ("Alt+Right", (VK_MENU,), VK_RIGHT),
    ShortcutAction.ZOOM_IN: ("Ctrl++", (VK_CONTROL,), VK_OEM_PLUS),
    ShortcutAction.ZOOM_OUT: ("Ctrl+-", (VK_CONTROL,), VK_OEM_MINUS),
    ShortcutAction.ZOOM_RESET: ("Ctrl+0", (VK_CONTROL,), ord("0")),
}


@dataclass(frozen=True)
class ShortcutKeyStep:
    """Single Win32 SendInput keyboard step preserving KEYEVENTF_EXTENDEDKEY metadata."""

    vk: int
    is_key_up: bool
    is_extended: bool = False


ShortcutSender = Callable[[list[ShortcutKeyStep]], None]
ScrollSender = Callable[[ScrollDirection, int, tuple[int, int] | None], None]
CoordTargetInspector = Callable[[int, int], tuple[str | None, str | None]]


def build_shortcut_steps(
    action: ShortcutAction,
    repeat: int = 1,
) -> tuple[str, list[ShortcutKeyStep]]:
    """Build Win32 SendInput press/release steps, holding modifiers across repeats."""
    clamped_repeat = max(1, min(5, int(repeat)))
    label, modifiers, primary_vk = _SHORTCUT_SPEC_MAP[action]
    steps: list[ShortcutKeyStep] = [
        ShortcutKeyStep(vk=mod, is_key_up=False, is_extended=mod in _EXTENDED_VKS)
        for mod in modifiers
    ]
    primary_ext = primary_vk in _EXTENDED_VKS
    for _ in range(clamped_repeat):
        steps.append(ShortcutKeyStep(vk=primary_vk, is_key_up=False, is_extended=primary_ext))
        steps.append(ShortcutKeyStep(vk=primary_vk, is_key_up=True, is_extended=primary_ext))
    for mod in reversed(modifiers):
        steps.append(ShortcutKeyStep(vk=mod, is_key_up=True, is_extended=mod in _EXTENDED_VKS))
    return label, steps


def send_shortcut_steps_win32(steps: list[ShortcutKeyStep]) -> None:
    """Dispatch Win32 SendInput keyboard shortcut events with proper extended-key flags."""
    win_inputs = [
        _INPUT(
            type=INPUT_KEYBOARD,
            ki=_KEYBDINPUT(
                wVk=step.vk & 0xFFFF,
                wScan=0,
                dwFlags=(KEYEVENTF_KEYUP if step.is_key_up else 0)
                | (KEYEVENTF_EXTENDEDKEY if step.is_extended else 0),
                time=0,
                dwExtraInfo=0,
            ),
        )
        for step in steps
    ]
    _dispatch_win32_inputs(win_inputs)


def encode_scroll_wheel_event(direction: ScrollDirection, amount: int) -> tuple[int, int]:
    """Encode direction and wheel notches into Win32 (dwFlags, unsigned32_mouseData)."""
    clamped_amount = max(1, min(20, int(amount)))
    delta = clamped_amount * WHEEL_DELTA
    if direction == ScrollDirection.UP:
        return MOUSEEVENTF_WHEEL, delta & 0xFFFFFFFF
    if direction == ScrollDirection.DOWN:
        return MOUSEEVENTF_WHEEL, (-delta) & 0xFFFFFFFF
    if direction == ScrollDirection.RIGHT:
        return MOUSEEVENTF_HWHEEL, delta & 0xFFFFFFFF
    return MOUSEEVENTF_HWHEEL, (-delta) & 0xFFFFFFFF


def _default_coord_window_inspector(x: int, y: int) -> tuple[str | None, str | None]:
    if sys.platform != "win32":
        return None, None
    try:
        return inspect_window_at_point(x, y, verify_virtual_bounds=True)
    except WindowsToolError:
        raise
    except Exception:
        return None, None


def send_scroll_win32(
    direction: ScrollDirection,
    amount: int,
    coordinates: tuple[int, int] | None = None,
) -> None:
    """Move cursor optionally to (x, y) and dispatch Win32 wheel/horizontal-wheel SendInput."""
    if sys.platform != "win32":
        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Windows mouse scroll requires a Windows 11 host",
        )
    if coordinates is not None:
        import win32api

        x, y = coordinates
        inspect_window_at_point(x, y, raise_on_uipi=True)
        win32api.SetCursorPos((x, y))

    dw_flags, mouse_data = encode_scroll_wheel_event(direction, amount)
    scroll_input = _INPUT(
        type=INPUT_MOUSE,
        _union=_INPUT_UNION(
            mi=_MOUSEINPUT(
                dx=0,
                dy=0,
                mouseData=mouse_data,
                dwFlags=dw_flags,
                time=0,
                dwExtraInfo=0,
            )
        ),
    )
    _dispatch_win32_inputs([scroll_input])


class WindowsNavigationController:
    """Hands-free universal OS keyboard shortcut and pointer wheel scroll driver on Windows."""

    def __init__(
        self,
        *,
        platform_name: str = sys.platform,
        privacy_filter: PrivacyFilter | None = None,
        foreground_provider: ForegroundProvider | None = None,
        focused_node_provider: FocusedNodeProvider | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        shortcut_sender: ShortcutSender | None = None,
        scroll_sender: ScrollSender | None = None,
        coord_inspector: CoordTargetInspector | None = None,
    ) -> None:
        self._platform_name = platform_name
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_provider = foreground_provider or get_foreground_window_metadata
        self._focused_node_provider = focused_node_provider or _default_focused_node_provider
        self._window_lister = window_lister
        self._window_actor = window_actor
        self._shortcut_sender = shortcut_sender
        self._scroll_sender = scroll_sender
        self._coord_inspector = coord_inspector or _default_coord_window_inspector

    async def input_shortcut(self, params: InputShortcutInput) -> InputShortcutOutput:
        """Verify target window safety, focus optional app hint, and execute keyboard shortcut."""
        has_custom_sender = self._shortcut_sender is not None
        if not has_custom_sender and self._platform_name != "win32":
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Windows OS shortcut injection requires a Windows 11 host",
            )

        if params.target_app_hint:
            await focus_safe_window_hint(
                params.target_app_hint,
                platform_name=self._platform_name,
                safety_checker=lambda proc, title, app_hint: check_shortcut_target_safety(
                    self._privacy_filter,
                    proc,
                    title,
                    action=params.action,
                    target_app_hint=app_hint,
                ),
                foreground_provider=self._foreground_provider,
                window_lister=self._window_lister,
                window_actor=self._window_actor,
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        focused_node = await asyncio.to_thread(self._focused_node_provider)

        block_reason = check_shortcut_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            action=params.action,
            target_app_hint=params.target_app_hint,
            focused_node_is_password=bool(focused_node.is_password if focused_node else False),
            focused_node_role=focused_node.role if focused_node else None,
            focused_node_label=focused_node.label if focused_node else None,
        )
        if block_reason is not None:
            lowered = block_reason.lower()
            err_code = (
                ToolErrorCode.PRIVACY_REDACTED
                if ("sensitive window" in lowered or "privacy-protected" in lowered)
                else ToolErrorCode.POLICY_TIER_3_BLOCKED
            )
            raise WindowsToolError(err_code, block_reason)

        shortcut_label, steps = build_shortcut_steps(params.action, repeat=params.repeat)
        sender = self._shortcut_sender or send_shortcut_steps_win32
        await asyncio.to_thread(sender, steps)

        return InputShortcutOutput(
            executed=True,
            action=params.action.value,
            shortcut_used=shortcut_label,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            repeat_count=params.repeat,
        )

    async def input_scroll(self, params: InputScrollInput) -> InputScrollOutput:
        """Verify window/coordinate privacy safety and dispatch smooth mouse wheel scroll."""
        has_custom_sender = self._scroll_sender is not None
        if not has_custom_sender and self._platform_name != "win32":
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Windows OS mouse wheel scroll requires a Windows 11 host",
            )

        if params.target_app_hint:
            await focus_safe_window_hint(
                params.target_app_hint,
                platform_name=self._platform_name,
                safety_checker=lambda proc, title, app_hint: check_scroll_target_safety(
                    self._privacy_filter,
                    proc,
                    title,
                    target_app_hint=app_hint,
                ),
                foreground_provider=self._foreground_provider,
                window_lister=self._window_lister,
                window_actor=self._window_actor,
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        block_reason = check_scroll_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            raise WindowsToolError(ToolErrorCode.PRIVACY_REDACTED, block_reason)

        coords_tuple: tuple[int, int] | None = None
        if params.coordinates is not None:
            x, y = int(params.coordinates[0]), int(params.coordinates[1])
            coord_proc, coord_title = await asyncio.to_thread(self._coord_inspector, x, y)
            if coord_proc is not None or coord_title is not None:
                coord_privacy = self._privacy_filter.check_window(
                    coord_proc or proc_name,
                    coord_title or window_title,
                )
                if not coord_privacy.allowed:
                    raise WindowsToolError(
                        ToolErrorCode.PRIVACY_REDACTED,
                        (
                            "Coordinate scroll blocked inside sensitive window: "
                            f"{coord_privacy.reason}"
                        ),
                    )
            coords_tuple = (x, y)

        sender = self._scroll_sender or send_scroll_win32
        await asyncio.to_thread(sender, params.direction, params.amount, coords_tuple)

        return InputScrollOutput(
            scrolled=True,
            direction=params.direction.value,
            amount=params.amount,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            coordinates_used=list(coords_tuple) if coords_tuple is not None else None,
        )
