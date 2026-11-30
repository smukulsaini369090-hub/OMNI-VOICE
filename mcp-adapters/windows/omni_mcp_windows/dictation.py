"""Secure anywhere voice typing / dictation on Windows via KEYEVENTF_UNICODE (input.dictate)."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable

from security_policy import (
    PrivacyFilter,
    check_dictation_target_safety,
    sanitize_dictation_text,
    sanitize_plain_text,
)
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    AppFocusAction,
    InputDictateInput,
    InputDictateOutput,
)

from omni_mcp_windows.browser_control import send_unicode_text_win32
from omni_mcp_windows.uia_control import (
    ForegroundProvider,
    UiNodeSnapshot,
    WindowActor,
    WindowLister,
    WindowsToolError,
    _default_window_actor,
    _default_window_lister,
    _normalize_stem,
    com_thread_scope,
    get_foreground_window_metadata,
)

FocusedNodeProvider = Callable[[], UiNodeSnapshot | None]
UnicodeSender = Callable[[str, bool], int]
HintSafetyChecker = Callable[[str | None, str | None, str], str | None]


async def focus_safe_window_hint(
    hint: str,
    *,
    platform_name: str,
    safety_checker: HintSafetyChecker,
    foreground_provider: ForegroundProvider,
    window_lister: WindowLister | None,
    window_actor: WindowActor | None,
) -> None:
    """Validate and focus a matching non-sensitive window when targetAppHint is supplied."""
    hint_clean = hint.strip()
    if not hint_clean:
        return
    hint_block = safety_checker(None, None, hint_clean)
    if hint_block is not None:
        raise WindowsToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, hint_block)

    proc_now, title_now = await asyncio.to_thread(foreground_provider)
    needle = hint_clean.lower()
    if (proc_now and needle in proc_now.lower()) or (
        title_now and needle in title_now.lower()
    ):
        return

    if window_lister is None and platform_name != "win32":
        return
    lister = window_lister or _default_window_lister
    windows = await asyncio.to_thread(lister)
    stem_needle = _normalize_stem(hint_clean)
    for win in windows:
        if needle in win.title.lower() or stem_needle in _normalize_stem(win.process_name):
            candidate_block = safety_checker(win.process_name, win.title, hint_clean)
            if candidate_block is not None:
                raise WindowsToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, candidate_block)
            actor = window_actor or _default_window_actor
            await asyncio.to_thread(actor, win.hwnd, AppFocusAction.FOCUS.value)
            if window_actor is None:
                await asyncio.sleep(0.05)
            return


def _default_focused_node_provider() -> UiNodeSnapshot | None:
    if sys.platform != "win32":
        return None
    with com_thread_scope():
        import uiautomation as auto

        ctrl = auto.GetFocusedControl()
        if ctrl is None:
            return None
        try:
            role = str(getattr(ctrl, "ControlTypeName", "") or "")
            label = str(getattr(ctrl, "Name", "") or "")
            enabled = bool(getattr(ctrl, "IsEnabled", True))
            is_pwd = bool(getattr(ctrl, "IsPassword", False))
            if not is_pwd:
                get_prop = getattr(ctrl, "GetPropertyValue", None)
                if callable(get_prop):
                    is_pwd = bool(get_prop(30019))
            return UiNodeSnapshot(
                node_id="focused",
                role=role,
                label=label,
                enabled=enabled,
                bounds=[0, 0, 0, 0],
                is_password=is_pwd,
            )
        finally:
            del ctrl


class WindowsDictationController:
    """Delivers Unicode keystrokes directly via Win32 SendInput without touching clipboard."""

    def __init__(
        self,
        *,
        platform_name: str = sys.platform,
        privacy_filter: PrivacyFilter | None = None,
        foreground_provider: ForegroundProvider | None = None,
        focused_node_provider: FocusedNodeProvider | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        unicode_sender: UnicodeSender | None = None,
    ) -> None:
        self._platform_name = platform_name
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_provider = foreground_provider or get_foreground_window_metadata
        self._focused_node_provider = focused_node_provider or _default_focused_node_provider
        self._window_lister = window_lister
        self._window_actor = window_actor
        self._unicode_sender = unicode_sender

    async def _maybe_focus_safe_hint(self, hint: str) -> None:
        await focus_safe_window_hint(
            hint,
            platform_name=self._platform_name,
            safety_checker=lambda proc, title, app_hint: check_dictation_target_safety(
                self._privacy_filter,
                proc,
                title,
                target_app_hint=app_hint,
            ),
            foreground_provider=self._foreground_provider,
            window_lister=self._window_lister,
            window_actor=self._window_actor,
        )

    async def dictate(self, params: InputDictateInput) -> InputDictateOutput:
        """Sanitize text, fail-closed verify target safety, and inject Unicode keystrokes."""
        has_custom_sender = self._unicode_sender is not None
        if not has_custom_sender and self._platform_name != "win32":
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Windows Unicode dictation requires a Windows 11 host",
            )

        clean_text = sanitize_dictation_text(params.text, max_chars=1000)
        if not clean_text:
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Dictation text became empty after stripping unsafe control sequences",
            )

        if params.target_app_hint:
            await self._maybe_focus_safe_hint(params.target_app_hint)

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        focused_node = await asyncio.to_thread(self._focused_node_provider)

        block_reason = check_dictation_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
            focused_node_is_password=bool(focused_node.is_password if focused_node else False),
            focused_node_role=focused_node.role if focused_node else None,
            focused_node_label=focused_node.label if focused_node else None,
        )
        if block_reason is not None:
            raise WindowsToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, block_reason)

        sender = self._unicode_sender or (
            lambda txt, enter: send_unicode_text_win32(txt, press_enter=enter)
        )
        char_count = await asyncio.to_thread(sender, clean_text, params.press_enter)

        return InputDictateOutput(
            typed=True,
            char_count=max(0, min(1000, int(char_count))),
            pressed_enter=params.press_enter,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Focused Field", max_chars=200),
        )
