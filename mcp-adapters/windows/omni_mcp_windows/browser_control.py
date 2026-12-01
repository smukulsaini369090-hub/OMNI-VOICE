"""Windows native browser & YouTube hands-free automation (browser.control)."""

from __future__ import annotations

import asyncio
import ctypes
import re
import struct
import sys
import urllib.parse
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final

import httpx
import structlog
from security_policy import PrivacyFilter, sanitize_plain_text, validate_youtube_url
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    AppFocusAction,
    BrowserControlAction,
    BrowserControlInput,
    BrowserControlOutput,
    BrowserTarget,
    TabSwitchDirection,
    YouTubeControlCommand,
)

from omni_mcp_windows.uia_control import (
    _BROWSER_PROCESS_STEMS,
    BrowserTabActor,
    WindowActor,
    WindowLister,
    WindowSnapshot,
    WindowsToolError,
    _any_process_with_stems_running,
    _compact_app_key,
    _default_browser_tab_actor,
    _default_spawn_process,
    _default_window_actor,
    _default_window_lister,
    _find_local_exe,
    _get_fallback_browser_exe,
    _normalize_stem,
    _try_uia_close_or_select_tab,
)

_LOGGER = structlog.get_logger(__name__)

INPUT_KEYBOARD: Final[int] = 1
KEYEVENTF_EXTENDEDKEY: Final[int] = 0x0001
KEYEVENTF_KEYUP: Final[int] = 0x0002
KEYEVENTF_UNICODE: Final[int] = 0x0004

VK_TAB: Final[int] = 0x09
VK_RETURN: Final[int] = 0x0D
VK_SHIFT: Final[int] = 0x10
VK_CONTROL: Final[int] = 0x11
VK_MENU: Final[int] = 0x12

_VIDEO_WATCH_ENDPOINT_RE = re.compile(
    r'"watchEndpoint"\s*:\s*\{\s*"videoId"\s*:\s*"([A-Za-z0-9_-]{11})"'
)
_VIDEO_ID_RE = re.compile(r'"videoId"\s*:\s*"([A-Za-z0-9_-]{11})"')
_BROWSER_DANGEROUS_QUERY_RE = re.compile(
    r"(?i)(?:^\s*(?:file|javascript|data|vbscript|smb|ftp|ms-msdt|search-ms|hcp):|"
    r"(?:chrome|brave|edge|msedge|vivaldi|opera|about)://(?:settings/passwords|"
    r"password-manager|flags|config|logins|extensions)|"
    r"(?:^|\s)--(?:disable-web-security|user-data-dir|proxy-server|remote-debugging-port|"
    r"load-extension|ignore-certificate-errors)\b|"
    r"\b(?:127\.0\.0\.1|169\.254\.169\.254|localhost|0\.0\.0\.0)\b)"
)

_BROWSER_PRIVATE_FLAGS: dict[BrowserTarget, str] = {
    BrowserTarget.BRAVE: "--incognito",
    BrowserTarget.CHROME: "--incognito",
    BrowserTarget.MSEDGE: "--inprivate",
    BrowserTarget.FIREFOX: "-private-window",
}

_BROWSER_EXES: dict[BrowserTarget, str] = {
    BrowserTarget.BRAVE: "brave.exe",
    BrowserTarget.CHROME: "chrome.exe",
    BrowserTarget.MSEDGE: "msedge.exe",
    BrowserTarget.FIREFOX: "firefox.exe",
}

_BROWSER_PROCESS_STEM_MAP: dict[BrowserTarget, frozenset[str]] = {
    BrowserTarget.BRAVE: frozenset({"brave", "brave-browser"}),
    BrowserTarget.CHROME: frozenset({"chrome", "google-chrome", "chromium"}),
    BrowserTarget.MSEDGE: frozenset({"msedge", "edge"}),
    BrowserTarget.FIREFOX: frozenset({"firefox", "firefox-esr"}),
}

_YOUTUBE_COMMAND_KEYS: dict[YouTubeControlCommand, tuple[tuple[int, ...], int]] = {
    YouTubeControlCommand.PLAY_PAUSE: ((), ord("K")),
    YouTubeControlCommand.FULLSCREEN: ((), ord("F")),
    YouTubeControlCommand.THEATER: ((), ord("T")),
    YouTubeControlCommand.MUTE: ((), ord("M")),
    YouTubeControlCommand.CAPTIONS: ((), ord("C")),
    YouTubeControlCommand.SKIP_FORWARD: ((), ord("L")),
    YouTubeControlCommand.SKIP_BACKWARD: ((), ord("J")),
    YouTubeControlCommand.NEXT_VIDEO: ((VK_SHIFT,), ord("N")),
    YouTubeControlCommand.PREV_VIDEO: ((VK_SHIFT,), ord("P")),
}


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_long),
        ("dy", ctypes.c_long),
        ("mouseData", ctypes.c_ulong),
        ("dwFlags", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_ushort),
        ("wScan", ctypes.c_ushort),
        ("dwFlags", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", ctypes.c_ulong),
        ("wParamL", ctypes.c_ushort),
        ("wParamH", ctypes.c_ushort),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", _MOUSEINPUT),
        ("ki", _KEYBDINPUT),
        ("hi", _HARDWAREINPUT),
    ]


class _INPUT(ctypes.Structure):
    _anonymous_ = ("_union",)
    _fields_ = [
        ("type", ctypes.c_ulong),
        ("_union", _INPUT_UNION),
    ]


@dataclass(frozen=True)
class UnicodeKeyEvent:
    """Single Win32 SendInput UTF-16 keyboard scan event."""

    w_scan: int
    is_key_up: bool
    is_unicode: bool = True


BrowserExeResolver = Callable[[BrowserTarget], str | None]
ProcessSpawner = Callable[[list[str], str], int]
TopVideoResolver = Callable[[str], Awaitable[str | None]]
KeyChordSender = Callable[[list[tuple[int, bool]]], None]
TabSwitcher = Callable[[int, str], tuple[bool, str | None]]
TextTyper = Callable[[str, bool], int]


def encode_text_utf16_events(text: str) -> list[UnicodeKeyEvent]:
    """Encode arbitrary Unicode text into UTF-16 code-unit press/release KEYEVENTF_UNICODE steps."""
    encoded = text.encode("utf-16-le")
    events: list[UnicodeKeyEvent] = []
    for offset in range(0, len(encoded), 2):
        (unit,) = struct.unpack_from("<H", encoded, offset)
        events.append(UnicodeKeyEvent(w_scan=unit, is_key_up=False, is_unicode=True))
        events.append(UnicodeKeyEvent(w_scan=unit, is_key_up=True, is_unicode=True))
    return events


def build_key_chord(modifiers: tuple[int, ...], key_vk: int) -> list[tuple[int, bool]]:
    """Build ordered virtual-key press and release steps for a hotkey chord."""
    steps: list[tuple[int, bool]] = [(mod, False) for mod in modifiers]
    steps.append((key_vk, False))
    steps.append((key_vk, True))
    for mod in reversed(modifiers):
        steps.append((mod, True))
    return steps


def _dispatch_win32_inputs(inputs: list[_INPUT]) -> None:
    if sys.platform != "win32":
        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Win32 SendInput requires a Windows host",
        )
    if not inputs:
        return
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SendInput.argtypes = [ctypes.c_uint, ctypes.POINTER(_INPUT), ctypes.c_int]
    user32.SendInput.restype = ctypes.c_uint

    arr_type = _INPUT * len(inputs)
    arr = arr_type(*inputs)
    sent = int(user32.SendInput(len(inputs), arr, ctypes.sizeof(_INPUT)))
    if sent != len(inputs):
        err = ctypes.get_last_error()
        if err == 5:
            raise WindowsToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "Target window blocked input injection (Windows UIPI Access Denied)",
                remediation_hint="Focus a non-elevated target window before sending keys.",
            )
        raise WindowsToolError(
            ToolErrorCode.INTERNAL_ERROR,
            f"Win32 SendInput dispatched {sent}/{len(inputs)} events (winerr={err})",
        )


def send_key_chord_win32(steps: list[tuple[int, bool]]) -> None:
    """Dispatch virtual-key chord steps synchronously via Win32 SendInput."""
    win_inputs = [
        _INPUT(
            type=INPUT_KEYBOARD,
            ki=_KEYBDINPUT(
                wVk=vk & 0xFFFF,
                wScan=0,
                dwFlags=KEYEVENTF_KEYUP if is_up else 0,
                time=0,
                dwExtraInfo=0,
            ),
        )
        for vk, is_up in steps
    ]
    _dispatch_win32_inputs(win_inputs)


def send_unicode_text_win32(text: str, *, press_enter: bool = False) -> int:
    """Type Unicode text via Win32 SendInput KEYEVENTF_UNICODE without touching the clipboard."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    win_inputs: list[_INPUT] = []

    for idx, line in enumerate(lines):
        for ev in encode_text_utf16_events(line):
            flags = KEYEVENTF_UNICODE | (KEYEVENTF_KEYUP if ev.is_key_up else 0)
            win_inputs.append(
                _INPUT(
                    type=INPUT_KEYBOARD,
                    ki=_KEYBDINPUT(
                        wVk=0,
                        wScan=ev.w_scan & 0xFFFF,
                        dwFlags=flags,
                        time=0,
                        dwExtraInfo=0,
                    ),
                )
            )
        if idx < len(lines) - 1:
            for key_up in (False, True):
                win_inputs.append(
                    _INPUT(
                        type=INPUT_KEYBOARD,
                        ki=_KEYBDINPUT(
                            wVk=VK_RETURN,
                            wScan=0,
                            dwFlags=KEYEVENTF_KEYUP if key_up else 0,
                            time=0,
                            dwExtraInfo=0,
                        ),
                    )
                )

    if press_enter:
        for key_up in (False, True):
            win_inputs.append(
                _INPUT(
                    type=INPUT_KEYBOARD,
                    ki=_KEYBDINPUT(
                        wVk=VK_RETURN,
                        wScan=0,
                        dwFlags=KEYEVENTF_KEYUP if key_up else 0,
                        time=0,
                        dwExtraInfo=0,
                    ),
                )
            )

    _dispatch_win32_inputs(win_inputs)
    return len(normalized)


def build_youtube_search_url(query: str) -> str:
    """Build a canonical HTTPS YouTube search results URL with URL-encoded query."""
    cleaned = query.strip()
    if not cleaned or _BROWSER_DANGEROUS_QUERY_RE.search(cleaned):
        raise ValueError("Unsafe or empty YouTube search query")
    encoded = urllib.parse.quote_plus(cleaned)
    return f"https://www.youtube.com/results?search_query={encoded}"


async def resolve_top_youtube_video_url(query: str, *, timeout_s: float = 2.0) -> str | None:
    """Resolve top public YouTube watch URL via strict HTTPS fetch with SSRF validation."""
    try:
        search_url = build_youtube_search_url(query)
        validate_youtube_url(search_url)
    except ValueError:
        return None

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_s),
            follow_redirects=False,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OMNI-VOICE/2.1",
                "Accept-Language": "en-US,en;q=0.9",
            },
        ) as client:
            resp = await client.get(search_url)
            if resp.status_code != 200 or not resp.text:
                return None
            match = _VIDEO_WATCH_ENDPOINT_RE.search(resp.text) or _VIDEO_ID_RE.search(resp.text)
            if match is None:
                return None
            video_id = match.group(1)
            candidate = f"https://www.youtube.com/watch?v={video_id}"
            return validate_youtube_url(candidate)
    except Exception as exc:
        _LOGGER.debug("youtube_top_video_fallback", error=str(exc))
        return None


def _default_browser_exe_resolver(browser: BrowserTarget) -> str | None:
    exe_name = _BROWSER_EXES[browser]
    hit = _find_local_exe((exe_name,))
    if hit and not hit.endswith(":"):
        return hit
    return None


def _browser_from_process_name(proc_name: str, fallback: BrowserTarget) -> BrowserTarget:
    stem = _normalize_stem(proc_name)
    for target, stems in _BROWSER_PROCESS_STEM_MAP.items():
        if stem in stems:
            return target
    return fallback


class WindowsBrowserController:
    """Hands-free browser & YouTube controller optimized for Brave, Chrome, Edge, and Firefox."""

    def __init__(
        self,
        *,
        platform_name: str = sys.platform,
        default_browser: BrowserTarget = BrowserTarget.BRAVE,
        privacy_filter: PrivacyFilter | None = None,
        browser_exe_resolver: BrowserExeResolver | None = None,
        process_spawner: ProcessSpawner | None = None,
        youtube_top_video_resolver: TopVideoResolver | None = None,
        key_chord_sender: KeyChordSender | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        tab_switcher: TabSwitcher | None = None,
        text_typer: TextTyper | None = None,
        browser_tab_actor: BrowserTabActor | None = None,
    ) -> None:
        self._platform_name = platform_name
        self._default_browser = default_browser
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._browser_exe_resolver = browser_exe_resolver or _default_browser_exe_resolver
        self._process_spawner = process_spawner
        self._top_video_resolver = youtube_top_video_resolver or resolve_top_youtube_video_url
        self._key_chord_sender = key_chord_sender
        self._window_lister = window_lister
        self._window_actor = window_actor
        self._tab_switcher = tab_switcher
        self._text_typer = text_typer
        self._browser_tab_actor = browser_tab_actor

    def _require_windows_or_mocked(self, has_custom_driver: bool) -> None:
        if not has_custom_driver and self._platform_name != "win32":
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Windows browser automation requires a Windows 11 host",
            )

    def _resolve_browser_executable(
        self, requested: BrowserTarget | None
    ) -> tuple[BrowserTarget, str]:
        target = requested or self._default_browser
        exe_path = self._browser_exe_resolver(target)
        if exe_path:
            return target, exe_path
        if requested is None:
            fallback_exe = _get_fallback_browser_exe()
            if fallback_exe:
                return _browser_from_process_name(fallback_exe, target), fallback_exe
        raise WindowsToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            f"Browser executable for '{target.value}' was not found on this machine",
            remediation_hint=f"Install {target.value.title()} or specify an installed browser.",
        )

    def _find_browser_windows(
        self,
        requested: BrowserTarget | None,
        *,
        prefer_title_keyword: str | None = None,
    ) -> list[tuple[WindowSnapshot, BrowserTarget]]:
        has_lister = self._window_lister is not None
        self._require_windows_or_mocked(has_lister)
        lister = self._window_lister or _default_window_lister
        windows = lister()

        target_stems = (
            _BROWSER_PROCESS_STEM_MAP[requested]
            if requested is not None
            else _BROWSER_PROCESS_STEMS
        )
        candidates = [
            win
            for win in windows
            if _normalize_stem(win.process_name) in target_stems
        ]
        if not candidates:
            label = requested.value if requested is not None else "browser"
            if not has_lister and _any_process_with_stems_running(target_stems):
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"No visible {label} window is accessible in this desktop session "
                    f"({label} is running in another desktop or tray)",
                    retryable=False,
                    remediation_hint=(
                        "Bring the browser window to this interactive desktop before retrying."
                    ),
                )
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"No open {label} window found",
                retryable=False,
                remediation_hint="Open Brave or another browser first, then retry.",
            )

        kw = prefer_title_keyword.lower() if prefer_title_keyword else ""
        default_stems = _BROWSER_PROCESS_STEM_MAP[self._default_browser]
        ordered = sorted(
            candidates,
            key=lambda win: (
                0 if (kw and kw in win.title.lower()) else 1,
                0 if _normalize_stem(win.process_name) in default_stems else 1,
            ),
        )
        return [
            (win, _browser_from_process_name(win.process_name, self._default_browser))
            for win in ordered
        ]

    def _find_browser_window(
        self,
        requested: BrowserTarget | None,
        *,
        prefer_title_keyword: str | None = None,
    ) -> tuple[WindowSnapshot, BrowserTarget]:
        return self._find_browser_windows(
            requested,
            prefer_title_keyword=prefer_title_keyword,
        )[0]

    def _filter_non_private_browser_windows(
        self,
        candidates: list[tuple[WindowSnapshot, BrowserTarget]],
    ) -> list[tuple[WindowSnapshot, BrowserTarget]]:
        allowed: list[tuple[WindowSnapshot, BrowserTarget]] = []
        blocked_reasons: list[str] = []
        for win, browser in candidates:
            privacy = self._privacy_filter.check_window(win.process_name, win.title)
            if privacy.allowed:
                allowed.append((win, browser))
            else:
                blocked_reasons.append(privacy.reason or privacy.matched_rule or "protected window")
        if not allowed:
            reason = blocked_reasons[0] if blocked_reasons else "protected browser window"
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"Blocked browser tab operation in protected window: {reason}",
                retryable=False,
            )
        return allowed

    async def _focus_window(self, win: WindowSnapshot) -> None:
        actor = self._window_actor or _default_window_actor
        await asyncio.to_thread(actor, win.hwnd, AppFocusAction.FOCUS.value)
        if self._key_chord_sender is None and self._window_actor is None:
            await asyncio.sleep(0.05)

    async def _send_chord(self, steps: list[tuple[int, bool]]) -> None:
        self._require_windows_or_mocked(self._key_chord_sender is not None)
        sender = self._key_chord_sender or send_key_chord_win32
        await asyncio.to_thread(sender, steps)

    def _validate_safe_query_or_raise(self, raw_value: str | None, field_name: str) -> str:
        if raw_value is None or not raw_value.strip():
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                f"Missing required parameter '{field_name}'",
            )
        cleaned = raw_value.strip()
        if any(ch in cleaned for ch in ("\x00", "\r", "\n")) or _BROWSER_DANGEROUS_QUERY_RE.search(
            cleaned
        ):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 unsafe URL scheme or injection inside '{field_name}'",
            )
        return cleaned

    async def _safe_spawn_browser(self, exe_path: str, args: list[str]) -> int:
        if self._process_spawner is not None:
            return await asyncio.to_thread(self._process_spawner, [exe_path, *args], ".")
        pid, _ = await _default_spawn_process(exe_path, args)
        return pid

    async def execute(self, params: BrowserControlInput) -> BrowserControlOutput:
        """Execute one validated browser.control action cleanly."""
        action = params.action

        if action == BrowserControlAction.YOUTUBE_SEARCH_PLAY:
            return await self._youtube_search_play(params)
        if action == BrowserControlAction.YOUTUBE_CONTROL:
            return await self._youtube_control(params)
        if action == BrowserControlAction.CLOSE_TAB:
            return await self._close_tab(params)
        if action == BrowserControlAction.CLOSE_YOUTUBE_TAB:
            return await self._close_youtube_tab(params)
        if action == BrowserControlAction.REOPEN_CLOSED_TAB:
            return await self._reopen_closed_tab(params)
        if action == BrowserControlAction.SWITCH_TAB:
            return await self._switch_tab(params)
        if action == BrowserControlAction.NEW_PRIVATE_WINDOW:
            return await self._new_private_window(params)
        if action == BrowserControlAction.OPEN_BOOKMARKS:
            return await self._open_bookmarks(params)
        return await self._open_history(params)

    async def _youtube_search_play(self, params: BrowserControlInput) -> BrowserControlOutput:
        target_url: str
        if params.url is not None and params.url.strip():
            try:
                target_url = validate_youtube_url(params.url)
            except ValueError as exc:
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    f"Blocked Tier-3 non-YouTube or unsafe URL: {exc}",
                ) from exc
        else:
            query = self._validate_safe_query_or_raise(params.query, "query")
            search_url = build_youtube_search_url(query)
            target_url = search_url
            if params.autoplay:
                resolved_watch = await self._top_video_resolver(query)
                if resolved_watch:
                    try:
                        target_url = validate_youtube_url(resolved_watch)
                    except ValueError:
                        target_url = search_url

        browser, exe_path = self._resolve_browser_executable(params.browser)
        pid = await self._safe_spawn_browser(exe_path, [target_url])
        mode_note = "top video" if "/watch?" in target_url else "search results"
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.YOUTUBE_SEARCH_PLAY.value,
            browser=browser.value,
            target_url=target_url,
            detail=f"Opened YouTube {mode_note} in {browser.value} (pid={pid})",
        )

    async def _youtube_control(self, params: BrowserControlInput) -> BrowserControlOutput:
        if params.youtube_command is None:
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "youtube_control requires 'youtubeCommand'",
            )
        win, browser = self._find_browser_window(
            params.browser, prefer_title_keyword="youtube"
        )
        privacy = self._privacy_filter.check_window(win.process_name, win.title)
        if not privacy.allowed:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"Blocked browser inspection in protected window: {privacy.reason}",
            )

        await self._focus_window(win)
        if "youtube" not in win.title.lower():
            if self._tab_switcher is not None:
                await asyncio.to_thread(self._tab_switcher, win.hwnd, "youtube")
            else:
                await asyncio.to_thread(
                    _default_browser_tab_actor, win, "youtube", AppFocusAction.FOCUS.value
                )

        mods, vk = _YOUTUBE_COMMAND_KEYS[params.youtube_command]
        await self._send_chord(build_key_chord(mods, vk))
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.YOUTUBE_CONTROL.value,
            browser=browser.value,
            target_url=None,
            detail=sanitize_plain_text(
                f"Dispatched YouTube '{params.youtube_command.value}' to {win.title}",
                max_chars=240,
            ),
        )

    @staticmethod
    def _title_matches_needles(title: str, needle: str, extra_needle: str = "") -> bool:
        low_title = title.lower()
        compact_title = _compact_app_key(low_title)
        compact_needle = _compact_app_key(needle) if needle else ""
        primary_ok = not needle or needle in low_title or (
            bool(compact_needle) and compact_needle in compact_title
        )
        if not primary_ok:
            return False
        if not extra_needle:
            return True
        compact_extra = _compact_app_key(extra_needle)
        return extra_needle in low_title or (
            bool(compact_extra) and compact_extra in compact_title
        )

    async def _close_matching_tab_across_windows(
        self,
        *,
        action: BrowserControlAction,
        requested_browser: BrowserTarget | None,
        needle: str,
        extra_needle: str = "",
        not_found_message: str,
        remediation_hint: str | None = None,
    ) -> BrowserControlOutput:
        candidates = self._find_browser_windows(
            requested_browser,
            prefer_title_keyword=extra_needle or needle,
        )
        allowed = self._filter_non_private_browser_windows(candidates)

        for win, browser in allowed:
            if self._browser_tab_actor is not None:
                closed_title = await asyncio.to_thread(
                    self._browser_tab_actor,
                    win,
                    needle,
                    AppFocusAction.CLOSE.value,
                )
                if closed_title and (
                    not extra_needle
                    or self._title_matches_needles(closed_title, needle, extra_needle)
                ):
                    return BrowserControlOutput(
                        executed=True,
                        action=action.value,
                        browser=browser.value,
                        target_url=None,
                        detail=sanitize_plain_text(
                            f"Closed tab: {closed_title}", max_chars=200
                        ),
                    )
                continue

            if self._tab_switcher is not None:
                query_arg = extra_needle or needle
                found, matched_title = await asyncio.to_thread(
                    self._tab_switcher,
                    win.hwnd,
                    query_arg,
                )
                if found and matched_title and self._title_matches_needles(
                    matched_title, needle, extra_needle
                ):
                    await self._focus_window(win)
                    await self._send_chord(build_key_chord((VK_CONTROL,), ord("W")))
                    return BrowserControlOutput(
                        executed=True,
                        action=action.value,
                        browser=browser.value,
                        target_url=None,
                        detail=sanitize_plain_text(f"Closed tab: {matched_title}", max_chars=200),
                    )
                continue

            if self._window_lister is None:
                status, uia_title = await asyncio.to_thread(
                    _try_uia_close_or_select_tab,
                    win,
                    needle,
                    extra_needle=extra_needle,
                )
                if status == "closed" and uia_title:
                    return BrowserControlOutput(
                        executed=True,
                        action=action.value,
                        browser=browser.value,
                        target_url=None,
                        detail=sanitize_plain_text(f"Closed tab: {uia_title}", max_chars=200),
                    )
                if status == "selected" and uia_title:
                    await self._focus_window(win)
                    await self._send_chord(build_key_chord((VK_CONTROL,), ord("W")))
                    return BrowserControlOutput(
                        executed=True,
                        action=action.value,
                        browser=browser.value,
                        target_url=None,
                        detail=sanitize_plain_text(f"Closed tab: {uia_title}", max_chars=200),
                    )

            if self._title_matches_needles(win.title, needle, extra_needle):
                await self._focus_window(win)
                await self._send_chord(build_key_chord((VK_CONTROL,), ord("W")))
                return BrowserControlOutput(
                    executed=True,
                    action=action.value,
                    browser=browser.value,
                    target_url=None,
                    detail=sanitize_plain_text(f"Closed tab: {win.title}", max_chars=200),
                )

        raise WindowsToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            not_found_message,
            retryable=False,
            remediation_hint=remediation_hint,
        )

    async def _close_youtube_tab(self, params: BrowserControlInput) -> BrowserControlOutput:
        if params.query is not None:
            self._validate_safe_query_or_raise(params.query, "query")
        extra_needle = ""
        needle = "youtube"
        if params.tab_query is not None:
            cleaned = self._validate_safe_query_or_raise(params.tab_query, "tabQuery").lower()
            if "youtube" in cleaned:
                needle = cleaned
            else:
                extra_needle = cleaned

        return await self._close_matching_tab_across_windows(
            action=BrowserControlAction.CLOSE_YOUTUBE_TAB,
            requested_browser=params.browser,
            needle=needle,
            extra_needle=extra_needle,
            not_found_message="No open YouTube tab found",
            remediation_hint="Open a YouTube tab first or verify it is not in a private window.",
        )

    async def _close_tab(self, params: BrowserControlInput) -> BrowserControlOutput:
        if params.query is not None:
            self._validate_safe_query_or_raise(params.query, "query")
        if params.tab_query is not None:
            cleaned = self._validate_safe_query_or_raise(params.tab_query, "tabQuery")
            return await self._close_matching_tab_across_windows(
                action=BrowserControlAction.CLOSE_TAB,
                requested_browser=params.browser,
                needle=cleaned.lower(),
                not_found_message=f"No browser tab matched '{cleaned}'",
            )

        candidates = self._find_browser_windows(params.browser)
        allowed = self._filter_non_private_browser_windows(candidates)
        win, browser = allowed[0]

        await self._focus_window(win)
        if params.tab_index is not None:
            vk_digit = ord(str(params.tab_index))
            await self._send_chord(build_key_chord((VK_CONTROL,), vk_digit))
            if self._key_chord_sender is None and self._window_actor is None:
                await asyncio.sleep(0.05)
            await self._send_chord(build_key_chord((VK_CONTROL,), ord("W")))
            return BrowserControlOutput(
                executed=True,
                action=BrowserControlAction.CLOSE_TAB.value,
                browser=browser.value,
                target_url=None,
                detail=f"Closed tab {params.tab_index} in {browser.value}",
            )

        await self._send_chord(build_key_chord((VK_CONTROL,), ord("W")))
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.CLOSE_TAB.value,
            browser=browser.value,
            target_url=None,
            detail=sanitize_plain_text(
                f"Closed active tab in {browser.value}: {win.title}",
                max_chars=200,
            ),
        )

    async def _reopen_closed_tab(self, params: BrowserControlInput) -> BrowserControlOutput:
        win, browser = self._find_browser_window(params.browser)
        await self._focus_window(win)
        await self._send_chord(build_key_chord((VK_CONTROL, VK_SHIFT), ord("T")))
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.REOPEN_CLOSED_TAB.value,
            browser=browser.value,
            target_url=None,
            detail=f"Sent reopen-closed-tab shortcut to {browser.value}",
        )

    async def _switch_tab(self, params: BrowserControlInput) -> BrowserControlOutput:
        if (
            params.tab_query is None
            and params.tab_index is None
            and params.tab_direction is None
        ):
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "switch_tab requires 'tabQuery', 'tabIndex', or 'tabDirection'",
            )
        win, browser = self._find_browser_window(params.browser)
        privacy = self._privacy_filter.check_window(win.process_name, win.title)
        if not privacy.allowed:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"PrivacyFilter blocked inspecting/switching tabs inside {privacy.matched_rule}",
            )

        await self._focus_window(win)

        if params.tab_query is not None:
            needle = self._validate_safe_query_or_raise(params.tab_query, "tabQuery")
            if self._tab_switcher is not None:
                found, matched_title = await asyncio.to_thread(
                    self._tab_switcher, win.hwnd, needle
                )
            else:
                matched_title = await asyncio.to_thread(
                    _default_browser_tab_actor,
                    win,
                    needle.lower(),
                    AppFocusAction.FOCUS.value,
                )
                found = matched_title is not None
            if not found or not matched_title:
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"No browser tab matched '{needle}'",
                )
            return BrowserControlOutput(
                executed=True,
                action=BrowserControlAction.SWITCH_TAB.value,
                browser=browser.value,
                target_url=None,
                detail=sanitize_plain_text(matched_title, max_chars=200),
            )

        if params.tab_index is not None:
            vk_digit = ord(str(params.tab_index))
            await self._send_chord(build_key_chord((VK_CONTROL,), vk_digit))
            return BrowserControlOutput(
                executed=True,
                action=BrowserControlAction.SWITCH_TAB.value,
                browser=browser.value,
                target_url=None,
                detail=f"Switched to tab {params.tab_index} in {browser.value}",
            )

        mods = (
            (VK_CONTROL, VK_SHIFT)
            if params.tab_direction == TabSwitchDirection.PREV
            else (VK_CONTROL,)
        )
        await self._send_chord(build_key_chord(mods, VK_TAB))
        direction = (
            params.tab_direction.value
            if params.tab_direction is not None
            else TabSwitchDirection.NEXT.value
        )
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.SWITCH_TAB.value,
            browser=browser.value,
            target_url=None,
            detail=f"Switched to {direction} tab in {browser.value}",
        )

    async def _new_private_window(self, params: BrowserControlInput) -> BrowserControlOutput:
        if params.url is not None and params.url.strip():
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Blocked Tier-3 non-blank URL target in new_private_window",
            )
        browser, exe_path = self._resolve_browser_executable(params.browser)
        flag = _BROWSER_PRIVATE_FLAGS[browser]
        pid = await self._safe_spawn_browser(exe_path, [flag])
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.NEW_PRIVATE_WINDOW.value,
            browser=browser.value,
            target_url=None,
            detail=(
                f"Opened blank private {browser.value} window (pid={pid}); "
                "reading/typing inside it remains blocked."
            ),
        )

    async def _open_bookmarks(self, params: BrowserControlInput) -> BrowserControlOutput:
        win, browser = self._find_browser_window(params.browser)
        privacy = self._privacy_filter.check_window(win.process_name, win.title)
        if not privacy.allowed:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"PrivacyFilter blocked browser UI inside {privacy.matched_rule}",
            )
        await self._focus_window(win)
        await self._send_chord(build_key_chord((VK_CONTROL, VK_SHIFT), ord("O")))
        if params.query and params.query.strip():
            clean_query = sanitize_plain_text(
                self._validate_safe_query_or_raise(params.query, "query"), max_chars=128
            )
            if clean_query:
                await asyncio.sleep(0.08)
                typer = self._text_typer or (
                    lambda txt, enter: send_unicode_text_win32(txt, press_enter=enter)
                )
                await asyncio.to_thread(typer, clean_query, False)
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.OPEN_BOOKMARKS.value,
            browser=browser.value,
            target_url=None,
            detail=f"Opened bookmarks manager in {browser.value}",
        )

    async def _open_history(self, params: BrowserControlInput) -> BrowserControlOutput:
        win, browser = self._find_browser_window(params.browser)
        privacy = self._privacy_filter.check_window(win.process_name, win.title)
        if not privacy.allowed:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"PrivacyFilter blocked browser UI inside {privacy.matched_rule}",
            )
        await self._focus_window(win)
        await self._send_chord(build_key_chord((VK_CONTROL,), ord("H")))
        if params.query and params.query.strip():
            clean_query = sanitize_plain_text(
                self._validate_safe_query_or_raise(params.query, "query"), max_chars=128
            )
            if clean_query:
                await asyncio.sleep(0.08)
                typer = self._text_typer or (
                    lambda txt, enter: send_unicode_text_win32(txt, press_enter=enter)
                )
                await asyncio.to_thread(typer, clean_query, True)
        return BrowserControlOutput(
            executed=True,
            action=BrowserControlAction.OPEN_HISTORY.value,
            browser=browser.value,
            target_url=None,
            detail=f"Opened browser history in {browser.value}",
        )
