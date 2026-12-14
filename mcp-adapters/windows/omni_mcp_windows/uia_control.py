"""Windows native UI Automation control: app.launch, app.focus, ui.inspect, ui.click."""

from __future__ import annotations

import asyncio
import gc
import os
import re
import shutil
import sys
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

import psutil  # type: ignore[import-untyped]
import structlog
from security_policy import PrivacyFilter, quarantine_untrusted_text, validate_launch_arg_safety
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    AppFocusAction,
    AppFocusInput,
    AppFocusOutput,
    AppLaunchInput,
    AppLaunchOutput,
    ClickType,
    UiClickInput,
    UiClickMethod,
    UiClickOutput,
    UiElementNode,
    UiInspectInput,
    UiInspectOutput,
    canonicalize_app_alias,
)

_LOGGER = structlog.get_logger(__name__)

_SHELL_METACHAR_RE = re.compile(r"(?:[;&|`$><\r\n\x00]|\$\()")
_DANGEROUS_ARG_RE = re.compile(
    r"(?i)(?:(?:^|\s)[-/](?:c|m|command|file|enc(?:odedcommand)?)\b"
    r"|(?:^|\s)/[ck]\b"
    r"|\b(?:invoke-expression|iex|sekurlsa|mimikatz|eval|exec)\b)"
)
_BLOCKED_LAUNCH_STEMS: frozenset[str] = frozenset(
    {
        "runas",
        "sudo",
        "pkexec",
        "doas",
        "gsudo",
        "regedit",
        "reg",
        "bcdedit",
        "bootcfg",
        "efibootmgr",
        "vaultcmd",
        "credentialmanager",
        "lsass",
        "consent",
        "credentialuibroker",
        "mimikatz",
        "sekurlsa",
        "procdump",
        "wscript",
        "cscript",
        "mshta",
    }
)
_SHELL_INTERPRETER_STEMS: frozenset[str] = frozenset(
    {
        "powershell",
        "powershell_ise",
        "pwsh",
        "cmd",
        "python",
        "python3",
        "pythonw",
        "py",
        "bash",
        "sh",
        "zsh",
        "dash",
        "fish",
        "wscript",
        "cscript",
        "mshta",
        "node",
        "ruby",
        "perl",
    }
)
_UNSAFE_LAUNCH_SCHEME_RE = re.compile(
    r"(?i)^\s*(?:file|javascript|data|vbscript|smb|ftp|ms-msdt|search-ms|hcp):"
)
_SSRF_HOST_RE = re.compile(
    r"(?i)\b(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
_SCRIPT_EXT_RE = re.compile(
    r"(?i)\.(?:ps1|psm1|psd1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|scr)$"
)
_RAW_BINARY_OR_PATH_RE = re.compile(
    r"(?i)(?:[\\/]|^[a-z]:|\.(?:exe|msi|msp|pif|dll|cpl)$)"
)
_PUBLIC_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|ai|in|co|edu|gov|dev|app|me|tv|gg|info|biz|uk|us)"
    r"(?:/[^\s]*)?$"
)
_PROTECTED_SECURITY_PROCESSES_RE = re.compile(
    r"(?i)\b(?:defender|msmpeng|windefend|crowdstrike|sentinelone|carbonblack|"
    r"voiceforegroundservice|omni[-_]?voice|lsass|csrss|winlogon|securityhealthservice)\b"
)
_UNSAVED_STATE_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "code",
        "notepad",
        "notepad++",
        "winword",
        "excel",
        "powerpnt",
        "chrome",
        "brave",
        "brave-browser",
        "opera",
        "vivaldi",
        "msedge",
        "firefox",
        "pycharm64",
        "devenv",
    }
)
_BROWSER_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "brave",
        "brave-browser",
        "chrome",
        "chromium",
        "google-chrome",
        "msedge",
        "firefox",
        "firefox-esr",
        "opera",
        "vivaldi",
    }
)
_BROWSER_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "brave",
        "brave browser",
        "chrome",
        "google chrome",
        "edge",
        "msedge",
        "microsoft edge",
        "firefox",
        "mozilla firefox",
        "opera",
        "vivaldi",
        "browser",
        "web browser",
    }
)
_EXPLICIT_TAB_SUFFIX_RE = re.compile(
    r"(?i)(?:^|\s)(?:current|active|this|last|ye|yeh)?\s*tabs?$"
)
_TIER_3_UI_CLICK_RE = re.compile(
    r"(?i)\b(?:upi\s+transfer|confirm\s+upi|send\s+money|wire\s+transfer|bank\s+transfer|"
    r"crypto\s+sign|sign\s+transaction|confirm\s+transfer|approve\s+uac|"
    r"user\s+account\s+control|run\s+as\s+administrator)\b"
)
_TIER_2_UI_CLICK_RE = re.compile(
    r"(?i)(?:\b(?:send|submit|pay|buy|checkout|delete|transfer|confirm|reply|post|uninstall|"
    r"overwrite)\b|save[-\s]?overwrite)"
)

ALLOWED_APP_ALIASES: dict[str, tuple[str, ...]] = {
    # ── Accessories & Built-ins ──────────────────────────────
    "notepad": ("notepad.exe",),
    "calculator": ("calc.exe",),
    "calc": ("calc.exe",),
    "paint": ("mspaint.exe",),
    "mspaint": ("mspaint.exe",),
    "snipping": ("SnippingTool.exe",),
    "snippingtool": ("SnippingTool.exe",),
    "snip": ("SnippingTool.exe",),
    "wordpad": ("wordpad.exe",),
    "sticky": ("StickyNotes.exe",),
    "stickynotes": ("StickyNotes.exe",),
    "clock": ("ms-clock:",),
    "calendar": ("outlookcal:",),
    "maps": ("bingmaps:",),
    "weather": ("bingweather:",),
    "photos": ("ms-photos:",),
    "camera": ("microsoft.windows.camera:",),
    "windowscamera": ("microsoft.windows.camera:",),
    "webcam": ("microsoft.windows.camera:",),
    "settings": ("ms-settings:",),
    # ── File / System ─────────────────────────────────────────
    "explorer": ("explorer.exe",),
    "fileexplorer": ("explorer.exe",),
    "taskmanager": ("Taskmgr.exe",),
    "taskmgr": ("Taskmgr.exe",),
    "terminal": ("wt.exe",),
    "wt": ("wt.exe",),
    "winrar": ("WinRAR.exe",),
    "7zip": ("7zFM.exe",),
    "7z": ("7zFM.exe",),
    "winzip": ("winzip64.exe",),
    # ── Editors / Dev ─────────────────────────────────────────
    "vscode": ("code.cmd", "Code.exe"),
    "code": ("code.cmd", "Code.exe"),
    "androidstudio": ("studio64.exe",),
    "pycharm": ("pycharm64.exe",),
    "intellij": ("idea64.exe",),
    "sublime": ("sublime_text.exe",),
    "atom": ("atom.exe",),
    "notepadpp": ("notepad++.exe",),
    "cursor": ("cursor.exe",),
    "antigravity": ("Antigravity.exe",),
    "ollama": ("ollama app.exe",),
    # ── Browsers ──────────────────────────────────────────────
    "brave": ("brave.exe",),
    "chrome": ("chrome.exe",),
    "edge": ("msedge.exe",),
    "msedge": ("msedge.exe",),
    "firefox": ("firefox.exe",),
    "opera": ("opera.exe",),
    "vivaldi": ("vivaldi.exe",),
    # ── Communication ─────────────────────────────────────────
    "spotify": ("Spotify.exe",),
    "slack": ("slack.exe",),
    "teams": ("ms-teams.exe", "Teams.exe"),
    "discord": ("Discord.exe",),
    "telegram": ("Telegram.exe",),
    "whatsapp": ("WhatsApp.exe",),
    "zoom": ("Zoom.exe",),
    "skype": ("Skype.exe",),
    "signal": ("Signal.exe",),
    "outlook": ("OUTLOOK.EXE", "olk.exe"),
    "thunderbird": ("thunderbird.exe",),
    # ── Media & Entertainment ─────────────────────────────────
    "vlc": ("vlc.exe",),
    "mediaplayer": ("wmplayer.exe",),
    "wmp": ("wmplayer.exe",),
    "winamp": ("winamp.exe",),
    "potplayer": ("PotPlayerMini64.exe",),
    "mpc": ("mpc-hc64.exe",),
    # ── Office ────────────────────────────────────────────────
    "word": ("WINWORD.EXE",),
    "excel": ("EXCEL.EXE",),
    "powerpoint": ("POWERPNT.EXE",),
    "onenote": ("ONENOTE.EXE",),
    "libreoffice": ("soffice.exe",),
    # ── Utilities & Creative ──────────────────────────────────
    "obs": ("obs64.exe",),
    "gimp": ("gimp-2.10.exe", "gimp.exe"),
    "blender": ("blender.exe",),
    "figma": ("Figma.exe",),
    "postman": ("Postman.exe",),
    "dbeaver": ("dbeaver.exe",),
    "filezilla": ("filezilla.exe",),
    "putty": ("putty.exe",),
    "anydesk": ("AnyDesk.exe",),
    "teamviewer": ("TeamViewer.exe",),
    "steam": ("steam.exe",),
    "epicgames": ("EpicGamesLauncher.exe",),
    "notion": ("Notion.exe",),
    "obsidian": ("Obsidian.exe",),
    "clockify": ("Clockify.exe",),
    "bitwarden": ("Bitwarden.exe",),
    "authy": ("Authy Desktop.exe",),
}

# Website URLs for applications or web services when not installed locally.
# Key: normalized compact stem -> URL to open in Brave browser (fallback browser if unavailable).
APP_WEBSITE_FALLBACK: dict[str, str] = {
    # Browsers
    "brave": "https://brave.com",
    "chrome": "https://www.google.com/chrome",
    "firefox": "https://www.mozilla.org/firefox",
    "opera": "https://www.opera.com",
    # Social & Communication
    "instagram": "https://www.instagram.com",
    "facebook": "https://www.facebook.com",
    "twitter": "https://x.com",
    "x": "https://x.com",
    "linkedin": "https://www.linkedin.com",
    "reddit": "https://www.reddit.com",
    "snapchat": "https://web.snapchat.com",
    "pinterest": "https://www.pinterest.com",
    "threads": "https://www.threads.net",
    "discord": "https://discord.com/app",
    "telegram": "https://web.telegram.org",
    "whatsapp": "https://web.whatsapp.com",
    "zoom": "https://zoom.us/join",
    "teams": "https://teams.microsoft.com",
    "skype": "https://web.skype.com",
    "signal": "https://signal.org",
    "slack": "https://app.slack.com",
    # Productivity / Office
    "notion": "https://www.notion.so",
    "docs": "https://docs.google.com",
    "googledocs": "https://docs.google.com",
    "sheets": "https://sheets.google.com",
    "googlesheets": "https://sheets.google.com",
    "slides": "https://slides.google.com",
    "googleslides": "https://slides.google.com",
    "drive": "https://drive.google.com",
    "googledrive": "https://drive.google.com",
    "gmail": "https://mail.google.com",
    "outlook": "https://outlook.live.com",
    "calendar": "https://calendar.google.com",
    "meet": "https://meet.google.com",
    "googlemeet": "https://meet.google.com",
    "word": "https://www.office.com/launch/word",
    "excel": "https://www.office.com/launch/excel",
    "powerpoint": "https://www.office.com/launch/powerpoint",
    "figma": "https://www.figma.com",
    "canva": "https://www.canva.com",
    "trello": "https://trello.com",
    "jira": "https://id.atlassian.com",
    "clickup": "https://app.clickup.com",
    "asana": "https://app.asana.com",
    "linear": "https://linear.app",
    # Media & Entertainment
    "spotify": "https://open.spotify.com",
    "youtube": "https://www.youtube.com",
    "youtubemusic": "https://music.youtube.com",
    "netflix": "https://www.netflix.com",
    "primevideo": "https://www.primevideo.com",
    "amazonprime": "https://www.primevideo.com",
    "hotstar": "https://www.hotstar.com",
    "jiocinema": "https://www.jiocinema.com",
    "sonyliv": "https://www.sonyliv.com",
    "zee5": "https://www.zee5.com",
    "mxplayer": "https://www.mxplayer.in",
    "twitch": "https://www.twitch.tv",
    "crunchyroll": "https://www.crunchyroll.com",
    # News & Sports
    "news": "https://news.google.com",
    "inshorts": "https://inshorts.com",
    "ndtv": "https://www.ndtv.com",
    "cricbuzz": "https://www.cricbuzz.com",
    "wikipedia": "https://www.wikipedia.org",
    # Shopping / Food / Finance
    "amazon": "https://www.amazon.in",
    "flipkart": "https://www.flipkart.com",
    "myntra": "https://www.myntra.com",
    "ajio": "https://www.ajio.com",
    "meesho": "https://www.meesho.com",
    "nykaa": "https://www.nykaa.com",
    "zepto": "https://www.zeptonow.com",
    "blinkit": "https://blinkit.com",
    "swiggy": "https://www.swiggy.com",
    "zomato": "https://www.zomato.com",
    "paytm": "https://paytm.com",
    "gpay": "https://pay.google.com",
    "phonepe": "https://www.phonepe.com",
    "zerodha": "https://kite.zerodha.com",
    "kite": "https://kite.zerodha.com",
    "groww": "https://groww.in",
    "upstox": "https://upstox.com",
    # AI / Dev / Learning
    "github": "https://github.com",
    "gitlab": "https://gitlab.com",
    "stackoverflow": "https://stackoverflow.com",
    "chatgpt": "https://chatgpt.com",
    "openai": "https://chatgpt.com",
    "gemini": "https://gemini.google.com",
    "claude": "https://claude.ai",
    "perplexity": "https://www.perplexity.ai",
    "copilot": "https://copilot.microsoft.com",
    "grok": "https://grok.com",
    "deepseek": "https://chat.deepseek.com",
    "coursera": "https://www.coursera.org",
    "udemy": "https://www.udemy.com",
    # Maps / Travel
    "maps": "https://maps.google.com",
    "googlemaps": "https://maps.google.com",
    "makemytrip": "https://www.makemytrip.com",
    "goibibo": "https://www.goibibo.com",
    "irctc": "https://www.irctc.co.in",
}


def _is_uipi_access_denied(exc: BaseException) -> bool:
    if isinstance(exc, PermissionError):
        return True
    winerr = getattr(exc, "winerror", None)
    if winerr == 5:
        return True
    hres = getattr(exc, "hresult", None)
    if hres == -2147024891:  # E_ACCESSDENIED
        return True
    return "access is denied" in str(exc).lower()


class WindowsToolError(RuntimeError):
    """Structured domain error mapped directly to canonical ToolError inside server."""

    def __init__(
        self,
        code: ToolErrorCode,
        message: str,
        *,
        retryable: bool = False,
        remediation_hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.remediation_hint = remediation_hint


@contextmanager
def com_thread_scope() -> Iterator[None]:
    """Initialize MTA COM inside worker threads on Windows and clean up before teardown."""
    if sys.platform != "win32":
        yield
        return
    try:
        import comtypes
    except ImportError:
        yield
        return

    initialized = False
    try:
        coinit_mta = int(getattr(comtypes, "COINIT_MULTITHREADED", 0x0))
        coinit_fn = getattr(comtypes, "CoInitializeEx", None)
        if callable(coinit_fn):
            coinit_fn(coinit_mta)
            initialized = True
    except OSError:
        initialized = False
    except Exception as exc:
        if getattr(exc, "hresult", None) != -2147417850:  # RPC_E_CHANGED_MODE
            _LOGGER.debug("com_init_notice", error=str(exc))
        initialized = False
    try:
        yield
    finally:
        if initialized:
            gc.collect(0)
            couninit_fn = getattr(comtypes, "CoUninitialize", None)
            if callable(couninit_fn):
                couninit_fn()


@dataclass(frozen=True)
class WindowSnapshot:
    """Metadata describing an active top-level Windows window."""

    hwnd: int
    title: str
    process_name: str
    bounds: tuple[int, int, int, int]


@dataclass(frozen=True)
class UiNodeSnapshot:
    """Raw UI Automation element snapshot prior to masking and quarantine."""

    node_id: str
    role: str
    label: str
    enabled: bool
    bounds: list[int]
    is_password: bool = False


ForegroundProvider = Callable[[], tuple[str | None, str | None]]
ForegroundBboxProvider = Callable[
    [], tuple[str | None, str | None, tuple[int, int, int, int] | None]
]
ProcessSpawner = Callable[[str, list[str]], Awaitable[tuple[int, str | None]]]
WindowLister = Callable[[], list[WindowSnapshot]]
WindowActor = Callable[[int, str], bool]
UiaWalker = Callable[[int, int, str | None], list[UiNodeSnapshot]]
NodeResolver = Callable[[str | None, str | None], tuple[bool, str | None]]
NodeClicker = Callable[[str | None, str | None, str], tuple[bool, str | None]]
CoordClicker = Callable[[int, int, str], bool]
OcrClickFallback = Callable[[str, str, str | None], Awaitable[tuple[bool, str | None]]]


def _normalize_stem(identifier: str) -> str:
    cleaned = identifier.strip().lower().strip("\"'")
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return base[:-4] if base.endswith(".exe") else base


def ensure_process_dpi_aware() -> None:
    """Align Win32 GetWindowRect/UIA/SetCursorPos coordinates with mss physical monitor DPI."""
    if sys.platform != "win32":
        return
    import ctypes

    with suppress(Exception):
        user32 = ctypes.WinDLL("user32", use_last_error=False)
        set_ctx = getattr(user32, "SetProcessDpiAwarenessContext", None)
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        if set_ctx is not None and set_ctx(ctypes.c_void_p(-4)):
            return
        set_aware = getattr(user32, "SetProcessDPIAware", None)
        if set_aware is not None:
            set_aware()


def click_screen_coordinates_win32(x: int, y: int, click_type: str = "single") -> bool:
    """Click physical screen coordinate (x, y) safely after UIPI privilege probe."""
    if sys.platform != "win32":
        return False
    import win32api
    import win32con
    import win32gui
    import win32process

    ensure_process_dpi_aware()
    try:
        hwnd = int(win32gui.WindowFromPoint((x, y)))
        if hwnd:
            root_hwnd = int(win32gui.GetAncestor(hwnd, 2) or hwnd)
            _, pid = win32process.GetWindowThreadProcessId(root_hwnd)
            if pid > 0:
                _ = psutil.Process(pid).name()
            fg_hwnd = int(win32gui.GetForegroundWindow() or 0)
            if root_hwnd and root_hwnd != fg_hwnd:
                with suppress(Exception):
                    win32gui.SetForegroundWindow(root_hwnd)
                    time.sleep(0.03)
    except psutil.AccessDenied as exc:
        raise WindowsToolError(
            ToolErrorCode.PERMISSION_REQUIRED,
            "Coordinate click target runs at elevated privilege blocked by Windows UIPI",
            remediation_hint="Target window runs with elevated privileges.",
        ) from exc
    except Exception as exc:
        _LOGGER.debug("coord_click_pid_probe_skipped", error=str(exc))

    try:
        win32api.SetCursorPos((x, y))
        time.sleep(0.015)
        if click_type == ClickType.RIGHT.value:
            win32api.mouse_event(win32con.MOUSEEVENTF_RIGHTDOWN, x, y, 0, 0)
            win32api.mouse_event(win32con.MOUSEEVENTF_RIGHTUP, x, y, 0, 0)
        elif click_type == ClickType.DOUBLE.value:
            for _ in range(2):
                win32api.mouse_event(win32con.MOUSEEVENTF_LEFTDOWN, x, y, 0, 0)
                win32api.mouse_event(win32con.MOUSEEVENTF_LEFTUP, x, y, 0, 0)
        else:
            win32api.mouse_event(win32con.MOUSEEVENTF_LEFTDOWN, x, y, 0, 0)
            win32api.mouse_event(win32con.MOUSEEVENTF_LEFTUP, x, y, 0, 0)
    except Exception as exc:
        if _is_uipi_access_denied(exc):
            raise WindowsToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "Coordinate click blocked by Windows UIPI",
                remediation_hint="Target window runs with elevated privileges.",
            ) from exc
        raise
    return True


def _any_process_with_stems_running(stems: frozenset[str]) -> bool:
    """Return True if any live OS process matches one of the normalized executable stems."""
    with suppress(Exception):
        for proc in psutil.process_iter(["name"]):
            name = str(proc.info.get("name") or "")
            if name and _normalize_stem(name) in stems:
                return True
    return False


def get_foreground_window_bbox() -> tuple[str | None, str | None, tuple[int, int, int, int] | None]:
    """Query foreground process name, title, and (left, top, right, bottom) bounds."""
    if sys.platform != "win32":
        return None, None, None
    try:
        import win32gui
        import win32process

        ensure_process_dpi_aware()
        hwnd = int(win32gui.GetForegroundWindow())
        if hwnd == 0:
            return None, None, None
        title = str(win32gui.GetWindowText(hwnd) or "")
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc_name: str | None = None
        if pid > 0:
            try:
                proc_name = str(psutil.Process(pid).name())
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = None
        rect = win32gui.GetWindowRect(hwnd)
        bbox = (int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3]))
        return proc_name, title, bbox
    except Exception as exc:
        _LOGGER.debug("foreground_window_query_failed", error=str(exc))
        return None, None, None


def get_foreground_window_metadata() -> tuple[str | None, str | None]:
    """Query foreground process name and window title safely."""
    proc_name, title, _ = get_foreground_window_bbox()
    return proc_name, title


def inspect_window_at_point(
    x: int,
    y: int,
    *,
    verify_virtual_bounds: bool = False,
    raise_on_uipi: bool = False,
) -> tuple[str | None, str | None]:
    """Inspect top-level process name and window title at screen coordinate (x, y)."""
    if sys.platform != "win32":
        return None, None
    import win32api
    import win32gui
    import win32process

    if verify_virtual_bounds:
        v_left = int(win32api.GetSystemMetrics(76))
        v_top = int(win32api.GetSystemMetrics(77))
        v_width = int(win32api.GetSystemMetrics(78))
        v_height = int(win32api.GetSystemMetrics(79))
        if (
            v_width > 0
            and v_height > 0
            and not (v_left <= x < v_left + v_width and v_top <= y < v_top + v_height)
        ):
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                f"Scroll coordinates [{x}, {y}] lie outside desktop virtual screen",
            )

    proc_name: str | None = None
    win_title: str | None = None
    hwnd = int(win32gui.WindowFromPoint((x, y)))
    if hwnd:
        root_hwnd = int(win32gui.GetAncestor(hwnd, 2) or hwnd)
        win_title = str(win32gui.GetWindowText(root_hwnd) or win32gui.GetWindowText(hwnd) or "")
        _, pid = win32process.GetWindowThreadProcessId(root_hwnd)
        if pid > 0:
            try:
                proc_name = str(psutil.Process(pid).name())
            except psutil.AccessDenied as exc:
                if raise_on_uipi:
                    raise WindowsToolError(
                        ToolErrorCode.PERMISSION_REQUIRED,
                        (
                            "Scroll coordinate target runs at elevated privilege blocked by "
                            "Windows UIPI"
                        ),
                        remediation_hint=(
                            "Focus or hover over a non-elevated window before scrolling."
                        ),
                    ) from exc
                proc_name = None
            except psutil.NoSuchProcess:
                proc_name = None
    return proc_name, win_title


def _clear_win32_last_error() -> None:
    if sys.platform != "win32":
        return
    import ctypes

    with suppress(OSError, ValueError):
        ctypes.WinDLL("kernel32", use_last_error=False).SetLastError(0)


def _default_window_lister() -> list[WindowSnapshot]:
    if sys.platform != "win32":
        return []
    import win32gui
    import win32process

    windows: list[WindowSnapshot] = []

    def _callback(hwnd: int, _extra: object) -> bool:
        try:
            if not win32gui.IsWindowVisible(hwnd):
                return True
            title = str(win32gui.GetWindowText(hwnd) or "").strip()
            if not title:
                return True
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            proc_name = ""
            if pid > 0:
                try:
                    proc_name = str(psutil.Process(pid).name())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = ""
            rect = win32gui.GetWindowRect(hwnd)
            windows.append(
                WindowSnapshot(
                    hwnd=int(hwnd),
                    title=title,
                    process_name=proc_name,
                    bounds=(int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3])),
                )
            )
        except Exception as exc:
            _LOGGER.debug("window_enum_item_skipped", hwnd=hwnd, error=str(exc))
        finally:
            _clear_win32_last_error()
        return True

    _clear_win32_last_error()
    try:
        win32gui.EnumWindows(_callback, None)
    except Exception as exc:
        args = getattr(exc, "args", None)
        winerr = args[0] if args and isinstance(args[0], int) else None
        _LOGGER.warning(
            "window_lister.enum_handled",
            winerr=winerr,
            collected=len(windows),
            error=str(exc),
        )
        if winerr not in {None, 0, 5, 122, 258, 1400} and not windows:
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"Unable to enumerate desktop windows cleanly (winerr={winerr}): {exc}",
                retryable=False,
                remediation_hint="Focus an open desktop window inside the interactive session.",
            ) from exc
    return windows


def _default_window_actor(hwnd: int, action: str) -> bool:
    if sys.platform != "win32":
        return False
    import win32con
    import win32gui

    try:
        if action == AppFocusAction.FOCUS.value:
            if win32gui.IsIconic(hwnd):
                win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            try:
                win32gui.SetForegroundWindow(hwnd)
            except Exception as exc:
                if _is_uipi_access_denied(exc):
                    raise WindowsToolError(
                        ToolErrorCode.PERMISSION_REQUIRED,
                        "Target window is elevated and blocked by Windows UIPI",
                        remediation_hint="Focus or run Core Hub with matching elevation.",
                    ) from exc
                try:
                    with com_thread_scope():
                        import uiautomation as auto

                        ctrl = auto.ControlFromHandle(hwnd)
                        if ctrl is not None:
                            ctrl.SetFocus()
                except Exception as uia_exc:
                    if _is_uipi_access_denied(uia_exc):
                        raise WindowsToolError(
                            ToolErrorCode.PERMISSION_REQUIRED,
                            "Target window is elevated and blocked by Windows UIPI",
                            remediation_hint="Focus or run Core Hub with matching elevation.",
                        ) from uia_exc
                    _LOGGER.debug(
                        "window_focus_uia_fallback_failed",
                        hwnd=hwnd,
                        error=str(uia_exc),
                    )
                    return False
            return True
        if action == AppFocusAction.MINIMIZE.value:
            win32gui.ShowWindow(hwnd, win32con.SW_MINIMIZE)
            return True
        if action == AppFocusAction.MAXIMIZE.value:
            win32gui.ShowWindow(hwnd, win32con.SW_MAXIMIZE)
            return True
        if action == AppFocusAction.CLOSE.value:
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
            return True
        return False
    except WindowsToolError:
        raise
    except Exception as exc:
        if _is_uipi_access_denied(exc):
            raise WindowsToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "Target window operation blocked by Windows UIPI Access Denied",
                remediation_hint="Window runs at higher integrity level (elevated).",
            ) from exc
        raise


async def _default_spawn_process(exe: str, launch_args: list[str]) -> tuple[int, str | None]:
    try:
        proc = await asyncio.create_subprocess_exec(
            exe,
            *launch_args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        raise WindowsToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            f"Executable '{exe}' was not found on PATH or disk",
            retryable=False,
        ) from exc
    return int(proc.pid), Path(exe).stem


InstalledAppFinder = Callable[[str, str], tuple[str, str] | None]
BrowserFinder = Callable[[], str | None]
BrowserTabActor = Callable[[WindowSnapshot, str, str], str | None]


def _parse_browser_tab_query(query: str) -> tuple[bool, bool, str, str]:
    """Classify an app.focus query as browser-window vs tab-level target.

    Returns:
        (is_browser_window_query, is_explicit_tab, browser_hint, tab_needle)
    """
    cleaned = query.strip().lower()
    browser_hint = ""
    for bstem in ("brave", "chrome", "edge", "msedge", "firefox", "opera", "vivaldi"):
        if cleaned.startswith(bstem + " ") or cleaned == bstem:
            browser_hint = "msedge" if bstem == "edge" else bstem
            break

    if _EXPLICIT_TAB_SUFFIX_RE.search(cleaned):
        stripped = _EXPLICIT_TAB_SUFFIX_RE.sub("", cleaned).strip()
        stripped_stem = _normalize_stem(stripped) if stripped else ""
        if stripped in _BROWSER_EXACT_NAMES or stripped_stem in _BROWSER_PROCESS_STEMS:
            return False, True, browser_hint, ""
        return False, True, browser_hint, stripped

    stem = _normalize_stem(cleaned)
    if cleaned in _BROWSER_EXACT_NAMES or stem in _BROWSER_PROCESS_STEMS:
        return True, False, browser_hint, ""
    return False, False, "", cleaned


def _send_ctrl_w() -> None:
    """Send Ctrl+W shortcut to the active foreground window safely."""
    if sys.platform != "win32":
        return
    import win32api
    import win32con

    ctrl = win32con.VK_CONTROL
    w_key = ord("W")
    keyup = win32con.KEYEVENTF_KEYUP
    try:
        win32api.keybd_event(ctrl, 0, 0, 0)
        win32api.keybd_event(w_key, 0, 0, 0)
        time.sleep(0.02)
    finally:
        win32api.keybd_event(w_key, 0, keyup, 0)
        win32api.keybd_event(ctrl, 0, keyup, 0)


def _find_browser_tab_node(
    root: object,
    tab_needle: str,
    *,
    extra_needle: str = "",
) -> tuple[object, str] | None:
    """Walk UIA tree of a browser window to locate matching TabItemControl."""
    queue: deque[tuple[object, int]] = deque([(root, 0)])
    compact_needle = _compact_app_key(tab_needle) if tab_needle else ""
    compact_extra = _compact_app_key(extra_needle) if extra_needle else ""
    first_tab: tuple[object, str] | None = None
    visited = 0

    while queue and visited < 400:
        ctrl, depth = queue.popleft()
        visited += 1
        try:
            role = str(getattr(ctrl, "ControlTypeName", "") or "")
            ctype = getattr(ctrl, "ControlType", 0)
        except Exception as exc:
            _LOGGER.debug("tab_walk_node_skipped", error=str(exc))
            continue
        if role == "DocumentControl" or ctype == 50030:
            continue
        if role == "TabItemControl" or ctype == 50019:
            name = str(getattr(ctrl, "Name", "") or "").strip()
            if name:
                if first_tab is None:
                    first_tab = (ctrl, name)
                low_name = name.lower()
                compact_low = _compact_app_key(low_name)
                if tab_needle:
                    primary_match = tab_needle in low_name or (
                        bool(compact_needle) and compact_needle in compact_low
                    )
                    extra_match = (
                        not extra_needle
                        or extra_needle in low_name
                        or (bool(compact_extra) and compact_extra in compact_low)
                    )
                    if primary_match and extra_match:
                        return ctrl, name
                else:
                    get_sel = getattr(ctrl, "GetSelectionItemPattern", None)
                    if callable(get_sel):
                        try:
                            sel = get_sel()
                            if sel is not None and bool(getattr(sel, "IsSelected", False)):
                                return ctrl, name
                        except Exception as exc:
                            _LOGGER.debug("tab_selection_probe_skipped", error=str(exc))

        if depth < 10:
            get_children = getattr(ctrl, "GetChildren", None)
            if callable(get_children):
                try:
                    for child in get_children():
                        queue.append((child, depth + 1))
                except Exception as exc:
                    _LOGGER.debug("tab_walk_children_skipped", error=str(exc))

    return None if tab_needle else first_tab


def _find_tab_close_button(tab_ctrl: object) -> object | None:
    """Find the inner Close button inside a browser TabItemControl."""
    queue: deque[tuple[object, int]] = deque([(tab_ctrl, 0)])
    visited = 0
    while queue and visited < 25:
        ctrl, depth = queue.popleft()
        visited += 1
        role = str(getattr(ctrl, "ControlTypeName", "") or "")
        ctype = getattr(ctrl, "ControlType", 0)
        if role == "ButtonControl" or ctype == 50000:
            btn_name = str(getattr(ctrl, "Name", "") or "").strip().lower()
            if "close" in btn_name:
                return ctrl
        if depth < 3:
            get_children = getattr(ctrl, "GetChildren", None)
            if callable(get_children):
                try:
                    for child in get_children():
                        queue.append((child, depth + 1))
                except Exception as exc:
                    _LOGGER.debug("tab_btn_children_skipped", error=str(exc))
    return None


def _try_uia_close_or_select_tab(
    browser_win: WindowSnapshot,
    tab_needle: str,
    *,
    extra_needle: str = "",
) -> tuple[str, str | None]:
    """Try closing a matching UIA TabItemControl via Close button Invoke, else Select it."""
    if sys.platform != "win32":
        return "not_found", None
    with com_thread_scope():
        root: object | None = None
        matched_tab: tuple[object, str] | None = None
        tab_ctrl: object | None = None
        close_btn: object | None = None
        inv: object | None = None
        sel: object | None = None
        try:
            import uiautomation as auto

            root = auto.ControlFromHandle(browser_win.hwnd)
            matched_tab = (
                _find_browser_tab_node(root, tab_needle, extra_needle=extra_needle)
                if root is not None
                else None
            )
            if matched_tab is None:
                return "not_found", None
            tab_ctrl, tab_title = matched_tab
            close_btn = _find_tab_close_button(tab_ctrl)
            if close_btn is not None:
                get_inv = getattr(close_btn, "GetInvokePattern", None)
                if callable(get_inv):
                    try:
                        inv = get_inv()
                        if inv is not None:
                            invoke_fn = getattr(inv, "Invoke", None)
                            if callable(invoke_fn):
                                invoke_fn()
                                return "closed", tab_title
                    except Exception as exc:
                        _LOGGER.debug("tab_close_invoke_fallback", error=str(exc))
            get_sel = getattr(tab_ctrl, "GetSelectionItemPattern", None)
            if callable(get_sel):
                try:
                    sel = get_sel()
                    if sel is not None:
                        select_fn = getattr(sel, "Select", None)
                        if callable(select_fn):
                            select_fn()
                except Exception as exc:
                    _LOGGER.debug("tab_select_for_ctrl_w_skipped", error=str(exc))
            return "selected", tab_title
        except Exception as exc:
            _LOGGER.debug("uia_tab_probe_failed", hwnd=browser_win.hwnd, error=str(exc))
            return "not_found", None
        finally:
            del inv, sel, close_btn, tab_ctrl, matched_tab, root


def _default_browser_tab_actor(
    browser_win: WindowSnapshot, tab_needle: str, action: str
) -> str | None:
    """Focus or close a single browser tab without closing the entire browser window."""
    if sys.platform != "win32":
        return None
    compact_needle = _compact_app_key(tab_needle) if tab_needle else ""
    with com_thread_scope():
        root: object | None = None
        matched_tab: tuple[object, str] | None = None
        tab_ctrl: object | None = None
        close_btn: object | None = None
        inv: object | None = None
        sel: object | None = None
        try:
            import uiautomation as auto

            root = auto.ControlFromHandle(browser_win.hwnd)
            matched_tab = _find_browser_tab_node(root, tab_needle) if root is not None else None
            if matched_tab is not None:
                tab_ctrl, tab_title = matched_tab
                if action == AppFocusAction.FOCUS.value:
                    get_sel = getattr(tab_ctrl, "GetSelectionItemPattern", None)
                    if callable(get_sel):
                        try:
                            sel = get_sel()
                            if sel is not None:
                                select_fn = getattr(sel, "Select", None)
                                if callable(select_fn):
                                    select_fn()
                        except Exception as exc:
                            _LOGGER.debug("tab_select_skipped", error=str(exc))
                    _default_window_actor(browser_win.hwnd, AppFocusAction.FOCUS.value)
                    return tab_title

                if action == AppFocusAction.CLOSE.value:
                    close_btn = _find_tab_close_button(tab_ctrl)
                    if close_btn is not None:
                        get_inv = getattr(close_btn, "GetInvokePattern", None)
                        if callable(get_inv):
                            try:
                                inv = get_inv()
                                if inv is not None:
                                    invoke_fn = getattr(inv, "Invoke", None)
                                    if callable(invoke_fn):
                                        invoke_fn()
                                        return tab_title
                            except Exception as exc:
                                _LOGGER.debug("tab_close_invoke_fallback", error=str(exc))
                    get_sel = getattr(tab_ctrl, "GetSelectionItemPattern", None)
                    if callable(get_sel):
                        try:
                            sel = get_sel()
                            if sel is not None:
                                select_fn = getattr(sel, "Select", None)
                                if callable(select_fn):
                                    select_fn()
                        except Exception as exc:
                            _LOGGER.debug("tab_select_for_ctrl_w_skipped", error=str(exc))
                    if not _default_window_actor(
                        browser_win.hwnd, AppFocusAction.FOCUS.value
                    ):
                        return None
                    time.sleep(0.06)
                    _send_ctrl_w()
                    return tab_title
        except Exception as exc:
            _LOGGER.debug("browser_tab_actor_uia_failed", hwnd=browser_win.hwnd, error=str(exc))
        finally:
            del inv, sel, close_btn, tab_ctrl, matched_tab, root

    win_low = browser_win.title.lower()
    active_matches = (
        not tab_needle
        or tab_needle in win_low
        or (bool(compact_needle) and compact_needle in _compact_app_key(win_low))
    )
    if not active_matches:
        return None

    if not _default_window_actor(browser_win.hwnd, AppFocusAction.FOCUS.value):
        return None
    if action == AppFocusAction.CLOSE.value:
        time.sleep(0.06)
        _send_ctrl_w()
    return browser_win.title

_SKIP_SHORTCUT_WORDS: tuple[str, ...] = (
    "uninstall",
    "uninst",
    "help",
    "readme",
    "release notes",
    "faq",
)
_DISCOVERED_APPS_LOCK = threading.Lock()
_DISCOVERED_APPS_CACHE: dict[str, tuple[str, str]] = {}
_DISCOVERED_APPS_LOADED_AT: float = 0.0
_DISCOVERED_APPS_TTL_S: float = 60.0

_COMMON_APP_INSTALL_PATHS: dict[str, tuple[str, ...]] = {
    "brave.exe": (
        r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"%PROGRAMFILES%\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"%PROGRAMFILES(X86)%\BraveSoftware\Brave-Browser\Application\brave.exe",
    ),
    "chrome.exe": (
        r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe",
        r"%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe",
        r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
    ),
    "msedge.exe": (
        r"%PROGRAMFILES(X86)%\Microsoft\Edge\Application\msedge.exe",
        r"%PROGRAMFILES%\Microsoft\Edge\Application\msedge.exe",
    ),
    "firefox.exe": (
        r"%PROGRAMFILES%\Mozilla Firefox\firefox.exe",
        r"%PROGRAMFILES(X86)%\Mozilla Firefox\firefox.exe",
    ),
    "code.exe": (
        r"%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe",
        r"%PROGRAMFILES%\Microsoft VS Code\Code.exe",
    ),
    "cursor.exe": (r"%LOCALAPPDATA%\Programs\cursor\Cursor.exe",),
    "spotify.exe": (r"%APPDATA%\Spotify\Spotify.exe",),
    "telegram.exe": (r"%APPDATA%\Telegram Desktop\Telegram.exe",),
    "discord.exe": (r"%LOCALAPPDATA%\Discord\Update.exe",),
    "vlc.exe": (
        r"%PROGRAMFILES%\VideoLAN\VLC\vlc.exe",
        r"%PROGRAMFILES(X86)%\VideoLAN\VLC\vlc.exe",
    ),
    "studio64.exe": (r"%PROGRAMFILES%\Android\Android Studio\bin\studio64.exe",),
    "obs64.exe": (r"%PROGRAMFILES%\obs-studio\bin\64bit\obs64.exe",),
}


def _compact_app_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.strip().lower())


_NON_APP_SHELL_TITLES: frozenset[str] = frozenset(
    {
        "program manager",
        "default ime",
        "msctfime ui",
        "windows input experience",
        "search",
        "search box",
    }
)


def _is_non_app_shell_window(win: WindowSnapshot) -> bool:
    return win.title.strip().lower() in _NON_APP_SHELL_TITLES


_GENERIC_BROWSER_QUERIES: frozenset[str] = frozenset(
    {"browser", "webbrowser", "web browser", "ब्राउज़र", "ब्राउजर"}
)


def _matches_app_window(win: WindowSnapshot, query: str) -> bool:
    """Return True when win is a genuine user window matching raw/canonical app query."""
    if _is_non_app_shell_window(win):
        return False
    raw_needle = query.strip().lower()
    canon_needle = canonicalize_app_alias(query).lower()
    compact_canon = _compact_app_key(canon_needle)
    if raw_needle in _GENERIC_BROWSER_QUERIES or compact_canon in _GENERIC_BROWSER_QUERIES:
        return _normalize_stem(win.process_name) in _BROWSER_PROCESS_STEMS
    title_low = win.title.lower()
    proc_low = win.process_name.lower()
    title_compact = _compact_app_key(title_low)
    proc_compact = _compact_app_key(proc_low)

    for needle in (raw_needle, canon_needle):
        if needle and (needle in title_low or needle in proc_low):
            return True
    return len(compact_canon) >= 3 and (
        compact_canon in title_compact or compact_canon in proc_compact
    )


def _is_safe_exe_stem(exe_or_name: str) -> bool:
    stem = _normalize_stem(exe_or_name)
    return bool(stem) and stem not in _BLOCKED_LAUNCH_STEMS and stem not in _SHELL_INTERPRETER_STEMS


def _lookup_app_paths_registry(candidate: str) -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg
    except ImportError:
        return None

    exe_name = candidate if candidate.lower().endswith(".exe") else f"{candidate}.exe"
    subkey = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                val, _ = winreg.QueryValueEx(key, "")
                resolved = str(val or "").strip().strip("\"'")
                if resolved and Path(resolved).is_file() and _is_safe_exe_stem(resolved):
                    return resolved
        except OSError:
            continue
    return None


def _find_local_exe(candidates: tuple[str, ...]) -> str | None:
    for candidate in candidates:
        if ":" in candidate and not candidate.endswith(".exe"):
            return candidate
        found = shutil.which(candidate)
        if found and _is_safe_exe_stem(found):
            return found
        if Path(candidate).is_file() and _is_safe_exe_stem(candidate):
            return candidate
        reg_hit = _lookup_app_paths_registry(candidate)
        if reg_hit:
            return reg_hit
        for template in _COMMON_APP_INSTALL_PATHS.get(candidate.lower(), ()):
            expanded = os.path.expandvars(template)
            if expanded and Path(expanded).is_file() and _is_safe_exe_stem(expanded):
                return expanded
    return None


def _record_app_entry(
    mapping: dict[str, tuple[str, str]],
    display_name: str,
    kind: str,
    target: str,
) -> None:
    raw_low = display_name.strip().lower()
    compact = _compact_app_key(raw_low)
    if not raw_low or len(compact) < 2:
        return
    if any(word in raw_low for word in _SKIP_SHORTCUT_WORDS):
        return
    for key in (raw_low, compact):
        if key not in mapping:
            mapping[key] = (kind, target)


def _scan_windows_installed_apps() -> dict[str, tuple[str, str]]:
    """Discover locally installed Start Menu shortcuts and UWP/Store apps cleanly."""
    if sys.platform != "win32":
        return {}
    mapping: dict[str, tuple[str, str]] = {}
    roots = [
        Path(os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs")),
        Path(os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs")),
    ]
    with suppress(Exception), com_thread_scope():
        import win32com.client

        wsh = win32com.client.Dispatch("WScript.Shell")
        for root in roots:
            if not root.is_dir():
                continue
            for lnk_path in root.rglob("*.lnk"):
                try:
                    sc = wsh.CreateShortcut(str(lnk_path))
                    target = str(getattr(sc, "TargetPath", "") or "").strip().strip("\"'")
                    args = str(getattr(sc, "Arguments", "") or "").strip()
                except Exception as exc:
                    _LOGGER.debug("shortcut_parse_skipped", path=str(lnk_path), error=str(exc))
                    continue
                if not target or not Path(target).is_file():
                    continue
                if Path(target).suffix.lower() != ".exe" or args:
                    continue
                if not _is_safe_exe_stem(target):
                    continue
                _record_app_entry(mapping, lnk_path.stem, "exe", target)

        shell_app = win32com.client.Dispatch("Shell.Application")
        folder = shell_app.NameSpace("shell:AppsFolder")
        if folder is not None:
            for item in folder.Items():
                name = str(getattr(item, "Name", "") or "").strip()
                aumid = str(getattr(item, "Path", "") or "").strip()
                if not name or not aumid:
                    continue
                low_target = aumid.lower()
                if low_target.endswith((".chm", ".html", ".htm", ".url", ".txt", ".pdf")):
                    continue
                if low_target.startswith(("http://", "https://", "microsoft-edge:")):
                    continue
                if low_target.endswith(".exe") and not _is_safe_exe_stem(aumid):
                    continue
                if any(
                    bad in name.lower()
                    for bad in (
                        "command prompt",
                        "powershell",
                        "idle (python",
                        "git bash",
                        "git cmd",
                    )
                ):
                    continue
                _record_app_entry(mapping, name, "aumid", aumid)
    return mapping


def _discover_installed_app_target(ident_clean: str, stem: str) -> tuple[str, str] | None:
    """Resolve an arbitrary Windows installed app via cache-backed Start Menu & UWP index."""
    if sys.platform != "win32":
        return None
    global _DISCOVERED_APPS_CACHE, _DISCOVERED_APPS_LOADED_AT
    now = time.monotonic()
    with _DISCOVERED_APPS_LOCK:
        cache_stale = (now - _DISCOVERED_APPS_LOADED_AT) > _DISCOVERED_APPS_TTL_S
        if not _DISCOVERED_APPS_CACHE or cache_stale:
            _DISCOVERED_APPS_CACHE = _scan_windows_installed_apps()
            _DISCOVERED_APPS_LOADED_AT = now
        index = dict(_DISCOVERED_APPS_CACHE)

    compact_q = _compact_app_key(ident_clean)
    low_q = ident_clean.strip().lower()
    for probe in (low_q, stem, compact_q):
        if probe and probe in index:
            return index[probe]
    if len(compact_q) >= 3:
        for key, target in index.items():
            if len(key) >= 3 and compact_q in _compact_app_key(key):
                return target
    return None


def _get_fallback_browser_exe() -> str | None:
    """Return first available browser executable path: Brave > Chrome > Edge > Firefox."""
    for browser_exe in ("brave.exe", "chrome.exe", "msedge.exe", "firefox.exe"):
        hit = _find_local_exe((browser_exe,))
        if hit and not hit.endswith(":"):
            return hit
    return None


def _resolve_web_fallback_url(ident_clean: str, stem: str) -> str | None:
    """Resolve safe HTTPS website/search URL for missing desktop apps, or None if ineligible."""
    cleaned = ident_clean.strip().strip("\"'")
    if not cleaned or stem in _BLOCKED_LAUNCH_STEMS or stem in _SHELL_INTERPRETER_STEMS:
        return None
    if _UNSAFE_LAUNCH_SCHEME_RE.search(cleaned) or _SSRF_HOST_RE.search(cleaned):
        return None
    if _SCRIPT_EXT_RE.search(cleaned):
        return None

    lowered = cleaned.lower()
    if lowered.startswith(("https://", "http://")):
        parsed = urllib.parse.urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if not host or "." not in host or _SSRF_HOST_RE.search(host):
            return None
        return cleaned

    if _PUBLIC_DOMAIN_RE.match(cleaned):
        return f"https://{cleaned}"

    if _RAW_BINARY_OR_PATH_RE.search(cleaned):
        return None

    compact = _compact_app_key(cleaned)
    for key in (stem, compact, lowered):
        if key in APP_WEBSITE_FALLBACK:
            return APP_WEBSITE_FALLBACK[key]

    query = urllib.parse.quote_plus(cleaned)
    return f"https://www.google.com/search?q={query}"


def _resolve_executable(
    app_identifier: str,
    *,
    require_on_disk: bool = False,
    installed_app_finder: InstalledAppFinder | None = None,
    browser_finder: BrowserFinder | None = None,
) -> tuple[str, str, bool, str | None]:
    """Resolve app alias, Windows installed app, or Brave web fallback.

    Returns:
        (launch_kind, target_or_exe, is_allowlisted, web_fallback_url)
        launch_kind is one of 'exe', 'uri', 'aumid', or 'web'.
    """
    ident_clean = canonicalize_app_alias(app_identifier)
    stem = _normalize_stem(ident_clean)
    compact = _compact_app_key(ident_clean)
    app_finder = installed_app_finder or _discover_installed_app_target
    find_browser = browser_finder or _get_fallback_browser_exe

    if stem in ALLOWED_APP_ALIASES:
        alias_key = stem
    elif compact in ALLOWED_APP_ALIASES:
        alias_key = compact
    else:
        alias_key = ""
    if alias_key:
        candidates = ALLOWED_APP_ALIASES[alias_key]
        if installed_app_finder is not None:
            discovered = app_finder(ident_clean, stem)
            if discovered is not None:
                return discovered[0], discovered[1], True, None

        local_hit = None if installed_app_finder is not None else _find_local_exe(candidates)
        if local_hit:
            kind = "uri" if (":" in local_hit and not local_hit.lower().endswith(".exe")) else "exe"
            return kind, local_hit, True, None

        if require_on_disk and installed_app_finder is None:
            discovered = app_finder(ident_clean, stem)
            if discovered is not None:
                return discovered[0], discovered[1], True, None

        if require_on_disk or browser_finder is not None:
            fallback_url = _resolve_web_fallback_url(ident_clean, alias_key)
            browser = find_browser() if fallback_url else None
            if fallback_url and browser:
                return "web", browser, True, fallback_url

        if require_on_disk:
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"Allowlisted application '{app_identifier}' is not installed on this system",
                retryable=False,
                remediation_hint="Install the application or verify it is on PATH.",
            )
        return "exe", candidates[0], True, None

    # Non-alias local binary on PATH stays gated by is_allowlisted=False unless discovered cleanly
    if stem in _SHELL_INTERPRETER_STEMS:
        found_interp = shutil.which(ident_clean)
        if found_interp:
            return "exe", found_interp, False, None
        raise WindowsToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            f"Application '{app_identifier}' was not found on PATH or allowlist",
            retryable=False,
            remediation_hint="Provide an installed application name or safe website.",
        )

    if require_on_disk or installed_app_finder is not None:
        discovered = app_finder(ident_clean, stem)
        if discovered is not None:
            return discovered[0], discovered[1], True, None

    found = shutil.which(ident_clean)
    if found and _is_safe_exe_stem(found):
        return "exe", found, False, None

    fallback_url = _resolve_web_fallback_url(ident_clean, stem)
    allow_web_probe = require_on_disk or browser_finder is not None
    browser = find_browser() if (fallback_url and allow_web_probe) else None
    if fallback_url and browser:
        return "web", browser, True, fallback_url

    raise WindowsToolError(
        ToolErrorCode.TARGET_NOT_FOUND,
        f"Application '{app_identifier}' was not found on PATH or allowlist",
        retryable=False,
        remediation_hint=(
            "Provide an installed application name, or install Brave for web fallback."
        ),
    )


def scan_deep_uia_nodes(
    max_depth: int = 12,
    max_nodes: int = 450,
    role_filter: str | None = None,
    *,
    include_extra_text: bool = False,
    node_cache_out: dict[str, tuple[UiNodeSnapshot, tuple[int, ...]]] | None = None,
) -> list[UiNodeSnapshot]:
    """Walk the foreground UIA tree in BFS order, returning bounded node snapshots."""
    if sys.platform != "win32":
        return []
    ensure_process_dpi_aware()
    with com_thread_scope():
        import uiautomation as auto

        root = auto.GetForegroundControl()
        if root is None:
            return []

        results: list[UiNodeSnapshot] = []
        if node_cache_out is not None:
            node_cache_out.clear()
        queue: list[tuple[object, int]] = [(root, 0)]
        filter_norm = role_filter.strip().lower() if role_filter else None

        while queue and len(results) < max_nodes:
            ctrl, depth = queue.pop(0)
            role = str(getattr(ctrl, "ControlTypeName", "Control") or "Control")
            name = str(getattr(ctrl, "Name", "") or "")
            if include_extra_text and not name.strip():
                help_txt = str(getattr(ctrl, "HelpText", "") or "").strip()
                auto_id = str(getattr(ctrl, "AutomationId", "") or "").strip()
                name = help_txt or auto_id
            is_password = bool(getattr(ctrl, "IsPassword", False))
            enabled = bool(getattr(ctrl, "IsEnabled", True))
            rect = getattr(ctrl, "BoundingRectangle", None)
            if rect is not None:
                bounds = [
                    int(getattr(rect, "left", 0)),
                    int(getattr(rect, "top", 0)),
                    int(getattr(rect, "right", 0)),
                    int(getattr(rect, "bottom", 0)),
                ]
            else:
                bounds = [0, 0, 0, 0]

            rt_id: tuple[int, ...] = ()
            if node_cache_out is not None:
                get_rt = getattr(ctrl, "GetRuntimeId", None)
                if callable(get_rt):
                    try:
                        raw_rt = get_rt()
                        if raw_rt:
                            rt_id = tuple(int(v) for v in raw_rt)
                    except Exception:
                        rt_id = ()

            if not filter_norm or filter_norm in role.lower():
                node_id = f"uia_{len(results)}"
                snap = UiNodeSnapshot(
                    node_id=node_id,
                    role=role,
                    label=name,
                    enabled=enabled,
                    bounds=bounds,
                    is_password=is_password,
                )
                results.append(snap)
                if node_cache_out is not None:
                    node_cache_out[node_id] = (snap, rt_id)

            if depth < max_depth:
                get_children = getattr(ctrl, "GetChildren", None)
                if callable(get_children):
                    try:
                        for child in get_children():
                            queue.append((child, depth + 1))
                    except Exception as exc:
                        if depth == 0 and _is_uipi_access_denied(exc):
                            raise WindowsToolError(
                                ToolErrorCode.PERMISSION_REQUIRED,
                                "UI Automation inspection blocked by Windows UIPI",
                                remediation_hint="Target window runs with elevated privileges.",
                            ) from exc
                        _LOGGER.debug("uia_get_children_failed", error=str(exc))

        del queue
        del root
        return results


class WindowsUiaController:
    """Implements app.launch, app.focus, ui.inspect, and ui.click over Windows Win32/UIA."""

    def __init__(
        self,
        *,
        privacy_filter: PrivacyFilter | None = None,
        foreground_provider: ForegroundProvider | None = None,
        spawn_process: ProcessSpawner | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        uia_walker: UiaWalker | None = None,
        node_resolver: NodeResolver | None = None,
        node_clicker: NodeClicker | None = None,
        coord_clicker: CoordClicker | None = None,
        installed_app_finder: InstalledAppFinder | None = None,
        browser_finder: BrowserFinder | None = None,
        browser_tab_actor: BrowserTabActor | None = None,
        ocr_click_fallback: OcrClickFallback | None = None,
    ) -> None:
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_provider = foreground_provider or get_foreground_window_metadata
        self._spawn_process = spawn_process or _default_spawn_process
        self._window_lister = window_lister or _default_window_lister
        self._window_actor = window_actor or _default_window_actor
        self._uia_walker = uia_walker or self._default_uia_walk
        self._has_custom_clicker_only = node_resolver is None and node_clicker is not None
        self._node_resolver = node_resolver or self._default_node_resolve
        self._node_clicker = node_clicker or self._default_node_click
        self._coord_clicker = coord_clicker or self._default_coord_click
        self._installed_app_finder = installed_app_finder
        self._browser_finder = browser_finder
        self._browser_tab_actor = browser_tab_actor or _default_browser_tab_actor
        self._ocr_click_fallback = ocr_click_fallback
        self._node_cache: dict[str, tuple[UiNodeSnapshot, tuple[int, ...]]] = {}
        self._custom_allowlist_stems: frozenset[str] = frozenset()

    def set_custom_allowlist(self, app_stems: list[str] | tuple[str, ...]) -> None:
        """Update spoke-level custom Tier-1 app stems synced from Hub settings."""
        self._custom_allowlist_stems = frozenset(
            _normalize_stem(s) for s in app_stems if str(s).strip()
        )

    def set_ocr_click_fallback(self, callback: OcrClickFallback | None) -> None:
        """Attach an optional Screen OCR click fallback for unresolved label queries."""
        self._ocr_click_fallback = callback

    def _default_uia_walk(
        self, max_depth: int, max_nodes: int, role_filter: str | None
    ) -> list[UiNodeSnapshot]:
        return scan_deep_uia_nodes(
            max_depth,
            max_nodes,
            role_filter,
            node_cache_out=self._node_cache,
        )

    @staticmethod
    def _extract_ctrl_searchable_texts(ctrl: object) -> list[str]:
        texts: list[str] = []
        name = str(getattr(ctrl, "Name", "") or "").strip()
        if name:
            texts.append(name)
        help_txt = str(getattr(ctrl, "HelpText", "") or "").strip()
        if help_txt and help_txt not in texts:
            texts.append(help_txt)
        get_val = getattr(ctrl, "GetValuePattern", None)
        if callable(get_val):
            with suppress(Exception):
                pat = get_val()
                val = str(getattr(pat, "Value", "") or "").strip()
                if val and len(val) <= 120 and val not in texts:
                    texts.append(val)
        return texts

    @classmethod
    def _find_uia_target_by_label(
        cls, root: object, label_query: str
    ) -> tuple[object | None, str | None]:
        query_norm = label_query.strip().lower()
        if not query_norm:
            return None, None
        queue: list[tuple[object, int]] = [(root, 0)]
        best_score = 99
        best_ctrl: object | None = None
        best_name: str | None = None
        visited = 0
        clickable_roles = {"button", "menuitem", "hyperlink", "tabitem", "listitem", "checkbox"}
        while queue and visited < 500:
            ctrl, depth = queue.pop(0)
            visited += 1
            role_norm = str(getattr(ctrl, "ControlTypeName", "") or "").strip().lower()
            is_clickable = any(r in role_norm for r in clickable_roles)
            for candidate_text in cls._extract_ctrl_searchable_texts(ctrl):
                low = candidate_text.lower()
                score: int | None = None
                if low == query_norm:
                    score = 0 if is_clickable else 1
                elif low.startswith(query_norm):
                    score = 2 if is_clickable else 3
                elif query_norm in low:
                    score = 4 if is_clickable else 5
                if score is not None and score < best_score:
                    best_score = score
                    best_ctrl = ctrl
                    best_name = candidate_text
                    if best_score == 0:
                        return best_ctrl, best_name
            if depth < 14:
                get_children = getattr(ctrl, "GetChildren", None)
                if callable(get_children):
                    try:
                        for child in get_children():
                            queue.append((child, depth + 1))
                    except Exception as exc:
                        _LOGGER.debug("uia_search_children_failed", error=str(exc))
        return best_ctrl, best_name

    def _default_node_resolve(
        self, node_id: str | None, label_query: str | None
    ) -> tuple[bool, str | None]:
        if node_id and node_id in self._node_cache:
            return True, self._node_cache[node_id][0].label
        if self._uia_walker is not self._default_uia_walk:
            nodes = self._uia_walker(6, 150, None)
            if node_id:
                for snap in nodes:
                    if snap.node_id == node_id:
                        return True, snap.label
            if label_query:
                query_norm = label_query.strip().lower()
                for snap in nodes:
                    if query_norm in snap.label.lower() and snap.label.strip():
                        return True, snap.label
            return False, None
        if sys.platform != "win32":
            return False, None
        if not label_query:
            return False, None
        with com_thread_scope():
            import uiautomation as auto

            root = auto.GetForegroundControl()
            if root is None:
                return False, None
            target_ctrl, resolved_label = self._find_uia_target_by_label(root, label_query)
            return (target_ctrl is not None), resolved_label

    @staticmethod
    def _find_uia_target_by_snapshot(
        root: object, snap: UiNodeSnapshot, runtime_id: tuple[int, ...]
    ) -> object | None:
        queue: list[tuple[object, int]] = [(root, 0)]
        while queue:
            ctrl, depth = queue.pop(0)
            if runtime_id:
                get_rt = getattr(ctrl, "GetRuntimeId", None)
                if callable(get_rt):
                    with suppress(Exception):
                        raw_rt = get_rt()
                        if raw_rt and tuple(int(v) for v in raw_rt) == runtime_id:
                            return ctrl
            name = str(getattr(ctrl, "Name", "") or "")
            role = str(getattr(ctrl, "ControlTypeName", "Control") or "Control")
            rect = getattr(ctrl, "BoundingRectangle", None)
            bounds = (
                [
                    int(getattr(rect, "left", 0)),
                    int(getattr(rect, "top", 0)),
                    int(getattr(rect, "right", 0)),
                    int(getattr(rect, "bottom", 0)),
                ]
                if rect is not None
                else [0, 0, 0, 0]
            )
            if name == snap.label and role == snap.role and bounds == snap.bounds:
                return ctrl
            if depth < 6:
                get_children = getattr(ctrl, "GetChildren", None)
                if callable(get_children):
                    with suppress(Exception):
                        for child in get_children():
                            queue.append((child, depth + 1))
        return None

    def _default_node_click(
        self, node_id: str | None, label_query: str | None, click_type: str
    ) -> tuple[bool, str | None]:
        if sys.platform != "win32":
            return False, None
        with com_thread_scope():
            import uiautomation as auto

            target_ctrl: object | None = None
            resolved_label: str | None = None
            root = auto.GetForegroundControl()

            if node_id and node_id in self._node_cache and root is not None:
                snap, rt_id = self._node_cache[node_id]
                target_ctrl = self._find_uia_target_by_snapshot(root, snap, rt_id)
                resolved_label = snap.label
            elif label_query and root is not None:
                target_ctrl, resolved_label = self._find_uia_target_by_label(root, label_query)

            if target_ctrl is None:
                return False, None

            try:
                if click_type == ClickType.DOUBLE.value:
                    double_click = getattr(target_ctrl, "DoubleClick", None)
                    if callable(double_click):
                        double_click()
                        return True, resolved_label
                elif click_type == ClickType.RIGHT.value:
                    right_click = getattr(target_ctrl, "RightClick", None)
                    if callable(right_click):
                        right_click()
                        return True, resolved_label
                else:
                    get_invoke = getattr(target_ctrl, "GetInvokePattern", None)
                    if callable(get_invoke):
                        try:
                            pattern = get_invoke()
                            if pattern is not None:
                                pattern.Invoke()
                                return True, resolved_label
                        except Exception as exc:
                            if _is_uipi_access_denied(exc):
                                raise WindowsToolError(
                                    ToolErrorCode.PERMISSION_REQUIRED,
                                    "UI click blocked by Windows UIPI Access Denied",
                                    remediation_hint="Target window runs with elevated privileges.",
                                ) from exc
                            _LOGGER.debug("uia_invoke_fallback_to_click", error=str(exc))
                    click_fn = getattr(target_ctrl, "Click", None)
                    if callable(click_fn):
                        click_fn()
                        return True, resolved_label
            except WindowsToolError:
                raise
            except Exception as exc:
                if _is_uipi_access_denied(exc):
                    raise WindowsToolError(
                        ToolErrorCode.PERMISSION_REQUIRED,
                        "UI click blocked by Windows UIPI Access Denied",
                        remediation_hint="Target window runs with elevated privileges.",
                    ) from exc
                raise
            finally:
                del target_ctrl
                del root
            return False, resolved_label

    def _inspect_coord_target(self, x: int, y: int) -> tuple[str | None, str | None, str | None]:
        if sys.platform != "win32":
            return None, None, None
        proc_name: str | None = None
        win_title: str | None = None
        ctrl_label: str | None = None
        with suppress(Exception):
            import win32gui
            import win32process

            hwnd = int(win32gui.WindowFromPoint((x, y)))
            if hwnd:
                win_title = str(win32gui.GetWindowText(hwnd) or "")
                _, pid = win32process.GetWindowThreadProcessId(hwnd)
                if pid > 0:
                    try:
                        proc_name = str(psutil.Process(pid).name())
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        proc_name = None
        with suppress(Exception), com_thread_scope():
            import uiautomation as auto

            ctrl = auto.ControlFromPoint(x, y)
            if ctrl is not None:
                ctrl_label = str(getattr(ctrl, "Name", "") or "").strip() or None
            del ctrl
        return proc_name, win_title, ctrl_label

    def _default_coord_click(self, x: int, y: int, click_type: str) -> bool:
        return click_screen_coordinates_win32(x, y, click_type)

    async def app_launch(self, params: AppLaunchInput) -> AppLaunchOutput:
        """Safely launch an installed Windows app, or open a missing app on the web in Brave."""
        ident = params.app_identifier.strip()
        if (
            "\x00" in ident
            or ".." in ident
            or ident.startswith(("\\\\", "//"))
            or _SHELL_METACHAR_RE.search(ident)
            or _UNSAFE_LAUNCH_SCHEME_RE.search(ident)
            or _SSRF_HOST_RE.search(ident)
            or _SCRIPT_EXT_RE.search(ident)
        ):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Unsafe application identifier path, URI, or shell metacharacters rejected",
            )
        canonical_ident = canonicalize_app_alias(ident)
        stem = _normalize_stem(canonical_ident)
        if stem in _BLOCKED_LAUNCH_STEMS:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 elevated or credential application: {ident!r}",
            )
        for arg in params.launch_args:
            arg_err = validate_launch_arg_safety(arg, exec_stem=stem)
            if arg_err is not None or _DANGEROUS_ARG_RE.search(arg):
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    arg_err or "Blocked Tier-3 dangerous launch argument or shell metacharacters",
                )

        launch_kind, target, is_allowlisted, brave_fallback_url = _resolve_executable(
            canonical_ident,
            require_on_disk=(self._spawn_process is _default_spawn_process),
            installed_app_finder=self._installed_app_finder,
            browser_finder=self._browser_finder,
        )
        if not is_allowlisted and stem in self._custom_allowlist_stems:
            is_allowlisted = True
        if not is_allowlisted and not brave_fallback_url and not params.confirmation_nonce:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Launching non-allowlisted app '{ident}' requires Tier-2 voice confirmation",
                retryable=True,
                remediation_hint="Confirm launch via voice within 15 seconds.",
            )

        if launch_kind == "web" and brave_fallback_url:
            _LOGGER.info(
                "app_launch.web_fallback",
                app=ident,
                url=brave_fallback_url,
                browser=target,
            )
            spawn_exe = target
            spawn_args = [brave_fallback_url]
            focus_needle = Path(target).stem.lower()
        elif launch_kind == "aumid":
            spawn_exe = "explorer.exe"
            spawn_args = [f"shell:AppsFolder\\{target}"]
            focus_needle = stem
        elif launch_kind == "uri":
            spawn_exe = "explorer.exe"
            spawn_args = [target]
            focus_needle = "camera" if target.startswith("microsoft.windows.camera:") else stem
        else:
            spawn_exe = target
            spawn_args = list(params.launch_args)
            focus_needle = stem

        pid, window_title = await self._spawn_process(spawn_exe, spawn_args)
        if params.focus_after_launch and pid > 0:
            max_polls = 12 if self._window_lister is _default_window_lister else 1
            for _ in range(max_polls):
                windows = await asyncio.to_thread(self._window_lister)
                candidate_wins = [w for w in windows if not _is_non_app_shell_window(w)]
                matched_win: WindowSnapshot | None = None
                # 1. Prefer windows whose title explicitly matches app name / canonical alias
                for win in candidate_wins:
                    win_low = win.title.lower()
                    if ident.lower() in win_low or canonical_ident.lower() in win_low:
                        matched_win = win
                        break
                # 2. Fall back to process-name / focus_needle match (skipping shell windows)
                if matched_win is None:
                    for win in candidate_wins:
                        if (
                            focus_needle in win.process_name.lower()
                            or focus_needle in win.title.lower()
                        ):
                            matched_win = win
                            break
                if matched_win is not None:
                    await self._invoke_window_actor(matched_win.hwnd, AppFocusAction.FOCUS.value)
                    window_title = matched_win.title
                    break
                if max_polls == 1:
                    break
                await asyncio.sleep(0.05)

        if launch_kind == "web" and brave_fallback_url:
            browser_label = "Brave" if "brave" in Path(target).stem.lower() else Path(target).stem
            window_title = f"{ident} (web in {browser_label})"
        elif stem == "explorer" and (
            not window_title or window_title.strip().lower() in {"explorer", "program manager"}
        ):
            window_title = "File Explorer"
        elif launch_kind == "aumid" and (
            not window_title or window_title.strip().lower() == "explorer"
        ):
            window_title = ident

        return AppLaunchOutput(
            launched=True,
            app_identifier=params.app_identifier,
            pid_or_package=pid,
            window_title=window_title,
        )

    async def _invoke_window_actor(self, hwnd: int, action: str) -> bool:
        """Run window actor in thread and map UIPI denials to PERMISSION_REQUIRED."""
        try:
            return bool(await asyncio.to_thread(self._window_actor, hwnd, action))
        except OSError as exc:
            if _is_uipi_access_denied(exc):
                raise WindowsToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    f"Windows UIPI blocked '{action}' on elevated window HWND {hwnd}: {exc}",
                    retryable=False,
                    remediation_hint=(
                        "Window runs with higher UIPI privileges; interact manually."
                    ),
                ) from exc
            raise

    async def app_focus(self, params: AppFocusInput) -> AppFocusOutput:
        """Focus, minimize, maximize, or close an app window or specific browser tab."""
        query = params.target_query.strip()
        if params.action == AppFocusAction.CLOSE and _PROTECTED_SECURITY_PROCESSES_RE.search(query):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 termination of protected security/voice service: {query!r}",
            )

        windows = await asyncio.to_thread(self._window_lister)
        is_browser_win_query, is_explicit_tab, browser_hint, tab_needle = _parse_browser_tab_query(
            query
        )
        browser_windows = [
            w for w in windows if _normalize_stem(w.process_name) in _BROWSER_PROCESS_STEMS
        ]
        non_browser_windows = [
            w for w in windows if _normalize_stem(w.process_name) not in _BROWSER_PROCESS_STEMS
        ]

        matched_win: WindowSnapshot | None = None
        # Non-browser-window queries matching CLOSE/FOCUS handle standalone desktop apps first,
        # then fall back to individual browser tabs (never closing the entire browser window).
        if (
            params.action in {AppFocusAction.CLOSE, AppFocusAction.FOCUS}
            and (is_explicit_tab or not is_browser_win_query)
        ):
            if not is_explicit_tab:
                for win in non_browser_windows:
                    if _matches_app_window(win, query):
                        matched_win = win
                        break

            if matched_win is None and browser_windows:
                ordered_browsers = sorted(
                    browser_windows,
                    key=lambda w: (
                        0 if (browser_hint and browser_hint in w.process_name.lower()) else 1
                    ),
                )
                for bwin in ordered_browsers:
                    tab_title = await asyncio.to_thread(
                        self._browser_tab_actor, bwin, tab_needle, params.action.value
                    )
                    if tab_title:
                        return AppFocusOutput(
                            applied=True,
                            action=params.action.value,
                            matched_window_title=f"Tab: {tab_title}",
                            matched_process=bwin.process_name,
                        )
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"No visible window or browser tab matched '{params.target_query}'",
                    retryable=False,
                )
        else:
            for win in windows:
                if _matches_app_window(win, query):
                    matched_win = win
                    break

        if matched_win is None:
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"No visible window matched '{params.target_query}'",
                retryable=False,
            )

        matched = matched_win
        proc_stem = _normalize_stem(matched.process_name)
        if params.action == AppFocusAction.CLOSE:
            if _PROTECTED_SECURITY_PROCESSES_RE.search(matched.process_name):
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    f"Blocked Tier-3 close on protected process '{matched.process_name}'",
                )
            if proc_stem in _UNSAVED_STATE_PROCESS_STEMS and not params.confirmation_nonce:
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_2_REQUIRED,
                    f"Closing '{matched.title}' may discard unsaved work; confirm first",
                    retryable=True,
                )

        applied = await self._invoke_window_actor(matched.hwnd, params.action.value)
        return AppFocusOutput(
            applied=bool(applied),
            action=params.action.value,
            matched_window_title=matched.title,
            matched_process=matched.process_name,
        )

    async def ui_inspect(self, params: UiInspectInput) -> UiInspectOutput:
        """Inspect active window UIA tree after fail-closed PrivacyFilter check."""
        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                privacy.reason,
                retryable=False,
                remediation_hint="Switch away from sensitive windows before inspecting UI.",
            )

        raw_nodes = await asyncio.to_thread(
            self._uia_walker, params.max_depth, params.max_nodes, params.role_filter
        )
        elements: list[UiElementNode] = []
        for snap in raw_nodes[: params.max_nodes]:
            masked_label = (
                "[REDACTED_PASSWORD]"
                if snap.is_password
                else self._privacy_filter.mask_ui_label(snap.role, snap.label)
            )
            quarantined_label = quarantine_untrusted_text("ui:node", masked_label)
            elements.append(
                UiElementNode(
                    node_id=snap.node_id,
                    role=snap.role,
                    label=quarantined_label,
                    enabled=snap.enabled,
                    bounds=snap.bounds,
                )
            )

        return UiInspectOutput(
            window_title=window_title or "",
            process_name=proc_name or "",
            elements=elements,
        )

    @staticmethod
    def _assert_ui_click_allowed(label: str, confirmation_nonce: str | None) -> None:
        if label and _TIER_3_UI_CLICK_RE.search(label):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Blocked Tier-3 financial transfer, crypto signing, or UAC click target",
            )
        if label and _TIER_2_UI_CLICK_RE.search(label) and not confirmation_nonce:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Clicking sensitive UI action '{label}' requires voice confirmation",
                retryable=True,
            )

    async def ui_click(self, params: UiClickInput) -> UiClickOutput:
        """Invoke UIA node or fallback coordinates with Tier-2/Tier-3 safeguards."""
        if params.node_id is None and params.label_query is None and params.coordinates is None:
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Provide at least one of nodeId, labelQuery, or coordinates",
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        if not (proc_name and proc_name.strip()) and not (window_title and window_title.strip()):
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Foreground window identity unavailable; fail-closed privacy block applied",
            )
        priv = self._privacy_filter.check_partial_metadata(proc_name, window_title)
        if not priv.allowed:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 ui.click inside sensitive window: {priv.reason}",
            )

        if params.label_query:
            self._assert_ui_click_allowed(params.label_query, params.confirmation_nonce)
        if params.node_id and params.node_id in self._node_cache:
            self._assert_ui_click_allowed(
                self._node_cache[params.node_id][0].label, params.confirmation_nonce
            )

        if params.node_id is not None or params.label_query is not None:
            resolved_found = True
            pre_resolved_label: str | None = None
            if not self._has_custom_clicker_only or self._uia_walker is not self._default_uia_walk:
                resolved_found, pre_resolved_label = await asyncio.to_thread(
                    self._node_resolver,
                    params.node_id,
                    params.label_query,
                )
                if resolved_found and pre_resolved_label:
                    self._assert_ui_click_allowed(
                        pre_resolved_label, params.confirmation_nonce
                    )

            if resolved_found:
                clicked, resolved = await asyncio.to_thread(
                    self._node_clicker,
                    params.node_id,
                    params.label_query,
                    params.click_type.value,
                )
                if clicked:
                    effective_label = resolved or pre_resolved_label
                    if effective_label:
                        self._assert_ui_click_allowed(
                            effective_label, params.confirmation_nonce
                        )
                    return UiClickOutput(
                        clicked=True,
                        resolved_label=effective_label,
                        method_used=UiClickMethod.ACCESSIBILITY_NODE,
                    )
            if (
                params.label_query is not None
                and params.node_id is None
                and self._ocr_click_fallback is not None
            ):
                ocr_clicked, ocr_label = await self._ocr_click_fallback(
                    params.label_query,
                    params.click_type.value,
                    params.confirmation_nonce,
                )
                if ocr_clicked:
                    return UiClickOutput(
                        clicked=True,
                        resolved_label=ocr_label or params.label_query,
                        method_used=UiClickMethod.COORDINATE_FALLBACK,
                    )
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                "Target accessibility element could not be resolved",
            )

        if params.coordinates is not None:
            x, y = params.coordinates[0], params.coordinates[1]
            inspected_label: str | None = None
            if self._coord_clicker is self._default_coord_click:
                pt_proc, pt_title, pt_label = await asyncio.to_thread(
                    self._inspect_coord_target, x, y
                )
                if pt_proc or pt_title:
                    pt_priv = self._privacy_filter.check_partial_metadata(pt_proc, pt_title)
                    if not pt_priv.allowed:
                        raise WindowsToolError(
                            ToolErrorCode.POLICY_TIER_3_BLOCKED,
                            (
                                "Blocked coordinate ui.click inside sensitive window: "
                                f"{pt_priv.reason}"
                            ),
                        )
                if pt_label:
                    self._assert_ui_click_allowed(pt_label, params.confirmation_nonce)
                inspected_label = pt_label
            clicked = await asyncio.to_thread(
                self._coord_clicker, x, y, params.click_type.value
            )
            if not clicked:
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Coordinate click failed at ({x}, {y})",
                )
            return UiClickOutput(
                clicked=True,
                resolved_label=inspected_label or params.label_query,
                method_used=UiClickMethod.COORDINATE_FALLBACK,
            )

        raise WindowsToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            "Target accessibility element could not be resolved",
        )
