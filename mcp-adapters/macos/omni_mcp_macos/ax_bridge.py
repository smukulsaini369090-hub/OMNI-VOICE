"""macOS native Accessibility (AXUIElement) & AppleScript bridge for OMNI-VOICE."""

from __future__ import annotations

import asyncio
import re
import shutil
import sys
import urllib.parse
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import structlog
from security_policy import (
    TIER_2_UI_CLICK_RE,
    TIER_3_UI_CLICK_RE,
    PrivacyFilter,
    check_dictation_target_safety,
    check_scroll_target_safety,
    check_shortcut_target_safety,
    quarantine_untrusted_text,
    sanitize_dictation_text,
    sanitize_plain_text,
    validate_launch_arg_safety,
    validate_youtube_url,
)
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    AppFocusAction,
    AppFocusInput,
    AppFocusOutput,
    AppLaunchInput,
    AppLaunchOutput,
    BrowserControlAction,
    BrowserControlInput,
    BrowserControlOutput,
    BrowserTarget,
    ClickType,
    InputDictateInput,
    InputDictateOutput,
    InputScrollInput,
    InputScrollOutput,
    InputShortcutInput,
    InputShortcutOutput,
    ScreenFindTextInput,
    ScreenFindTextOutput,
    ScreenTextMatch,
    ScreenTextSource,
    ScrollDirection,
    ShortcutAction,
    TabSwitchDirection,
    UiClickInput,
    UiClickMethod,
    UiClickOutput,
    UiElementNode,
    UiInspectInput,
    UiInspectOutput,
    UiSearchInput,
    UiSearchMode,
    UiSearchOutput,
    canonicalize_app_alias,
)

_LOGGER = structlog.get_logger(__name__)

_MASKED_UI_VALUE = "[REDACTED_PASSWORD]"
_SHELL_METACHAR_RE = re.compile(r"(?:[;&|`$><\r\n\x00]|\$\()")
_DANGEROUS_ARG_RE = re.compile(
    r"(?i)(?:(?:^|\s)[-/](?:c|m|command|file|enc(?:odedcommand)?)\b"
    r"|(?:^|\s)/[ck]\b"
    r"|\b(?:invoke-expression|iex|sekurlsa|mimikatz|eval|exec)\b)"
)
_BROWSER_DANGEROUS_QUERY_RE = re.compile(
    r"(?i)(?:^\s*(?:file|javascript|data|vbscript|smb|ftp|ms-msdt|search-ms|hcp):|"
    r"(?:chrome|brave|edge|msedge|vivaldi|opera|about)://(?:settings/passwords|"
    r"password-manager|flags|config|logins|extensions)|"
    r"(?:^|\s)--(?:disable-web-security|user-data-dir|proxy-server|remote-debugging-port|"
    r"load-extension|ignore-certificate-errors)\b|"
    r"\b(?:127\.0\.0\.1|169\.254\.169\.254|localhost|0\.0\.0\.0)\b)"
)
_MACOS_BROWSER_STEM_MAP: dict[BrowserTarget, frozenset[str]] = {
    BrowserTarget.BRAVE: frozenset({"brave", "brave browser"}),
    BrowserTarget.CHROME: frozenset({"chrome", "google chrome", "chromium"}),
    BrowserTarget.MSEDGE: frozenset({"msedge", "microsoft edge", "edge"}),
    BrowserTarget.FIREFOX: frozenset({"firefox"}),
}
_MACOS_ALL_BROWSER_STEMS: frozenset[str] = frozenset().union(*_MACOS_BROWSER_STEM_MAP.values())
_MACOS_DIGIT_VKEYS: dict[int, int] = {
    1: 0x12,
    2: 0x13,
    3: 0x14,
    4: 0x15,
    5: 0x17,
    6: 0x16,
    7: 0x1A,
    8: 0x1C,
    9: 0x19,
}
_BLOCKED_LAUNCH_STEMS: frozenset[str] = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "pkexec",
        "runas",
        "gsudo",
        "csrutil",
        "nvram",
        "efibootmgr",
        "regedit",
        "reg",
        "bcdedit",
        "bootcfg",
        "vaultcmd",
        "credentialmanager",
        "lsass",
        "consent",
        "credentialuibroker",
        "mimikatz",
        "sekurlsa",
        "procdump",
        "seahorse",
        "keychain access",
        "security",
    }
)
_PROTECTED_SECURITY_PROCESSES_RE = re.compile(
    r"(?i)\b(?:defender|xprotect|gatekeeper|keychain|securityagent|loginwindow|"
    r"voiceforegroundservice|omni[-_]?voice|coreaudiod|crowdstrike|sentinelone)\b"
)
_UNSAVED_STATE_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "code",
        "visual studio code",
        "textedit",
        "pages",
        "numbers",
        "keynote",
        "safari",
        "brave",
        "brave browser",
        "google chrome",
        "chrome",
        "firefox",
        "xcode",
        "pycharm",
        "notes",
    }
)
_TIER_3_UI_CLICK_RE = re.compile(
    r"(?i)\b(?:upi\s+transfer|confirm\s+upi|send\s+money|wire\s+transfer|bank\s+transfer|"
    r"crypto\s+sign|sign\s+transaction|confirm\s+transfer|approve\s+uac|"
    r"user\s+account\s+control|run\s+as\s+administrator|unlock\s+keychain)\b"
)
_TIER_2_UI_CLICK_RE = re.compile(
    r"(?i)(?:\b(?:send|submit|pay|buy|checkout|delete|transfer|confirm|reply|post|uninstall|"
    r"overwrite)\b|save[-\s]?overwrite)"
)

ALLOWED_APP_ALIASES: dict[str, tuple[str, ...]] = {
    "safari": ("Safari",),
    "notes": ("Notes",),
    "calculator": ("Calculator",),
    "calc": ("Calculator",),
    "terminal": ("Terminal",),
    "iterm": ("iTerm",),
    "vscode": ("Visual Studio Code", "code"),
    "code": ("Visual Studio Code", "code"),
    "chrome": ("Google Chrome",),
    "brave": ("Brave Browser",),
    "msedge": ("Microsoft Edge",),
    "edge": ("Microsoft Edge",),
    "firefox": ("Firefox",),
    "spotify": ("Spotify",),
    "slack": ("Slack",),
    "music": ("Music",),
    "finder": ("Finder",),
    "preview": ("Preview",),
    "textedit": ("TextEdit",),
    "camera": ("Photo Booth", "FaceTime"),
    "photobooth": ("Photo Booth",),
    "webcam": ("Photo Booth",),
    "settings": ("System Settings",),
    "system settings": ("System Settings",),
}


class MacosToolError(RuntimeError):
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


@dataclass(frozen=True)
class MacosWindowSnapshot:
    """Metadata describing an active top-level macOS window."""

    window_id: int
    pid: int
    title: str
    process_name: str
    bounds: tuple[int, int, int, int]


@dataclass(frozen=True)
class MacosUiNodeSnapshot:
    """Raw AXUIElement node snapshot prior to password masking and quarantine."""

    node_id: str
    role: str
    label: str
    enabled: bool
    bounds: list[int]
    is_password: bool = False


PermissionProbe = Callable[[], tuple[bool, str | None]]
ForegroundProvider = Callable[[], tuple[str | None, str | None]]
ForegroundBboxProvider = Callable[
    [], tuple[str | None, str | None, tuple[int, int, int, int] | None]
]
AppLauncher = Callable[[str, list[str]], Awaitable[tuple[int, str | None]]]
WindowLister = Callable[[], list[MacosWindowSnapshot]]
WindowActor = Callable[[int, int, str], bool]
AxWalker = Callable[[int, int, str | None], list[MacosUiNodeSnapshot]]
NodeResolver = Callable[[str | None, str | None], tuple[str | None, str | None]]
NodeClicker = Callable[[str | None, str | None, str], tuple[bool, str | None]]
CoordClicker = Callable[[int, int, str], bool]
TabCloser = Callable[[MacosWindowSnapshot, str], tuple[bool, str | None]]


def _normalize_stem(identifier: str) -> str:
    cleaned = identifier.strip().lower().strip("\"'")
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if base.endswith(".app"):
        return base[:-4]
    if base.endswith(".exe"):
        return base[:-4]
    return base


def _load_darwin_module(module_name: str) -> Any | None:
    if sys.platform != "darwin":
        return None
    try:
        if module_name == "AppKit":
            import AppKit

            return AppKit
        if module_name == "ApplicationServices":
            import ApplicationServices

            return ApplicationServices
        if module_name == "Quartz":
            import Quartz

            return Quartz
    except ImportError as exc:
        _LOGGER.debug("darwin_framework_import_unavailable", module=module_name, error=str(exc))
        return None
    return None


async def run_osascript(
    script: str, *argv: str, timeout_s: float = 3.0
) -> tuple[int, str, str]:
    """Execute static AppleScript with explicit argv parameters without shell invocation."""
    if sys.platform != "darwin":
        raise MacosToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "osascript execution is only supported on macOS (darwin)",
        )
    osascript_bin = shutil.which("osascript") or "/usr/bin/osascript"
    proc = await asyncio.create_subprocess_exec(
        osascript_bin,
        "-e",
        script,
        *argv,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise MacosToolError(
            ToolErrorCode.TIMEOUT,
            "osascript command timed out",
            retryable=True,
        ) from exc
    return (
        int(proc.returncode or 0),
        stdout_b.decode("utf-8", errors="replace").strip(),
        stderr_b.decode("utf-8", errors="replace").strip(),
    )


def probe_accessibility_permission() -> tuple[bool, str | None]:
    """Probe macOS TCC Accessibility consent without hanging or raising."""
    if sys.platform != "darwin":
        return False, "macOS Accessibility requires a darwin host."
    app_services = _load_darwin_module("ApplicationServices")
    if app_services is None:
        return (
            False,
            "Install pyobjc-framework-ApplicationServices to inspect macOS AXUIElement trees.",
        )
    try:
        trusted = bool(app_services.AXIsProcessTrusted())
    except Exception as exc:
        return False, f"Accessibility consent check failed: {exc}"
    if not trusted:
        return (
            False,
            "Enable Accessibility access in System Settings -> Privacy & Security -> "
            "Accessibility.",
        )
    return True, None


def get_foreground_window_bbox() -> tuple[str | None, str | None, tuple[int, int, int, int] | None]:
    """Query active macOS frontmost application name, window title, and bounds."""
    if sys.platform != "darwin":
        return None, None, None
    appkit = _load_darwin_module("AppKit")
    quartz = _load_darwin_module("Quartz")
    if appkit is None or quartz is None:
        return None, None, None
    try:
        ws = appkit.NSWorkspace.sharedWorkspace()
        front_app = ws.frontmostApplication()
        if front_app is None:
            return None, None, None
        proc_name = str(front_app.localizedName() or "") or None
        front_pid = int(front_app.processIdentifier())

        opts = quartz.kCGWindowListOptionOnScreenOnly | quartz.kCGWindowListExcludeDesktopElements
        win_list = quartz.CGWindowListCopyWindowInfo(opts, quartz.kCGNullWindowID) or []
        for win in win_list:
            if int(win.get("kCGWindowOwnerPID", -1)) != front_pid:
                continue
            if int(win.get("kCGWindowLayer", 0)) != 0:
                continue
            title = str(win.get("kCGWindowName", "") or "").strip() or proc_name
            bounds = win.get("kCGWindowBounds", {}) or {}
            x = int(bounds.get("X", 0))
            y = int(bounds.get("Y", 0))
            w = int(bounds.get("Width", 0))
            h = int(bounds.get("Height", 0))
            return proc_name, title, (x, y, x + w, y + h)
        return proc_name, proc_name, None
    except Exception as exc:
        _LOGGER.debug("macos_foreground_query_failed", error=str(exc))
        return None, None, None


def get_foreground_window_metadata() -> tuple[str | None, str | None]:
    """Query active macOS frontmost process name and window title."""
    proc_name, title, _ = get_foreground_window_bbox()
    return proc_name, title


def _default_window_lister() -> list[MacosWindowSnapshot]:
    if sys.platform != "darwin":
        return []
    quartz = _load_darwin_module("Quartz")
    if quartz is None:
        return []
    opts = quartz.kCGWindowListOptionOnScreenOnly | quartz.kCGWindowListExcludeDesktopElements
    raw_windows = quartz.CGWindowListCopyWindowInfo(opts, quartz.kCGNullWindowID) or []
    windows: list[MacosWindowSnapshot] = []
    for win in raw_windows:
        if int(win.get("kCGWindowLayer", 0)) != 0:
            continue
        owner = str(win.get("kCGWindowOwnerName", "") or "").strip()
        title = str(win.get("kCGWindowName", "") or "").strip() or owner
        if not owner and not title:
            continue
        bounds = win.get("kCGWindowBounds", {}) or {}
        x = int(bounds.get("X", 0))
        y = int(bounds.get("Y", 0))
        w = int(bounds.get("Width", 0))
        h = int(bounds.get("Height", 0))
        windows.append(
            MacosWindowSnapshot(
                window_id=int(win.get("kCGWindowNumber", 0)),
                pid=int(win.get("kCGWindowOwnerPID", 0)),
                title=title,
                process_name=owner,
                bounds=(x, y, x + w, y + h),
            )
        )
    return windows


def _ax_attr(element: Any, attr_name: str, app_services: Any) -> Any:
    err, value = app_services.AXUIElementCopyAttributeValue(element, attr_name, None)
    return value if err == 0 else None


def _default_window_actor(_window_id: int, pid: int, action: str) -> bool:
    if sys.platform != "darwin":
        return False
    appkit = _load_darwin_module("AppKit")
    app_services = _load_darwin_module("ApplicationServices")
    if appkit is None:
        return False

    running_app = appkit.NSRunningApplication.runningApplicationWithProcessIdentifier_(pid)
    if running_app is None:
        return False

    if action == AppFocusAction.FOCUS.value:
        activate_flag = getattr(appkit, "NSApplicationActivateIgnoringOtherApps", 1 << 1)
        return bool(running_app.activateWithOptions_(activate_flag))

    if app_services is None:
        return False
    app_ref = app_services.AXUIElementCreateApplication(pid)
    focused_win = _ax_attr(app_ref, "AXFocusedWindow", app_services)
    if focused_win is None:
        wins = _ax_attr(app_ref, "AXWindows", app_services)
        focused_win = wins[0] if wins else None
    if focused_win is None:
        return False

    if action == AppFocusAction.MINIMIZE.value:
        return app_services.AXUIElementSetAttributeValue(focused_win, "AXMinimized", True) == 0
    if action == AppFocusAction.MAXIMIZE.value:
        zoom_btn = _ax_attr(focused_win, "AXZoomButton", app_services)
        if zoom_btn is not None and app_services.AXUIElementPerformAction(zoom_btn, "AXPress") == 0:
            return True
        return app_services.AXUIElementSetAttributeValue(focused_win, "AXFullScreen", True) == 0
    if action == AppFocusAction.CLOSE.value:
        close_btn = _ax_attr(focused_win, "AXCloseButton", app_services)
        if close_btn is not None:
            return app_services.AXUIElementPerformAction(close_btn, "AXPress") == 0
    return False


async def _default_app_launcher(target: str, launch_args: list[str]) -> tuple[int, str | None]:
    if sys.platform != "darwin":
        raise MacosToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "macOS application launch is only supported on darwin",
        )
    if target == sys.executable:
        cmd = [sys.executable, *launch_args]
    else:
        open_bin = shutil.which("open") or "/usr/bin/open"
        cmd = [open_bin, "-a", target]
        if launch_args:
            cmd.extend(["--args", *launch_args])

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    if target == sys.executable:
        return int(proc.pid), target

    try:
        _, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=4.0)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise MacosToolError(
            ToolErrorCode.TIMEOUT,
            f"Timed out launching macOS application '{target}'",
            retryable=True,
        ) from exc
    if proc.returncode != 0:
        decoded_err = stderr_b.decode("utf-8", errors="replace").strip()
        err_msg = decoded_err or f"open exited {proc.returncode}"
        raise MacosToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            f"Unable to launch macOS application '{target}': {err_msg}",
        )
    resolved_pid = int(proc.pid)
    appkit = _load_darwin_module("AppKit")
    if appkit is not None:
        stem_lower = _normalize_stem(target)
        for running in appkit.NSWorkspace.sharedWorkspace().runningApplications():
            loc_name = str(running.localizedName() or "").lower()
            bundle_id = str(running.bundleIdentifier() or "").lower()
            if stem_lower in loc_name or stem_lower in bundle_id:
                resolved_pid = int(running.processIdentifier())
                break
    return resolved_pid, target


def _resolve_app_target(app_identifier: str) -> tuple[str, bool]:
    ident_clean = canonicalize_app_alias(app_identifier)
    stem = _normalize_stem(ident_clean)
    if stem in ALLOWED_APP_ALIASES:
        return ALLOWED_APP_ALIASES[stem][0], True

    if sys.platform == "darwin":
        found_app = shutil.which(ident_clean)
        if found_app:
            return found_app, False
        app_bundle_dirs = (
            f"/Applications/{ident_clean}.app",
            f"/System/Applications/{ident_clean}.app",
            f"/System/Applications/Utilities/{ident_clean}.app",
        )
        for bundle in app_bundle_dirs:
            if shutil.which(bundle) or _path_exists(bundle):
                return ident_clean, False
    return ident_clean, False


def _path_exists(path_str: str) -> bool:
    from pathlib import Path

    return Path(path_str).exists()


class MacosAxController:
    """Implements app.launch, app.focus, ui.inspect, and ui.click via macOS AXUIElement."""

    def __init__(
        self,
        *,
        privacy_filter: PrivacyFilter | None = None,
        foreground_provider: ForegroundProvider | None = None,
        accessibility_probe: PermissionProbe | None = None,
        app_launcher: AppLauncher | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        ax_walker: AxWalker | None = None,
        node_resolver: NodeResolver | None = None,
        node_clicker: NodeClicker | None = None,
        coord_clicker: CoordClicker | None = None,
        tab_closer: TabCloser | None = None,
        platform_name: str | None = None,
    ) -> None:
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_provider = foreground_provider or get_foreground_window_metadata
        self._accessibility_probe = accessibility_probe
        self._app_launcher = app_launcher
        self._window_lister = window_lister
        self._window_actor = window_actor
        self._ax_walker = ax_walker
        self._node_resolver = node_resolver
        self._node_clicker = node_clicker
        self._coord_clicker = coord_clicker
        self._tab_closer = tab_closer
        self._platform_name = platform_name or sys.platform
        self._node_cache: dict[str, tuple[MacosUiNodeSnapshot, object | None]] = {}

    async def _check_accessibility_or_platform(self, *, require_custom_driver: bool = True) -> None:
        if self._accessibility_probe is not None:
            allowed, hint = await asyncio.to_thread(self._accessibility_probe)
            if not allowed:
                raise MacosToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "macOS Accessibility permission is required",
                    retryable=False,
                    remediation_hint=hint
                    or "Grant Accessibility permission in System Settings -> Privacy & Security.",
                )
            return

        if self._platform_name != "darwin":
            if require_custom_driver:
                raise MacosToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    "macOS AXUIElement operations require a darwin host",
                )
            return

        allowed, hint = await asyncio.to_thread(probe_accessibility_permission)
        if not allowed:
            raise MacosToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "macOS Accessibility permission is required",
                retryable=False,
                remediation_hint=hint,
            )

    def _default_ax_walk(
        self, max_depth: int, max_nodes: int, role_filter: str | None
    ) -> list[MacosUiNodeSnapshot]:
        if self._platform_name != "darwin":
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "AXUIElement inspection is only supported on macOS (darwin)",
            )
        appkit = _load_darwin_module("AppKit")
        app_services = _load_darwin_module("ApplicationServices")
        if appkit is None or app_services is None:
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "PyObjC ApplicationServices/AppKit frameworks unavailable",
            )

        front_app = appkit.NSWorkspace.sharedWorkspace().frontmostApplication()
        if front_app is None:
            return []
        pid = int(front_app.processIdentifier())
        app_ref = app_services.AXUIElementCreateApplication(pid)
        root = _ax_attr(app_ref, "AXFocusedWindow", app_services) or app_ref

        results: list[MacosUiNodeSnapshot] = []
        self._node_cache.clear()
        queue: list[tuple[object, int]] = [(root, 0)]
        filter_norm = role_filter.strip().lower() if role_filter else None

        while queue and len(results) < max_nodes:
            elem, depth = queue.pop(0)
            role = str(_ax_attr(elem, "AXRole", app_services) or "AXUnknown")
            title = str(_ax_attr(elem, "AXTitle", app_services) or "")
            desc = str(_ax_attr(elem, "AXDescription", app_services) or "")
            val = _ax_attr(elem, "AXValue", app_services)
            label = title or desc or (str(val) if val is not None else "")
            is_password = "securetextfield" in role.lower()
            enabled_val = _ax_attr(elem, "AXEnabled", app_services)
            enabled = bool(True if enabled_val is None else enabled_val)
            bounds = [0, 0, 0, 0]
            try:
                pos_val = _ax_attr(elem, "AXPosition", app_services)
                size_val = _ax_attr(elem, "AXSize", app_services)
                if pos_val is not None and size_val is not None:
                    ok_p, pt = app_services.AXValueGetValue(
                        pos_val, app_services.kAXValueCGPointType, None
                    )
                    ok_s, sz = app_services.AXValueGetValue(
                        size_val, app_services.kAXValueCGSizeType, None
                    )
                    if ok_p and ok_s:
                        x, y = int(pt.x), int(pt.y)
                        bounds = [x, y, x + int(sz.width), y + int(sz.height)]
            except Exception:
                bounds = [0, 0, 0, 0]

            if not filter_norm or filter_norm in role.lower():
                node_id = f"ax_{len(results)}"
                snap = MacosUiNodeSnapshot(
                    node_id=node_id,
                    role=role,
                    label=label,
                    enabled=enabled,
                    bounds=bounds,
                    is_password=is_password,
                )
                results.append(snap)
                self._node_cache[node_id] = (snap, elem)

            if depth < max_depth:
                children = _ax_attr(elem, "AXChildren", app_services) or []
                for child in children:
                    queue.append((child, depth + 1))

        return results

    def _default_node_click(
        self, node_id: str | None, label_query: str | None, _click_type: str
    ) -> tuple[bool, str | None]:
        if self._platform_name != "darwin":
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "AXUIElement node click is only supported on macOS (darwin)",
            )
        app_services = _load_darwin_module("ApplicationServices")
        if app_services is None:
            return False, None
        target_entry: tuple[MacosUiNodeSnapshot, object | None] | None = None
        if node_id and node_id in self._node_cache:
            target_entry = self._node_cache[node_id]
        elif label_query:
            needle = label_query.strip().lower()
            for snap, elem in self._node_cache.values():
                if needle in snap.label.lower() and snap.label.strip():
                    target_entry = (snap, elem)
                    break
        if target_entry is not None and target_entry[1] is not None:
            snap, elem = target_entry
            rc = app_services.AXUIElementPerformAction(elem, "AXPress")
            return rc == 0, snap.label
        return False, None

    def _default_coord_click(self, x: int, y: int, click_type: str) -> bool:
        if self._platform_name != "darwin":
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "CGEvent coordinate click is only supported on macOS (darwin)",
            )
        quartz = _load_darwin_module("Quartz")
        if quartz is None:
            return False
        pt = (float(x), float(y))
        if click_type == ClickType.RIGHT.value:
            down_type = quartz.kCGEventRightMouseDown
            up_type = quartz.kCGEventRightMouseUp
            btn = quartz.kCGMouseButtonRight
        else:
            down_type = quartz.kCGEventLeftMouseDown
            up_type = quartz.kCGEventLeftMouseUp
            btn = quartz.kCGMouseButtonLeft

        repeat_count = 2 if click_type == ClickType.DOUBLE.value else 1
        for _ in range(repeat_count):
            ev_down = quartz.CGEventCreateMouseEvent(None, down_type, pt, btn)
            ev_up = quartz.CGEventCreateMouseEvent(None, up_type, pt, btn)
            quartz.CGEventPost(quartz.kCGHIDEventTap, ev_down)
            quartz.CGEventPost(quartz.kCGHIDEventTap, ev_up)
        return True

    async def app_launch(self, params: AppLaunchInput) -> AppLaunchOutput:
        """Safely launch an allowlisted macOS application without shell invocation."""
        ident = params.app_identifier.strip()
        if (
            "\x00" in ident
            or ".." in ident
            or ident.startswith(("\\\\", "//"))
            or _SHELL_METACHAR_RE.search(ident)
        ):
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Unsafe application identifier path or shell metacharacters rejected",
            )
        stem = _normalize_stem(ident)
        if stem in _BLOCKED_LAUNCH_STEMS:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 elevated or credential application: {ident!r}",
            )
        for arg in params.launch_args:
            arg_err = validate_launch_arg_safety(arg, exec_stem=stem)
            if arg_err is not None or _DANGEROUS_ARG_RE.search(arg):
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    arg_err or "Blocked Tier-3 dangerous launch argument or shell metacharacters",
                )

        target_app, is_allowlisted = _resolve_app_target(ident)
        if not is_allowlisted and not params.confirmation_nonce:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Launching non-allowlisted app '{ident}' requires Tier-2 voice confirmation",
                retryable=True,
                remediation_hint="Confirm launch via voice within 15 seconds.",
            )

        launcher = self._app_launcher or _default_app_launcher
        pid, window_title = await launcher(target_app, list(params.launch_args))
        if params.focus_after_launch and pid > 0:
            lister = self._window_lister or _default_window_lister
            actor = self._window_actor or _default_window_actor
            max_polls = 6 if self._window_lister is None else 1
            for _ in range(max_polls):
                windows = await asyncio.to_thread(lister)
                focused = False
                for win in windows:
                    if ident.lower() in win.title.lower() or stem in win.process_name.lower():
                        await asyncio.to_thread(
                            actor, win.window_id, win.pid, AppFocusAction.FOCUS.value
                        )
                        window_title = win.title
                        focused = True
                        break
                if focused or max_polls == 1:
                    break
                await asyncio.sleep(0.05)

        return AppLaunchOutput(
            launched=True,
            app_identifier=params.app_identifier,
            pid_or_package=pid,
            window_title=window_title,
        )

    async def app_focus(self, params: AppFocusInput) -> AppFocusOutput:
        """Focus, minimize, maximize, or gracefully close an existing macOS window."""
        query = params.target_query.strip()
        if params.action == AppFocusAction.CLOSE and _PROTECTED_SECURITY_PROCESSES_RE.search(query):
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 termination of protected security/voice service: {query!r}",
            )

        if self._window_lister is None and self._platform_name != "darwin":
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS window listing requires a darwin host",
            )

        lister = self._window_lister or _default_window_lister
        windows = await asyncio.to_thread(lister)
        needle = query.lower()
        matched: MacosWindowSnapshot | None = None
        for win in windows:
            if needle in win.title.lower() or needle in win.process_name.lower():
                matched = win
                break

        if matched is None:
            raise MacosToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"No visible window matched '{params.target_query}'",
                retryable=False,
            )

        proc_stem = _normalize_stem(matched.process_name)
        if params.action == AppFocusAction.CLOSE:
            if _PROTECTED_SECURITY_PROCESSES_RE.search(matched.process_name):
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    f"Blocked Tier-3 close on protected process '{matched.process_name}'",
                )
            if proc_stem in _UNSAVED_STATE_PROCESS_STEMS and not params.confirmation_nonce:
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_2_REQUIRED,
                    f"Closing '{matched.title}' may discard unsaved work; confirm first",
                    retryable=True,
                )

        actor = self._window_actor or _default_window_actor
        applied = await asyncio.to_thread(
            actor, matched.window_id, matched.pid, params.action.value
        )
        return AppFocusOutput(
            applied=bool(applied),
            action=params.action.value,
            matched_window_title=matched.title,
            matched_process=matched.process_name,
        )

    async def ui_inspect(self, params: UiInspectInput) -> UiInspectOutput:
        """Inspect active macOS window AXUIElement tree after fail-closed PrivacyFilter check."""
        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise MacosToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                privacy.reason,
                retryable=False,
                remediation_hint="Switch away from sensitive windows before inspecting UI.",
            )

        await self._check_accessibility_or_platform(require_custom_driver=self._ax_walker is None)
        walker = self._ax_walker or self._default_ax_walk
        raw_nodes = await asyncio.to_thread(
            walker, params.max_depth, params.max_nodes, params.role_filter
        )
        if self._ax_walker is not None:
            self._node_cache = {snap.node_id: (snap, None) for snap in raw_nodes}
        elements: list[UiElementNode] = []
        for snap in raw_nodes[: params.max_nodes]:
            is_pw = snap.is_password or "securetextfield" in snap.role.lower()
            masked_label = (
                _MASKED_UI_VALUE
                if is_pw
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

    def _enforce_click_label_policy(self, label: str, *, has_nonce: bool) -> None:
        if not label:
            return
        if _TIER_3_UI_CLICK_RE.search(label):
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Blocked Tier-3 financial transfer, crypto signing, or Keychain click target",
            )
        if _TIER_2_UI_CLICK_RE.search(label) and not has_nonce:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Clicking sensitive UI action '{label}' requires voice confirmation",
                retryable=True,
            )

    async def _resolve_click_target(
        self, node_id: str | None, label_query: str | None
    ) -> tuple[str | None, str | None]:
        if self._node_resolver is not None:
            return await asyncio.to_thread(self._node_resolver, node_id, label_query)

        if node_id is not None and node_id in self._node_cache:
            return node_id, self._node_cache[node_id][0].label

        walker: AxWalker | None = self._ax_walker
        if walker is None and self._platform_name == "darwin":
            walker = self._default_ax_walk

        if walker is not None:
            nodes = await asyncio.to_thread(walker, 6, 150, None)
            if self._ax_walker is not None:
                self._node_cache = {snap.node_id: (snap, None) for snap in nodes}
            if node_id is not None:
                for snap in nodes:
                    if snap.node_id == node_id:
                        return snap.node_id, snap.label
            if label_query is not None:
                needle = label_query.strip().lower()
                for snap in nodes:
                    if needle in snap.label.lower() and snap.label.strip():
                        return snap.node_id, snap.label
        elif label_query is not None and self._node_cache:
            needle = label_query.strip().lower()
            for snap, _ in self._node_cache.values():
                if needle in snap.label.lower() and snap.label.strip():
                    return snap.node_id, snap.label

        return node_id, None

    async def ui_click(self, params: UiClickInput) -> UiClickOutput:
        """Press an AXUIElement node or fallback CGEvent coordinate with Tier-2/3 guards."""
        if params.node_id is None and params.label_query is None and params.coordinates is None:
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Provide at least one of nodeId, labelQuery, or coordinates",
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        if not (proc_name and proc_name.strip()) and not (window_title and window_title.strip()):
            raise MacosToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Foreground window identity unavailable; fail-closed privacy block applied",
            )
        priv = self._privacy_filter.check_partial_metadata(proc_name, window_title)
        if not priv.allowed:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 ui.click inside sensitive window: {priv.reason}",
            )

        has_nonce = bool(params.confirmation_nonce)
        if params.label_query:
            self._enforce_click_label_policy(params.label_query, has_nonce=has_nonce)

        if self._accessibility_probe is not None:
            allowed, hint = await asyncio.to_thread(self._accessibility_probe)
            if not allowed:
                raise MacosToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "macOS Accessibility permission is required",
                    retryable=False,
                    remediation_hint=hint
                    or "Grant Accessibility permission in System Settings -> Privacy & Security.",
                )

        resolved_node_id = params.node_id
        if params.node_id is not None or params.label_query is not None:
            if (
                self._accessibility_probe is None
                and self._ax_walker is None
                and self._node_resolver is None
                and self._platform_name == "darwin"
            ):
                await self._check_accessibility_or_platform(require_custom_driver=True)

            resolved_node_id, pre_resolved_label = await self._resolve_click_target(
                params.node_id, params.label_query
            )
            if pre_resolved_label:
                self._enforce_click_label_policy(pre_resolved_label, has_nonce=has_nonce)

        has_custom_clicker = (
            self._node_clicker is not None
            if (params.node_id is not None or params.label_query is not None)
            else self._coord_clicker is not None
        )
        await self._check_accessibility_or_platform(require_custom_driver=not has_custom_clicker)

        if params.node_id is not None or params.label_query is not None:
            if self._node_clicker is not None:
                clicked, resolved = await asyncio.to_thread(
                    self._node_clicker,
                    params.node_id,
                    params.label_query,
                    params.click_type.value,
                )
            else:
                clicked, resolved = await asyncio.to_thread(
                    self._default_node_click,
                    resolved_node_id,
                    params.label_query,
                    params.click_type.value,
                )
            if clicked:
                if resolved:
                    self._enforce_click_label_policy(resolved, has_nonce=has_nonce)
                return UiClickOutput(
                    clicked=True,
                    resolved_label=resolved,
                    method_used=UiClickMethod.ACCESSIBILITY_NODE,
                )
            raise MacosToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                "Target accessibility element could not be resolved",
            )

        if params.coordinates is not None:
            coord_clicker = self._coord_clicker or self._default_coord_click
            x, y = params.coordinates[0], params.coordinates[1]
            clicked = await asyncio.to_thread(coord_clicker, x, y, params.click_type.value)
            if not clicked:
                raise MacosToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Coordinate click failed at ({x}, {y})",
                )
            return UiClickOutput(
                clicked=True,
                resolved_label=params.label_query,
                method_used=UiClickMethod.COORDINATE_FALLBACK,
            )

        raise MacosToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            "Target accessibility element could not be resolved",
        )

    @staticmethod
    def _validate_browser_query(raw_value: str | None, field_name: str) -> str:
        if raw_value is None or not raw_value.strip():
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                f"Missing required parameter '{field_name}'",
            )
        cleaned = raw_value.strip()
        if (
            any(ch in cleaned for ch in ("\x00", "\r", "\n"))
            or "$(" in cleaned
            or _BROWSER_DANGEROUS_QUERY_RE.search(cleaned)
        ):
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 unsafe scheme, SSRF host, or injection inside '{field_name}'",
            )
        return cleaned

    @staticmethod
    def _browser_from_process_name(proc_name: str, fallback: BrowserTarget) -> BrowserTarget:
        stem = _normalize_stem(proc_name)
        for target, stems in _MACOS_BROWSER_STEM_MAP.items():
            if stem in stems:
                return target
        return fallback

    async def _close_browser_tab(self, params: BrowserControlInput) -> BrowserControlOutput:
        extra_needle = ""
        if params.action == BrowserControlAction.CLOSE_YOUTUBE_TAB:
            needle = "youtube"
            if params.tab_query is not None:
                cleaned = self._validate_browser_query(params.tab_query, "tabQuery").lower()
                if "youtube" in cleaned:
                    needle = cleaned
                else:
                    extra_needle = cleaned
            not_found_msg = "No open YouTube tab found"
        else:
            needle = (
                self._validate_browser_query(params.tab_query, "tabQuery").lower()
                if params.tab_query is not None
                else ""
            )
            not_found_msg = (
                f"No browser tab matched '{params.tab_query.strip()}'"
                if params.tab_query is not None
                else "No open browser window found"
            )

        lister = self._window_lister or _default_window_lister
        windows = await asyncio.to_thread(lister)
        target_stems = (
            _MACOS_BROWSER_STEM_MAP[params.browser]
            if params.browser is not None
            else _MACOS_ALL_BROWSER_STEMS
        )
        candidates = [win for win in windows if _normalize_stem(win.process_name) in target_stems]
        if not candidates:
            raise MacosToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                "No open browser window found",
                retryable=False,
            )

        allowed: list[tuple[MacosWindowSnapshot, BrowserTarget]] = []
        blocked_reasons: list[str] = []
        fallback_browser = params.browser or BrowserTarget.BRAVE
        for win in candidates:
            priv = self._privacy_filter.check_window(win.process_name, win.title)
            if priv.allowed:
                resolved = self._browser_from_process_name(win.process_name, fallback_browser)
                allowed.append((win, resolved))
            else:
                blocked_reasons.append(priv.reason or priv.matched_rule or "protected window")

        if not allowed:
            raise MacosToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"Blocked browser tab operation in protected window: {blocked_reasons[0]}",
                retryable=False,
            )

        query_for_hook = extra_needle or needle
        for win, resolved_browser in allowed:
            if self._tab_closer is not None:
                matched, matched_title = await asyncio.to_thread(
                    self._tab_closer,
                    win,
                    query_for_hook,
                )
                if matched and matched_title:
                    low_title = matched_title.lower()
                    if (not needle or needle in low_title) and (
                        not extra_needle or extra_needle in low_title
                    ):
                        if self._window_actor is not None:
                            await asyncio.to_thread(
                                self._window_actor,
                                win.window_id,
                                win.pid,
                                AppFocusAction.FOCUS.value,
                            )
                        return BrowserControlOutput(
                            executed=True,
                            action=params.action.value,
                            browser=resolved_browser.value,
                            target_url=None,
                            detail=sanitize_plain_text(
                                f"Closed tab: {matched_title}", max_chars=200
                            ),
                        )
                continue

            low_win_title = win.title.lower()
            title_matches = (not needle or needle in low_win_title) and (
                not extra_needle or extra_needle in low_win_title
            )
            ax_matched_label: str | None = None
            if not title_matches and self._ax_walker is not None and needle:
                nodes = await asyncio.to_thread(self._ax_walker, win.window_id, win.pid, None)
                for node in nodes:
                    if node.role in {"AXRadioButton", "AXTab", "TabItem"}:
                        low_lbl = node.label.lower()
                        if needle in low_lbl and (not extra_needle or extra_needle in low_lbl):
                            ax_matched_label = node.label
                            break
            if not title_matches and ax_matched_label is None:
                continue

            quartz = _load_darwin_module("Quartz")
            if quartz is None:
                raise MacosToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "macOS Quartz framework is unavailable for hotkey dispatch",
                )
            await self._check_accessibility_or_platform(require_custom_driver=False)
            actor = self._window_actor or _default_window_actor
            await asyncio.to_thread(actor, win.window_id, win.pid, AppFocusAction.FOCUS.value)
            cmd_mask = getattr(quartz, "kCGEventFlagMaskCommand", 0)
            tap = getattr(quartz, "kCGHIDEventTap", 0)
            if params.action == BrowserControlAction.CLOSE_TAB and params.tab_index is not None:
                digit_vk = _MACOS_DIGIT_VKEYS.get(params.tab_index, 0x12)
                d_down = quartz.CGEventCreateKeyboardEvent(None, digit_vk, True)
                d_up = quartz.CGEventCreateKeyboardEvent(None, digit_vk, False)
                if cmd_mask:
                    quartz.CGEventSetFlags(d_down, cmd_mask)
                    quartz.CGEventSetFlags(d_up, cmd_mask)
                quartz.CGEventPost(tap, d_down)
                quartz.CGEventPost(tap, d_up)
            w_down = quartz.CGEventCreateKeyboardEvent(None, 0x0D, True)
            w_up = quartz.CGEventCreateKeyboardEvent(None, 0x0D, False)
            if cmd_mask:
                quartz.CGEventSetFlags(w_down, cmd_mask)
                quartz.CGEventSetFlags(w_up, cmd_mask)
            quartz.CGEventPost(tap, w_down)
            quartz.CGEventPost(tap, w_up)
            closed_label = ax_matched_label or win.title
            return BrowserControlOutput(
                executed=True,
                action=params.action.value,
                browser=resolved_browser.value,
                target_url=None,
                detail=sanitize_plain_text(f"Closed tab: {closed_label}", max_chars=200),
            )

        raise MacosToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            not_found_msg,
            retryable=False,
        )

    async def browser_control(self, params: BrowserControlInput) -> BrowserControlOutput:
        """Execute validated browser.control actions natively on macOS."""
        target_browser = params.browser or BrowserTarget.BRAVE
        if params.url is not None and params.url.strip():
            if params.action == BrowserControlAction.NEW_PRIVATE_WINDOW:
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Blocked Tier-3 non-blank URL target in new_private_window",
                )
            try:
                validate_youtube_url(params.url)
            except ValueError as exc:
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    f"Blocked Tier-3 unsafe browser URL: {exc}",
                ) from exc

        if params.query is not None:
            self._validate_browser_query(params.query, "query")
        if params.tab_query is not None:
            self._validate_browser_query(params.tab_query, "tabQuery")

        if params.action == BrowserControlAction.YOUTUBE_SEARCH_PLAY and not (
            (params.url and params.url.strip()) or (params.query and params.query.strip())
        ):
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "youtube_search_play requires 'query' or 'url'",
            )
        if params.action == BrowserControlAction.YOUTUBE_CONTROL and params.youtube_command is None:
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "youtube_control requires 'youtubeCommand'",
            )
        if params.action == BrowserControlAction.SWITCH_TAB and (
            params.tab_query is None
            and params.tab_index is None
            and params.tab_direction is None
        ):
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "switch_tab requires 'tabQuery', 'tabIndex', or 'tabDirection'",
            )

        close_actions = {
            BrowserControlAction.CLOSE_TAB,
            BrowserControlAction.CLOSE_YOUTUBE_TAB,
        }
        has_custom_tab_driver = params.action in close_actions and self._tab_closer is not None
        if self._platform_name != "darwin" and not has_custom_tab_driver:
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS browser automation requires a darwin host",
            )

        if params.action in close_actions:
            return await self._close_browser_tab(params)

        app_map = {
            BrowserTarget.BRAVE: "Brave Browser",
            BrowserTarget.CHROME: "Google Chrome",
            BrowserTarget.MSEDGE: "Microsoft Edge",
            BrowserTarget.FIREFOX: "Firefox",
        }
        app_name = app_map[target_browser]
        target_url: str | None = None

        if params.action == BrowserControlAction.YOUTUBE_SEARCH_PLAY:
            if params.url and params.url.strip():
                target_url = validate_youtube_url(params.url)
            else:
                q_enc = urllib.parse.quote_plus(str(params.query or "").strip())
                target_url = f"https://www.youtube.com/results?search_query={q_enc}"
            await asyncio.create_subprocess_exec(
                "open",
                "-a",
                app_name,
                target_url,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            return BrowserControlOutput(
                executed=True,
                action=params.action.value,
                browser=target_browser.value,
                target_url=target_url,
                detail=f"Opened YouTube in {app_name}",
            )

        if params.action == BrowserControlAction.NEW_PRIVATE_WINDOW:
            flag_map = {
                BrowserTarget.BRAVE: "--incognito",
                BrowserTarget.CHROME: "--incognito",
                BrowserTarget.MSEDGE: "--inprivate",
                BrowserTarget.FIREFOX: "-private-window",
            }
            await asyncio.create_subprocess_exec(
                "open",
                "-na",
                app_name,
                "--args",
                flag_map[target_browser],
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            return BrowserControlOutput(
                executed=True,
                action=params.action.value,
                browser=target_browser.value,
                target_url=None,
                detail=f"Opened blank private window in {app_name}",
            )

        quartz = _load_darwin_module("Quartz")
        if quartz is None:
            raise MacosToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "macOS Quartz framework is unavailable for hotkey dispatch",
            )
        await self._check_accessibility_or_platform(require_custom_driver=False)
        proc_name, win_title = await asyncio.to_thread(self._foreground_provider)
        priv = self._privacy_filter.check_partial_metadata(proc_name, win_title)
        if not priv.allowed:
            raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, priv.reason)

        _key_map = {
            "play_pause": (0x28, 0),
            "fullscreen": (0x03, 0),
            "theater": (0x11, 0),
            "mute": (0x2E, 0),
            "captions": (0x08, 0),
            "skip_forward": (0x25, 0),
            "skip_backward": (0x26, 0),
            "next_video": (0x2D, getattr(quartz, "kCGEventFlagMaskShift", 0)),
            "prev_video": (0x23, getattr(quartz, "kCGEventFlagMaskShift", 0)),
        }
        cmd_mask = getattr(quartz, "kCGEventFlagMaskCommand", 0)
        shift_mask = getattr(quartz, "kCGEventFlagMaskShift", 0)
        if params.action == BrowserControlAction.YOUTUBE_CONTROL and params.youtube_command:
            vkey, flags = _key_map[params.youtube_command.value]
        elif params.action == BrowserControlAction.REOPEN_CLOSED_TAB:
            vkey, flags = 0x11, cmd_mask | shift_mask
        elif params.action == BrowserControlAction.OPEN_BOOKMARKS:
            vkey, flags = 0x0B, cmd_mask | getattr(quartz, "kCGEventFlagMaskAlternate", 0)
        elif params.action == BrowserControlAction.OPEN_HISTORY:
            vkey, flags = 0x22, cmd_mask
        elif params.action == BrowserControlAction.SWITCH_TAB:
            vkey = 0x30
            flags = getattr(quartz, "kCGEventFlagMaskControl", 0) | (
                shift_mask if params.tab_direction == TabSwitchDirection.PREV else 0
            )
        else:
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                f"Unsupported browser.control action: {params.action.value}",
            )
        down = quartz.CGEventCreateKeyboardEvent(None, vkey, True)
        up = quartz.CGEventCreateKeyboardEvent(None, vkey, False)
        if flags:
            quartz.CGEventSetFlags(down, flags)
            quartz.CGEventSetFlags(up, flags)
        tap = getattr(quartz, "kCGHIDEventTap", 0)
        quartz.CGEventPost(tap, down)
        quartz.CGEventPost(tap, up)
        return BrowserControlOutput(
            executed=True,
            action=params.action.value,
            browser=target_browser.value,
            target_url=target_url,
            detail=f"Dispatched {params.action.value} to {app_name}",
        )

    async def input_dictate(self, params: InputDictateInput) -> InputDictateOutput:
        """Type Unicode dictation safely on macOS after terminal/password/privacy checks."""
        clean_text = sanitize_dictation_text(params.text, max_chars=1000)
        if not clean_text:
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Dictation text became empty after control sanitization",
            )
        if self._platform_name != "darwin":
            hint_block = (
                check_dictation_target_safety(
                    self._privacy_filter,
                    None,
                    None,
                    target_app_hint=params.target_app_hint,
                )
                if params.target_app_hint
                else None
            )
            if hint_block is not None:
                raise MacosToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, hint_block)
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS Unicode dictation requires a darwin host",
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        block_reason = check_dictation_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            raise MacosToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, block_reason)

        await self._check_accessibility_or_platform(require_custom_driver=False)
        quartz = _load_darwin_module("Quartz")
        if quartz is None:
            raise MacosToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "macOS Quartz framework is unavailable for dictation",
            )
        tap = getattr(quartz, "kCGHIDEventTap", 0)
        utf16_units = clean_text.encode("utf-16-le")
        for idx in range(0, len(utf16_units), 2):
            code_unit = int.from_bytes(utf16_units[idx : idx + 2], "little")
            ev_down = quartz.CGEventCreateKeyboardEvent(None, 0, True)
            quartz.CGEventKeyboardSetUnicodeString(ev_down, 1, chr(code_unit))
            quartz.CGEventPost(tap, ev_down)
            ev_up = quartz.CGEventCreateKeyboardEvent(None, 0, False)
            quartz.CGEventKeyboardSetUnicodeString(ev_up, 1, chr(code_unit))
            quartz.CGEventPost(tap, ev_up)
        if params.press_enter:
            ret_down = quartz.CGEventCreateKeyboardEvent(None, 0x24, True)
            ret_up = quartz.CGEventCreateKeyboardEvent(None, 0x24, False)
            quartz.CGEventPost(tap, ret_down)
            quartz.CGEventPost(tap, ret_up)
        return InputDictateOutput(
            typed=True,
            char_count=len(clean_text),
            pressed_enter=params.press_enter,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Focused Field", max_chars=200),
        )

    async def input_shortcut(self, params: InputShortcutInput) -> InputShortcutOutput:
        """Dispatch universal macOS Quartz keyboard shortcut after Tier-3/privacy safety checks."""
        if self._platform_name != "darwin":
            hint_block = (
                check_shortcut_target_safety(
                    self._privacy_filter,
                    None,
                    None,
                    action=params.action,
                    target_app_hint=params.target_app_hint,
                )
                if params.target_app_hint
                else None
            )
            if hint_block is not None:
                code = (
                    ToolErrorCode.PRIVACY_REDACTED
                    if "privacy" in hint_block.lower()
                    else ToolErrorCode.POLICY_TIER_3_BLOCKED
                )
                raise MacosToolError(code, hint_block)
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS OS shortcut dispatch requires a darwin host",
            )

        if params.action == ShortcutAction.NEW_VIRTUAL_DESKTOP:
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS does not expose a global hotkey to add a Space without Mission Control",
                remediation_hint="Use 'task_view' to open Mission Control on macOS.",
            )

        if params.target_app_hint:
            hint_block = check_shortcut_target_safety(
                self._privacy_filter,
                None,
                None,
                action=params.action,
                target_app_hint=params.target_app_hint,
            )
            if hint_block is not None:
                code = (
                    ToolErrorCode.PRIVACY_REDACTED
                    if "privacy" in hint_block.lower()
                    else ToolErrorCode.POLICY_TIER_3_BLOCKED
                )
                raise MacosToolError(code, hint_block)
            await self.app_focus(
                AppFocusInput(target_query=params.target_app_hint, action=AppFocusAction.FOCUS)
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        block_reason = check_shortcut_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            action=params.action,
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            lowered = block_reason.lower()
            code = (
                ToolErrorCode.PRIVACY_REDACTED
                if ("sensitive window" in lowered or "privacy-protected" in lowered)
                else ToolErrorCode.POLICY_TIER_3_BLOCKED
            )
            raise MacosToolError(code, block_reason)

        await self._check_accessibility_or_platform(require_custom_driver=False)
        quartz = _load_darwin_module("Quartz")
        if quartz is None:
            raise MacosToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "macOS Quartz framework is unavailable for shortcut dispatch",
            )

        cmd_m = getattr(quartz, "kCGEventFlagMaskCommand", 0)
        alt_m = getattr(quartz, "kCGEventFlagMaskAlternate", 0)
        ctrl_m = getattr(quartz, "kCGEventFlagMaskControl", 0)
        shift_m = getattr(quartz, "kCGEventFlagMaskShift", 0)

        shortcut_map: dict[ShortcutAction, tuple[str, int, int]] = {
            ShortcutAction.ALT_TAB: ("Cmd+Tab", 0x30, cmd_m),
            ShortcutAction.PREV_WINDOW: ("Cmd+Shift+Tab", 0x30, cmd_m | shift_m),
            ShortcutAction.SNAP_LEFT: ("Ctrl+Option+Left", 0x7B, ctrl_m | alt_m),
            ShortcutAction.SNAP_RIGHT: ("Ctrl+Option+Right", 0x7C, ctrl_m | alt_m),
            ShortcutAction.MAXIMIZE_WINDOW: ("Ctrl+Option+Return", 0x24, ctrl_m | alt_m),
            ShortcutAction.MINIMIZE_WINDOW: ("Cmd+M", 0x2E, cmd_m),
            ShortcutAction.SHOW_DESKTOP: ("F11", 0x67, 0),
            ShortcutAction.TASK_VIEW: ("Ctrl+Up", 0x7E, ctrl_m),
            ShortcutAction.VIRTUAL_DESKTOP_NEXT: ("Ctrl+Right", 0x7C, ctrl_m),
            ShortcutAction.VIRTUAL_DESKTOP_PREV: ("Ctrl+Left", 0x7B, ctrl_m),
            ShortcutAction.COPY: ("Cmd+C", 0x08, cmd_m),
            ShortcutAction.PASTE: ("Cmd+V", 0x09, cmd_m),
            ShortcutAction.CUT: ("Cmd+X", 0x07, cmd_m),
            ShortcutAction.SELECT_ALL: ("Cmd+A", 0x00, cmd_m),
            ShortcutAction.UNDO: ("Cmd+Z", 0x06, cmd_m),
            ShortcutAction.REDO: ("Cmd+Shift+Z", 0x06, cmd_m | shift_m),
            ShortcutAction.FIND: ("Cmd+F", 0x03, cmd_m),
            ShortcutAction.SAVE: ("Cmd+S", 0x01, cmd_m),
            ShortcutAction.ESCAPE: ("Escape", 0x35, 0),
            ShortcutAction.ENTER: ("Return", 0x24, 0),
            ShortcutAction.DELETE_SELECTION: ("ForwardDelete", 0x75, 0),
            ShortcutAction.PAGE_UP: ("PageUp", 0x74, 0),
            ShortcutAction.PAGE_DOWN: ("PageDown", 0x79, 0),
            ShortcutAction.HOME: ("Home", 0x73, 0),
            ShortcutAction.END: ("End", 0x77, 0),
            ShortcutAction.BACK: ("Cmd+[", 0x21, cmd_m),
            ShortcutAction.FORWARD: ("Cmd+]", 0x1E, cmd_m),
            ShortcutAction.ZOOM_IN: ("Cmd++", 0x18, cmd_m),
            ShortcutAction.ZOOM_OUT: ("Cmd+-", 0x1B, cmd_m),
            ShortcutAction.ZOOM_RESET: ("Cmd+0", 0x1D, cmd_m),
        }
        label, vkey, flags = shortcut_map[params.action]
        tap = getattr(quartz, "kCGHIDEventTap", 0)
        for _ in range(params.repeat):
            down = quartz.CGEventCreateKeyboardEvent(None, vkey, True)
            up = quartz.CGEventCreateKeyboardEvent(None, vkey, False)
            if flags:
                quartz.CGEventSetFlags(down, flags)
                quartz.CGEventSetFlags(up, flags)
            quartz.CGEventPost(tap, down)
            quartz.CGEventPost(tap, up)

        return InputShortcutOutput(
            executed=True,
            action=params.action.value,
            shortcut_used=label,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            repeat_count=params.repeat,
        )

    async def input_scroll(self, params: InputScrollInput) -> InputScrollOutput:
        """Scroll smoothly via Quartz CGEventCreateScrollWheelEvent on macOS."""
        if self._platform_name != "darwin":
            hint_block = (
                check_scroll_target_safety(
                    self._privacy_filter,
                    None,
                    None,
                    target_app_hint=params.target_app_hint,
                )
                if params.target_app_hint
                else None
            )
            if hint_block is not None:
                raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, hint_block)
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS Quartz scrolling requires a darwin host",
            )

        if params.target_app_hint:
            hint_block = check_scroll_target_safety(
                self._privacy_filter,
                None,
                None,
                target_app_hint=params.target_app_hint,
            )
            if hint_block is not None:
                raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, hint_block)
            await self.app_focus(
                AppFocusInput(target_query=params.target_app_hint, action=AppFocusAction.FOCUS)
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        block_reason = check_scroll_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, block_reason)

        await self._check_accessibility_or_platform(require_custom_driver=False)
        quartz = _load_darwin_module("Quartz")
        if quartz is None:
            raise MacosToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "macOS Quartz framework is unavailable for scroll dispatch",
            )

        coords_used: list[int] | None = None
        if params.coordinates is not None:
            coords_used = [int(params.coordinates[0]), int(params.coordinates[1])]
            quartz.CGWarpMouseCursorPosition((float(coords_used[0]), float(coords_used[1])))

        line_unit = getattr(quartz, "kCGScrollEventUnitLine", 1)
        tap = getattr(quartz, "kCGHIDEventTap", 0)
        dy = 0
        dx = 0
        if params.direction == ScrollDirection.UP:
            dy = params.amount
        elif params.direction == ScrollDirection.DOWN:
            dy = -params.amount
        elif params.direction == ScrollDirection.LEFT:
            dx = params.amount
        else:
            dx = -params.amount

        scroll_ev = quartz.CGEventCreateScrollWheelEvent(None, line_unit, 2, dy, dx)
        quartz.CGEventPost(tap, scroll_ev)

        return InputScrollOutput(
            scrolled=True,
            direction=params.direction.value,
            amount=params.amount,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            coordinates_used=coords_used,
        )

    async def screen_find_text(self, params: ScreenFindTextInput) -> ScreenFindTextOutput:
        """Locate visible words on macOS via AXUIElement walk and optional Vision click."""
        has_custom = self._ax_walker is not None
        if not has_custom and self._platform_name != "darwin":
            priv_hint = (
                check_scroll_target_safety(
                    self._privacy_filter,
                    None,
                    None,
                    target_app_hint=params.target_app_hint,
                )
                if params.target_app_hint
                else None
            )
            if priv_hint is not None:
                raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, priv_hint)
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS screen text recognition requires a darwin host",
            )

        if params.target_app_hint:
            hint_block = check_scroll_target_safety(
                self._privacy_filter,
                None,
                None,
                target_app_hint=params.target_app_hint,
            )
            if hint_block is not None:
                raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, hint_block)
            await self.app_focus(
                AppFocusInput(target_query=params.target_app_hint, action=AppFocusAction.FOCUS)
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise MacosToolError(ToolErrorCode.PRIVACY_REDACTED, privacy.reason)

        await self._check_accessibility_or_platform(require_custom_driver=False)
        nodes = (
            await asyncio.to_thread(self._ax_walker, 8, 150, None)
            if self._ax_walker is not None
            else await asyncio.to_thread(self._default_ax_walk, 8, 150, None)
        )

        q_clean = " ".join(params.query.strip().split())
        q_cmp = q_clean if params.match_case else q_clean.lower()
        raw_hits: list[tuple[int, MacosUiNodeSnapshot, tuple[int, int, int, int]]] = []
        for node in nodes:
            if node.is_password or not node.enabled or len(node.bounds) != 4:
                continue
            left, top, right, bottom = node.bounds
            if right <= left or bottom <= top:
                continue
            lbl = " ".join(node.label.strip().split())
            if not lbl:
                continue
            lbl_cmp = lbl if params.match_case else lbl.lower()
            if q_cmp not in lbl_cmp:
                continue
            rank = 0 if lbl_cmp == q_cmp else (1 if lbl_cmp.startswith(q_cmp) else 2)
            raw_hits.append((rank, node, (left, top, right, bottom)))

        raw_hits.sort(key=lambda item: (item[0], item[2][1], item[2][0]))
        raw_hits = raw_hits[:10]

        matches = [
            ScreenTextMatch(
                matched_text=quarantine_untrusted_text(
                    "screen:match",
                    self._privacy_filter.mask_ui_label(n.role, n.label),
                ),
                bounds=list(b),
                center=[(b[0] + b[2]) // 2, (b[1] + b[3]) // 2],
                source=ScreenTextSource.ACCESSIBILITY_TREE,
            )
            for _, n, b in raw_hits
        ]

        if not raw_hits:
            if params.click:
                raise MacosToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Could not find text '{params.query}' on macOS screen",
                )
            return ScreenFindTextOutput(
                found=False,
                clicked=False,
                match_count=0,
                selected_match=None,
                matches=[],
                foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
                window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            )

        idx = min(params.occurrence - 1, len(raw_hits) - 1)
        chosen_node = raw_hits[idx][1]
        chosen_match = matches[idx]
        did_click = False

        if params.click:
            for candidate_txt in (params.query, chosen_node.label):
                if TIER_3_UI_CLICK_RE.search(candidate_txt):
                    raise MacosToolError(
                        ToolErrorCode.POLICY_TIER_3_BLOCKED,
                        "Blocked Tier-3 financial transfer, crypto signing, or UAC click target",
                    )
                if TIER_2_UI_CLICK_RE.search(candidate_txt) and not params.confirmation_nonce:
                    raise MacosToolError(
                        ToolErrorCode.POLICY_TIER_2_REQUIRED,
                        (
                            f"Clicking matched screen text '{chosen_node.label[:60]}' "
                            "requires voice confirmation"
                        ),
                        retryable=True,
                    )
            clicker = self._coord_clicker or self._default_coord_click
            cx, cy = chosen_match.center
            did_click = await asyncio.to_thread(clicker, cx, cy, params.click_type.value)
            if not did_click:
                raise MacosToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Screen click failed at coordinates {chosen_match.center}",
                )

        return ScreenFindTextOutput(
            found=True,
            clicked=did_click,
            match_count=len(matches),
            selected_match=chosen_match,
            matches=matches,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
        )

    async def ui_search(self, params: UiSearchInput) -> UiSearchOutput:
        """Locate Search input or Find bar in active macOS window and enter search query."""
        clean_query = sanitize_dictation_text(params.query, max_chars=256)
        if not clean_query:
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Search query became empty after control sanitization",
            )
        has_custom = self._ax_walker is not None
        if not has_custom and self._platform_name != "darwin":
            hint_block = (
                check_dictation_target_safety(
                    self._privacy_filter,
                    None,
                    None,
                    target_app_hint=params.target_app_hint,
                )
                if params.target_app_hint
                else None
            )
            if hint_block is not None:
                raise MacosToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, hint_block)
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "macOS in-screen search requires a darwin host",
            )

        if params.target_app_hint:
            await self.app_focus(
                AppFocusInput(target_query=params.target_app_hint, action=AppFocusAction.FOCUS)
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        block_reason = check_dictation_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            raise MacosToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, block_reason)

        await self._check_accessibility_or_platform(require_custom_driver=False)
        strategy = "find_in_page_shortcut"
        resolved_control: str | None = "Find Bar (Cmd+F)"

        if params.mode != UiSearchMode.FIND_IN_PAGE:
            nodes = (
                await asyncio.to_thread(self._ax_walker, 8, 150, None)
                if self._ax_walker is not None
                else await asyncio.to_thread(self._default_ax_walk, 8, 150, None)
            )
            search_re = re.compile(r"(?i)\b(?:search|find|filter|lookup)\b")
            candidates = [
                n
                for n in nodes
                if not n.is_password
                and n.enabled
                and len(n.bounds) == 4
                and n.bounds[2] > n.bounds[0]
                and ("search" in n.role.lower() or "textfield" in n.role.lower())
                and search_re.search(n.label)
            ]
            if candidates:
                chosen = candidates[0]
                cx = (chosen.bounds[0] + chosen.bounds[2]) // 2
                cy = (chosen.bounds[1] + chosen.bounds[3]) // 2
                clicker = self._coord_clicker or self._default_coord_click
                await asyncio.to_thread(clicker, cx, cy, ClickType.SINGLE.value)
                strategy = "uia_search_input"
                resolved_control = quarantine_untrusted_text("ui:search", chosen.label)
            elif params.mode == UiSearchMode.SEARCH_BOX:
                raise MacosToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    "No Search input box found in active macOS window",
                )

        if strategy == "find_in_page_shortcut":
            await self.input_shortcut(
                InputShortcutInput(action=ShortcutAction.FIND, repeat=1)
            )
        await self.input_dictate(
            InputDictateInput(text=clean_query, press_enter=params.submit)
        )

        return UiSearchOutput(
            searched=True,
            submitted=params.submit,
            strategy_used=strategy,
            resolved_control=resolved_control,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
        )
