"""macOS native Accessibility (AXUIElement) & AppleScript bridge for OMNI-VOICE."""

from __future__ import annotations

import asyncio
import re
import shutil
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import structlog
from security_policy import PrivacyFilter, quarantine_untrusted_text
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
)

_LOGGER = structlog.get_logger(__name__)

_MASKED_UI_VALUE = "[REDACTED_PASSWORD]"
_SHELL_METACHAR_RE = re.compile(r"(?:[;&|`$><\r\n\x00]|\$\()")
_DANGEROUS_ARG_RE = re.compile(
    r"(?i)(?:(?:^|\s)[-/](?:c|m|command|file|enc(?:odedcommand)?)\b"
    r"|(?:^|\s)/[ck]\b"
    r"|\b(?:invoke-expression|iex|sekurlsa|mimikatz|eval|exec)\b)"
)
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
    "firefox": ("Firefox",),
    "spotify": ("Spotify",),
    "slack": ("Slack",),
    "music": ("Music",),
    "finder": ("Finder",),
    "preview": ("Preview",),
    "textedit": ("TextEdit",),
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
    ident_clean = app_identifier.strip()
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
            if _SHELL_METACHAR_RE.search(arg) or _DANGEROUS_ARG_RE.search(arg):
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Blocked Tier-3 dangerous launch argument or shell metacharacters",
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
