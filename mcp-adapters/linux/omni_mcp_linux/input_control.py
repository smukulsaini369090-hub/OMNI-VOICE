"""Linux Wayland/X11 auto-detected input, AT-SPI UI inspection, and app launch control."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import re
import shutil
import subprocess  # noqa: S404
import sys
import urllib.parse
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import psutil  # type: ignore[import-untyped]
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

from omni_mcp_linux.dbus_bridge import LinuxToolError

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
_LINUX_BROWSER_STEM_MAP: dict[BrowserTarget, frozenset[str]] = {
    BrowserTarget.BRAVE: frozenset({"brave", "brave-browser"}),
    BrowserTarget.CHROME: frozenset({"chrome", "google-chrome", "chromium", "chromium-browser"}),
    BrowserTarget.MSEDGE: frozenset({"msedge", "microsoft-edge", "microsoft-edge-stable"}),
    BrowserTarget.FIREFOX: frozenset({"firefox", "firefox-esr"}),
}
_LINUX_ALL_BROWSER_STEMS: frozenset[str] = frozenset().union(*_LINUX_BROWSER_STEM_MAP.values())
_BLOCKED_LAUNCH_STEMS: frozenset[str] = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "pkexec",
        "runas",
        "gsudo",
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
        "pinentry",
        "ssh-askpass",
    }
)
_PROTECTED_SECURITY_PROCESSES_RE = re.compile(
    r"(?i)\b(?:systemd|dbus-daemon|polkitd|gnome-keyring|keepass|seahorse|"
    r"voiceforegroundservice|omni[-_]?voice|pipewire|crowdstrike|sentinelone)\b"
)
_UNSAVED_STATE_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "code",
        "codium",
        "gedit",
        "kate",
        "mousepad",
        "libreoffice",
        "soffice.bin",
        "firefox",
        "brave",
        "brave-browser",
        "chrome",
        "google-chrome",
        "chromium",
        "pycharm",
    }
)
_TIER_3_UI_CLICK_RE = re.compile(
    r"(?i)\b(?:upi\s+transfer|confirm\s+upi|send\s+money|wire\s+transfer|bank\s+transfer|"
    r"crypto\s+sign|sign\s+transaction|confirm\s+transfer|approve\s+uac|"
    r"user\s+account\s+control|run\s+as\s+administrator|unlock\s+keyring|polkit)\b"
)
_TIER_2_UI_CLICK_RE = re.compile(
    r"(?i)(?:\b(?:send|submit|pay|buy|checkout|delete|transfer|confirm|reply|post|uninstall|"
    r"overwrite)\b|save[-\s]?overwrite)"
)

ALLOWED_APP_ALIASES: dict[str, tuple[str, ...]] = {
    "firefox": ("firefox", "firefox.desktop"),
    "brave": ("brave-browser", "brave"),
    "chrome": ("google-chrome", "chromium", "chromium-browser"),
    "msedge": ("microsoft-edge", "microsoft-edge-stable"),
    "edge": ("microsoft-edge", "microsoft-edge-stable"),
    "chromium": ("chromium", "chromium-browser"),
    "vscode": ("code", "code.desktop"),
    "code": ("code", "code.desktop"),
    "terminal": ("gnome-terminal", "konsole", "kitty", "alacritty", "x-terminal-emulator"),
    "gnome-terminal": ("gnome-terminal",),
    "kitty": ("kitty",),
    "alacritty": ("alacritty",),
    "files": ("nautilus", "dolphin", "thunar"),
    "nautilus": ("nautilus",),
    "calculator": ("gnome-calculator", "kcalc", "galculator"),
    "spotify": ("spotify",),
    "slack": ("slack",),
    "gedit": ("gedit",),
    "kate": ("kate",),
    "camera": ("snapshot", "cheese", "kamoso"),
    "webcam": ("snapshot", "cheese", "kamoso"),
    "settings": ("gnome-control-center", "systemsettings"),
}


class DisplaySessionType(StrEnum):
    """Detected Linux graphical display server session."""

    WAYLAND = "wayland"
    X11 = "x11"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class LinuxWindowSnapshot:
    """Metadata describing a visible top-level Linux window."""

    window_id: str
    pid: int
    title: str
    process_name: str
    bounds: tuple[int, int, int, int]


@dataclass(frozen=True)
class LinuxUiNodeSnapshot:
    """Raw AT-SPI UI accessibility element snapshot prior to masking and quarantine."""

    node_id: str
    role: str
    label: str
    enabled: bool
    bounds: list[int]
    is_password: bool = False


SessionDetector = Callable[[], DisplaySessionType]
PermissionProbe = Callable[[], tuple[bool, str | None]]
ForegroundProvider = Callable[[], tuple[str | None, str | None]]
ForegroundBboxProvider = Callable[
    [], tuple[str | None, str | None, tuple[int, int, int, int] | None]
]
AppLauncher = Callable[[str, list[str]], Awaitable[tuple[int, str | None]]]
WindowLister = Callable[[], list[LinuxWindowSnapshot]]
WindowActor = Callable[[str, str], bool]
AtspiWalker = Callable[[int, int, str | None], list[LinuxUiNodeSnapshot]]
NodeResolver = Callable[[str | None, str | None], tuple[str | None, str | None]]
NodeClicker = Callable[[str | None, str | None, str], tuple[bool, str | None]]
CoordClicker = Callable[[int, int, str], bool]
TabCloser = Callable[[LinuxWindowSnapshot, str], tuple[bool, str | None]]


def detect_display_server(env: Mapping[str, str] | None = None) -> DisplaySessionType:
    """Auto-detect Wayland vs X11 from XDG_SESSION_TYPE, WAYLAND_DISPLAY, and DISPLAY."""
    source = env if env is not None else os.environ
    xdg_type = source.get("XDG_SESSION_TYPE", "").strip().lower()
    if xdg_type == "wayland":
        return DisplaySessionType.WAYLAND
    if xdg_type == "x11":
        return DisplaySessionType.X11
    if source.get("WAYLAND_DISPLAY", "").strip():
        return DisplaySessionType.WAYLAND
    if source.get("DISPLAY", "").strip():
        return DisplaySessionType.X11
    return DisplaySessionType.UNKNOWN


def _normalize_stem(identifier: str) -> str:
    cleaned = identifier.strip().lower().strip("\"'")
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if base.endswith(".desktop"):
        return base[:-8]
    if base.endswith(".exe"):
        return base[:-4]
    return base


def _load_atspi() -> Any | None:
    if sys.platform != "linux":
        return None
    try:
        gi = importlib.import_module("gi")
        require_ver = getattr(gi, "require_version", None)
        if callable(require_ver):
            require_ver("Atspi", "2.0")
        return importlib.import_module("gi.repository.Atspi")
    except Exception as exc:
        _LOGGER.debug("atspi_import_unavailable", error=str(exc))
        return None


def probe_atspi_permission() -> tuple[bool, str | None]:
    """Probe AT-SPI2 accessibility bus availability on Linux."""
    if sys.platform != "linux":
        return False, "Linux AT-SPI2 requires a Linux host."
    atspi = _load_atspi()
    if atspi is None:
        return (
            False,
            "Install python3-gi and gir1.2-atspi-2.0 and enable AT-SPI2 (org.a11y.Bus).",
        )
    try:
        desktop = atspi.get_desktop(0)
        if desktop is None:
            return False, "AT-SPI desktop accessibility tree unavailable."
    except Exception as exc:
        return False, f"AT-SPI accessibility probe failed: {exc}"
    return True, None


def get_foreground_window_bbox(
    session_type: DisplaySessionType | None = None,
) -> tuple[str | None, str | None, tuple[int, int, int, int] | None]:
    """Query active Linux foreground window process, title, and geometry."""
    if sys.platform != "linux":
        return None, None, None
    active_session = session_type or detect_display_server()

    if active_session == DisplaySessionType.X11:
        xdotool = shutil.which("xdotool")
        if xdotool:
            try:
                wid_proc = subprocess.run(  # noqa: S603
                    [xdotool, "getactivewindow"],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                wid = wid_proc.stdout.strip()
                if wid_proc.returncode == 0 and wid:
                    title = subprocess.run(  # noqa: S603
                        [xdotool, "getwindowname", wid],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=1.5,
                    ).stdout.strip()
                    pid_s = subprocess.run(  # noqa: S603
                        [xdotool, "getwindowpid", wid],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=1.5,
                    ).stdout.strip()
                    geom_s = subprocess.run(  # noqa: S603
                        [xdotool, "getwindowgeometry", "--shell", wid],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=1.5,
                    ).stdout
                    proc_name: str | None = None
                    if pid_s.isdigit():
                        try:
                            proc_name = str(psutil.Process(int(pid_s)).name())
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            proc_name = None
                    vals: dict[str, int] = {}
                    for line in geom_s.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            if v.strip().lstrip("-").isdigit():
                                vals[k.strip()] = int(v.strip())
                    if all(k in vals for k in ("X", "Y", "WIDTH", "HEIGHT")):
                        x, y = vals["X"], vals["Y"]
                        bbox = (x, y, x + vals["WIDTH"], y + vals["HEIGHT"])
                        return proc_name, title or None, bbox
                    return proc_name, title or None, None
            except Exception as exc:
                _LOGGER.debug("x11_foreground_probe_failed", error=str(exc))

    if active_session == DisplaySessionType.WAYLAND:
        hyprctl = shutil.which("hyprctl")
        if hyprctl:
            try:
                out = subprocess.run(  # noqa: S603
                    [hyprctl, "activewindow", "-j"],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                if out.returncode == 0 and out.stdout.strip():
                    data = json.loads(out.stdout)
                    win_title: str | None = str(data.get("title") or "") or None
                    proc_cls: str | None = str(data.get("class") or "") or None
                    at = data.get("at", [0, 0])
                    size = data.get("size", [0, 0])
                    bbox = (
                        int(at[0]),
                        int(at[1]),
                        int(at[0]) + int(size[0]),
                        int(at[1]) + int(size[1]),
                    )
                    return proc_cls, win_title, bbox
            except Exception as exc:
                _LOGGER.debug("hyprctl_foreground_probe_failed", error=str(exc))

    return None, None, None


def get_foreground_window_metadata() -> tuple[str | None, str | None]:
    """Query active Linux foreground window process name and title."""
    proc_name, title, _ = get_foreground_window_bbox()
    return proc_name, title


def _default_window_lister() -> list[LinuxWindowSnapshot]:
    if sys.platform != "linux":
        return []
    wmctrl = shutil.which("wmctrl")
    if not wmctrl:
        return []
    try:
        res = subprocess.run(  # noqa: S603
            [wmctrl, "-lpG"],
            check=False,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if res.returncode != 0:
            return []
        windows: list[LinuxWindowSnapshot] = []
        for line in res.stdout.splitlines():
            parts = line.split(None, 8)
            if len(parts) < 9:
                continue
            wid, _desk, pid_s, x_s, y_s, w_s, h_s, _host, title = parts
            pid = int(pid_s) if pid_s.isdigit() else 0
            proc_name = ""
            if pid > 0:
                try:
                    proc_name = str(psutil.Process(pid).name())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = ""
            x, y, w, h = int(x_s), int(y_s), int(w_s), int(h_s)
            windows.append(
                LinuxWindowSnapshot(
                    window_id=wid,
                    pid=pid,
                    title=title.strip(),
                    process_name=proc_name,
                    bounds=(x, y, x + w, y + h),
                )
            )
        return windows
    except Exception as exc:
        _LOGGER.debug("wmctrl_list_failed", error=str(exc))
        return []


def _default_window_actor(window_id: str, action: str) -> bool:
    if sys.platform != "linux":
        return False
    session = detect_display_server()
    if session == DisplaySessionType.X11:
        wmctrl = shutil.which("wmctrl")
        xdotool = shutil.which("xdotool")
        if action == AppFocusAction.FOCUS.value and wmctrl:
            rc = subprocess.run(  # noqa: S603
                [wmctrl, "-i", "-a", window_id], check=False, timeout=2.0
            ).returncode
            return rc == 0
        if action == AppFocusAction.MINIMIZE.value and xdotool:
            rc = subprocess.run(  # noqa: S603
                [xdotool, "windowminimize", window_id], check=False, timeout=2.0
            ).returncode
            return rc == 0
        if action == AppFocusAction.MAXIMIZE.value and wmctrl:
            rc = subprocess.run(  # noqa: S603
                [wmctrl, "-i", "-r", window_id, "-b", "add,maximized_vert,maximized_horz"],
                check=False,
                timeout=2.0,
            ).returncode
            return rc == 0
        if action == AppFocusAction.CLOSE.value and wmctrl:
            rc = subprocess.run(  # noqa: S603
                [wmctrl, "-i", "-c", window_id], check=False, timeout=2.0
            ).returncode
            return rc == 0
    if session == DisplaySessionType.WAYLAND:
        hyprctl = shutil.which("hyprctl")
        if hyprctl and action == AppFocusAction.FOCUS.value:
            rc = subprocess.run(  # noqa: S603
                [hyprctl, "dispatch", "focuswindow", f"address:{window_id}"],
                check=False,
                timeout=2.0,
            ).returncode
            return rc == 0
        swaymsg = shutil.which("swaymsg")
        if swaymsg:
            if action == AppFocusAction.FOCUS.value:
                rc = subprocess.run(  # noqa: S603
                    [swaymsg, f"[con_id={window_id}] focus"], check=False, timeout=2.0
                ).returncode
                return rc == 0
            if action == AppFocusAction.CLOSE.value:
                rc = subprocess.run(  # noqa: S603
                    [swaymsg, f"[con_id={window_id}] kill"], check=False, timeout=2.0
                ).returncode
                return rc == 0
        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Wayland window focus requires Hyprland (hyprctl) or Sway (swaymsg)",
        )
    return False


async def _default_app_launcher(target: str, launch_args: list[str]) -> tuple[int, str | None]:
    if sys.platform != "linux":
        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Linux application launch requires a Linux host",
        )
    if target.endswith(".desktop"):
        gtk_launch = shutil.which("gtk-launch")
        if gtk_launch:
            proc = await asyncio.create_subprocess_exec(
                gtk_launch,
                target,
                *launch_args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            return int(proc.pid), target

    resolved_bin = shutil.which(target) or (target if target == sys.executable else None)
    if resolved_bin:
        proc = await asyncio.create_subprocess_exec(
            resolved_bin,
            *launch_args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        return int(proc.pid), _normalize_stem(target)

    xdg_open = shutil.which("xdg-open")
    if xdg_open and not launch_args:
        proc = await asyncio.create_subprocess_exec(
            xdg_open,
            target,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        return int(proc.pid), target

    raise LinuxToolError(
        ToolErrorCode.TARGET_NOT_FOUND,
        f"Linux application '{target}' could not be resolved on PATH or via gtk-launch",
    )


def _resolve_app_target(app_identifier: str) -> tuple[str, bool]:
    ident_clean = canonicalize_app_alias(app_identifier)
    stem = _normalize_stem(ident_clean)
    if stem in ALLOWED_APP_ALIASES:
        for cand in ALLOWED_APP_ALIASES[stem]:
            if cand == sys.executable or shutil.which(cand):
                return cand, True
        return ALLOWED_APP_ALIASES[stem][0], True

    found = shutil.which(ident_clean)
    if found:
        return found, False
    return ident_clean, False


class LinuxInputController:
    """Implements Wayland/X11 auto-detected app.launch, app.focus, ui.inspect, and ui.click."""

    def __init__(
        self,
        *,
        privacy_filter: PrivacyFilter | None = None,
        session_detector: SessionDetector | None = None,
        foreground_provider: ForegroundProvider | None = None,
        atspi_probe: PermissionProbe | None = None,
        app_launcher: AppLauncher | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        atspi_walker: AtspiWalker | None = None,
        node_resolver: NodeResolver | None = None,
        node_clicker: NodeClicker | None = None,
        coord_clicker: CoordClicker | None = None,
        tab_closer: TabCloser | None = None,
        platform_name: str | None = None,
    ) -> None:
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._session_detector = session_detector or detect_display_server
        self._foreground_provider = foreground_provider or get_foreground_window_metadata
        self._atspi_probe = atspi_probe
        self._app_launcher = app_launcher
        self._window_lister = window_lister
        self._window_actor = window_actor
        self._atspi_walker = atspi_walker
        self._node_resolver = node_resolver
        self._node_clicker = node_clicker
        self._coord_clicker = coord_clicker
        self._tab_closer = tab_closer
        self._platform_name = platform_name or sys.platform
        self._node_cache: dict[str, tuple[LinuxUiNodeSnapshot, object | None]] = {}

    def backend_tool_summary(self) -> dict[str, str]:
        """Return selected Wayland vs X11 backend binaries for diagnostics & parity tests."""
        session = self._session_detector()
        if session == DisplaySessionType.WAYLAND:
            return {
                "session": session.value,
                "coord_tool": "ydotool",
                "clipboard_tool": "wl-copy",
                "capture_tool": "grim",
            }
        if session == DisplaySessionType.X11:
            return {
                "session": session.value,
                "coord_tool": "xdotool",
                "clipboard_tool": "xclip",
                "capture_tool": "scrot",
            }
        return {
            "session": session.value,
            "coord_tool": "xdotool",
            "clipboard_tool": "xclip",
            "capture_tool": "scrot",
        }

    async def _check_atspi_or_platform(self, *, require_custom_driver: bool = True) -> None:
        if self._atspi_probe is not None:
            allowed, hint = await asyncio.to_thread(self._atspi_probe)
            if not allowed:
                raise LinuxToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "Linux AT-SPI2 accessibility bus is required",
                    retryable=False,
                    remediation_hint=hint
                    or "Enable AT-SPI2 accessibility bus (org.a11y.Bus).",
                )
            return

        if self._platform_name != "linux":
            if require_custom_driver:
                raise LinuxToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    "Linux AT-SPI2 / Wayland / X11 input requires a Linux host",
                )
            return

        allowed, hint = await asyncio.to_thread(probe_atspi_permission)
        if not allowed:
            raise LinuxToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "Linux AT-SPI2 accessibility bus is required",
                retryable=False,
                remediation_hint=hint,
            )

    def _default_atspi_walk(
        self, max_depth: int, max_nodes: int, role_filter: str | None
    ) -> list[LinuxUiNodeSnapshot]:
        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "AT-SPI UI inspection is only supported on Linux",
            )
        atspi = _load_atspi()
        if atspi is None:
            raise LinuxToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                "AT-SPI2 Python bindings unavailable",
                remediation_hint="Install python3-gi and gir1.2-atspi-2.0.",
            )

        desktop = atspi.get_desktop(0)
        if desktop is None:
            return []

        results: list[LinuxUiNodeSnapshot] = []
        self._node_cache.clear()
        queue: list[tuple[Any, int]] = []
        for idx in range(int(desktop.get_child_count())):
            app = desktop.get_child_at_index(idx)
            if app is not None:
                queue.append((app, 0))

        filter_norm = role_filter.strip().lower() if role_filter else None
        while queue and len(results) < max_nodes:
            node, depth = queue.pop(0)
            role = str(node.get_role_name() or "unknown")
            label = str(node.get_name() or "")
            is_pw = "password" in role.lower()
            enabled = True
            try:
                state_set = node.get_state_set()
                if state_set is not None:
                    enabled = bool(state_set.contains(atspi.StateType.ENABLED))
            except Exception as exc:
                _LOGGER.debug("atspi_state_query_failed", error=str(exc))

            bounds = [0, 0, 0, 0]
            try:
                comp = node.get_component_iface()
                if comp is not None:
                    ext = comp.get_extents(atspi.CoordType.SCREEN)
                    bounds = [
                        int(ext.x),
                        int(ext.y),
                        int(ext.x + ext.width),
                        int(ext.y + ext.height),
                    ]
            except Exception:
                bounds = [0, 0, 0, 0]

            if not filter_norm or filter_norm in role.lower():
                node_id = f"atspi_{len(results)}"
                snap = LinuxUiNodeSnapshot(
                    node_id=node_id,
                    role=role,
                    label=label,
                    enabled=enabled,
                    bounds=bounds,
                    is_password=is_pw,
                )
                results.append(snap)
                self._node_cache[node_id] = (snap, node)

            if depth < max_depth:
                try:
                    for c_idx in range(int(node.get_child_count())):
                        child = node.get_child_at_index(c_idx)
                        if child is not None:
                            queue.append((child, depth + 1))
                except Exception as exc:
                    _LOGGER.debug("atspi_children_query_failed", error=str(exc))

        return results

    def _default_node_click(
        self, node_id: str | None, label_query: str | None, _click_type: str
    ) -> tuple[bool, str | None]:
        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "AT-SPI node click is only supported on Linux",
            )
        target_entry: tuple[LinuxUiNodeSnapshot, object | None] | None = None
        if node_id and node_id in self._node_cache:
            target_entry = self._node_cache[node_id]
        elif label_query:
            needle = label_query.strip().lower()
            for snap, acc_obj in self._node_cache.values():
                if needle in snap.label.lower() and snap.label.strip():
                    target_entry = (snap, acc_obj)
                    break
        if target_entry is not None and target_entry[1] is not None:
            snap, acc_obj = target_entry
            try:
                action_iface = getattr(acc_obj, "get_action_iface", lambda: None)()
                if action_iface is not None:
                    return bool(action_iface.do_action(0)), snap.label
            except Exception as exc:
                _LOGGER.debug("atspi_do_action_failed", error=str(exc))
        return False, None

    def _default_coord_click(self, x: int, y: int, click_type: str) -> bool:
        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux coordinate click requires a Linux host",
            )
        session = self._session_detector()
        if session == DisplaySessionType.WAYLAND:
            ydotool = shutil.which("ydotool")
            if not ydotool:
                raise LinuxToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "ydotool not found for Wayland coordinate click",
                    remediation_hint="Install ydotool and configure /dev/uinput udev access.",
                )
            subprocess.run(  # noqa: S603
                [ydotool, "mousemove", "--absolute", "-x", str(x), "-y", str(y)],
                check=False,
                timeout=2.0,
            )
            btn_code = "0xC1" if click_type == ClickType.RIGHT.value else "0xC0"
            ydotool_cmd = [ydotool, "click"]
            if click_type == ClickType.DOUBLE.value:
                ydotool_cmd.extend(["--repeat", "2"])
            ydotool_cmd.append(btn_code)
            rc = subprocess.run(  # noqa: S603
                ydotool_cmd, check=False, timeout=2.0
            ).returncode
            return rc == 0

        xdotool = shutil.which("xdotool")
        if not xdotool:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "xdotool not found for X11 coordinate click",
            )
        btn = "3" if click_type == ClickType.RIGHT.value else "1"
        repeat = "2" if click_type == ClickType.DOUBLE.value else "1"
        rc = subprocess.run(  # noqa: S603
            [xdotool, "mousemove", str(x), str(y), "click", "--repeat", repeat, btn],
            check=False,
            timeout=2.0,
        ).returncode
        return rc == 0

    async def app_launch(self, params: AppLaunchInput) -> AppLaunchOutput:
        """Safely launch an allowlisted Linux application without shell invocation."""
        ident = params.app_identifier.strip()
        if (
            "\x00" in ident
            or ".." in ident
            or ident.startswith(("\\\\", "//"))
            or _SHELL_METACHAR_RE.search(ident)
        ):
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Unsafe application identifier path or shell metacharacters rejected",
            )
        stem = _normalize_stem(ident)
        if stem in _BLOCKED_LAUNCH_STEMS:
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 elevated or credential application: {ident!r}",
            )
        for arg in params.launch_args:
            arg_err = validate_launch_arg_safety(arg, exec_stem=stem)
            if arg_err is not None or _DANGEROUS_ARG_RE.search(arg):
                raise LinuxToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    arg_err or "Blocked Tier-3 dangerous launch argument or shell metacharacters",
                )

        target_app, is_allowlisted = _resolve_app_target(ident)
        if not is_allowlisted and not params.confirmation_nonce:
            raise LinuxToolError(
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
                        await asyncio.to_thread(actor, win.window_id, AppFocusAction.FOCUS.value)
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
        """Focus, minimize, maximize, or gracefully close a Linux window."""
        query = params.target_query.strip()
        if params.action == AppFocusAction.CLOSE and _PROTECTED_SECURITY_PROCESSES_RE.search(query):
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 termination of protected security/voice service: {query!r}",
            )

        if self._window_lister is None and self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux window management requires a Linux host",
            )

        lister = self._window_lister or _default_window_lister
        windows = await asyncio.to_thread(lister)
        needle = query.lower()
        matched: LinuxWindowSnapshot | None = None
        for win in windows:
            if needle in win.title.lower() or needle in win.process_name.lower():
                matched = win
                break

        if matched is None:
            raise LinuxToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"No visible window matched '{params.target_query}'",
                retryable=False,
            )

        proc_stem = _normalize_stem(matched.process_name)
        if params.action == AppFocusAction.CLOSE:
            if _PROTECTED_SECURITY_PROCESSES_RE.search(matched.process_name):
                raise LinuxToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    f"Blocked Tier-3 close on protected process '{matched.process_name}'",
                )
            if proc_stem in _UNSAVED_STATE_PROCESS_STEMS and not params.confirmation_nonce:
                raise LinuxToolError(
                    ToolErrorCode.POLICY_TIER_2_REQUIRED,
                    f"Closing '{matched.title}' may discard unsaved work; confirm first",
                    retryable=True,
                )

        actor = self._window_actor or _default_window_actor
        applied = await asyncio.to_thread(actor, matched.window_id, params.action.value)
        return AppFocusOutput(
            applied=bool(applied),
            action=params.action.value,
            matched_window_title=matched.title,
            matched_process=matched.process_name,
        )

    async def ui_inspect(self, params: UiInspectInput) -> UiInspectOutput:
        """Inspect active window AT-SPI tree after fail-closed PrivacyFilter check."""
        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise LinuxToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                privacy.reason,
                retryable=False,
                remediation_hint="Switch away from sensitive windows before inspecting UI.",
            )

        await self._check_atspi_or_platform(require_custom_driver=self._atspi_walker is None)
        walker = self._atspi_walker or self._default_atspi_walk
        raw_nodes = await asyncio.to_thread(
            walker, params.max_depth, params.max_nodes, params.role_filter
        )
        if self._atspi_walker is not None:
            self._node_cache = {snap.node_id: (snap, None) for snap in raw_nodes}
        elements: list[UiElementNode] = []
        for snap in raw_nodes[: params.max_nodes]:
            is_pw = snap.is_password or "password" in snap.role.lower()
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
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Blocked Tier-3 financial transfer, crypto signing, or Polkit click target",
            )
        if _TIER_2_UI_CLICK_RE.search(label) and not has_nonce:
            raise LinuxToolError(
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

        walker: AtspiWalker | None = self._atspi_walker
        if walker is None and self._platform_name == "linux":
            walker = self._default_atspi_walk

        if walker is not None:
            nodes = await asyncio.to_thread(walker, 6, 150, None)
            if self._atspi_walker is not None:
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
        """Invoke AT-SPI node or Wayland/X11 coordinates with Tier-2/3 guards."""
        if params.node_id is None and params.label_query is None and params.coordinates is None:
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Provide at least one of nodeId, labelQuery, or coordinates",
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        if not (proc_name and proc_name.strip()) and not (window_title and window_title.strip()):
            raise LinuxToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Foreground window identity unavailable; fail-closed privacy block applied",
            )
        priv = self._privacy_filter.check_partial_metadata(proc_name, window_title)
        if not priv.allowed:
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 ui.click inside sensitive window: {priv.reason}",
            )

        has_nonce = bool(params.confirmation_nonce)
        if params.label_query:
            self._enforce_click_label_policy(params.label_query, has_nonce=has_nonce)

        if self._atspi_probe is not None:
            allowed, hint = await asyncio.to_thread(self._atspi_probe)
            if not allowed:
                raise LinuxToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "Linux AT-SPI2 accessibility bus is required",
                    retryable=False,
                    remediation_hint=hint or "Enable AT-SPI2 accessibility bus (org.a11y.Bus).",
                )

        resolved_node_id = params.node_id
        if params.node_id is not None or params.label_query is not None:
            if (
                self._atspi_probe is None
                and self._atspi_walker is None
                and self._node_resolver is None
                and self._platform_name == "linux"
            ):
                await self._check_atspi_or_platform(require_custom_driver=True)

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
        await self._check_atspi_or_platform(require_custom_driver=not has_custom_clicker)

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
            raise LinuxToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                "Target accessibility element could not be resolved",
            )

        if params.coordinates is not None:
            coord_clicker = self._coord_clicker or self._default_coord_click
            x, y = params.coordinates[0], params.coordinates[1]
            clicked = await asyncio.to_thread(coord_clicker, x, y, params.click_type.value)
            if not clicked:
                raise LinuxToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Coordinate click failed at ({x}, {y})",
                )
            return UiClickOutput(
                clicked=True,
                resolved_label=params.label_query,
                method_used=UiClickMethod.COORDINATE_FALLBACK,
            )

        raise LinuxToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            "Target accessibility element could not be resolved",
        )

    @staticmethod
    def _validate_browser_query(raw_value: str | None, field_name: str) -> str:
        if raw_value is None or not raw_value.strip():
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                f"Missing required parameter '{field_name}'",
            )
        cleaned = raw_value.strip()
        if (
            any(ch in cleaned for ch in ("\x00", "\r", "\n"))
            or "$(" in cleaned
            or _BROWSER_DANGEROUS_QUERY_RE.search(cleaned)
        ):
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 unsafe scheme, SSRF host, or injection inside '{field_name}'",
            )
        return cleaned

    @staticmethod
    def _browser_from_process_name(proc_name: str, fallback: BrowserTarget) -> BrowserTarget:
        stem = _normalize_stem(proc_name)
        for target, stems in _LINUX_BROWSER_STEM_MAP.items():
            if stem in stems:
                return target
        return fallback

    async def _dispatch_linux_hotkey(self, combo: str) -> None:
        session = self._session_detector()
        xdotool = shutil.which("xdotool")
        wtype = shutil.which("wtype")
        if session != DisplaySessionType.WAYLAND and xdotool:
            proc = await asyncio.create_subprocess_exec(
                xdotool,
                "key",
                "--clearmodifiers",
                combo,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
            return
        if wtype and combo.startswith("ctrl+"):
            key_name = combo.split("+", 1)[1]
            proc = await asyncio.create_subprocess_exec(
                wtype,
                "-M",
                "ctrl",
                "-k",
                key_name,
                "-m",
                "ctrl",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
            return
        if xdotool:
            proc = await asyncio.create_subprocess_exec(
                xdotool,
                "key",
                "--clearmodifiers",
                combo,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
            return
        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Browser hotkey automation on Linux requires xdotool (X11) or wtype (Wayland)",
        )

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
            _LINUX_BROWSER_STEM_MAP[params.browser]
            if params.browser is not None
            else _LINUX_ALL_BROWSER_STEMS
        )
        candidates = [win for win in windows if _normalize_stem(win.process_name) in target_stems]
        if not candidates:
            raise LinuxToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                "No open browser window found",
                retryable=False,
            )

        allowed: list[tuple[LinuxWindowSnapshot, BrowserTarget]] = []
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
            raise LinuxToolError(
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
            atspi_matched_label: str | None = None
            if not title_matches and self._atspi_walker is not None and needle:
                nodes = await asyncio.to_thread(self._atspi_walker, 0, win.pid, None)
                for node in nodes:
                    if node.role.lower() in {"page tab", "tab", "page_tab"}:
                        low_lbl = node.label.lower()
                        if needle in low_lbl and (not extra_needle or extra_needle in low_lbl):
                            atspi_matched_label = node.label
                            break
            if not title_matches and atspi_matched_label is None:
                continue

            actor = self._window_actor or _default_window_actor
            await asyncio.to_thread(actor, win.window_id, AppFocusAction.FOCUS.value)
            if params.action == BrowserControlAction.CLOSE_TAB and params.tab_index is not None:
                await self._dispatch_linux_hotkey(f"ctrl+{params.tab_index}")
            await self._dispatch_linux_hotkey("ctrl+w")
            closed_label = atspi_matched_label or win.title
            return BrowserControlOutput(
                executed=True,
                action=params.action.value,
                browser=resolved_browser.value,
                target_url=None,
                detail=sanitize_plain_text(f"Closed tab: {closed_label}", max_chars=200),
            )

        raise LinuxToolError(
            ToolErrorCode.TARGET_NOT_FOUND,
            not_found_msg,
            retryable=False,
        )

    async def browser_control(self, params: BrowserControlInput) -> BrowserControlOutput:
        """Execute validated browser.control actions cleanly on Linux (X11/Wayland)."""
        target_browser = params.browser or BrowserTarget.BRAVE
        if params.url is not None and params.url.strip():
            if params.action == BrowserControlAction.NEW_PRIVATE_WINDOW:
                raise LinuxToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Blocked Tier-3 non-blank URL target in new_private_window",
                )
            try:
                validate_youtube_url(params.url)
            except ValueError as exc:
                raise LinuxToolError(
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
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "youtube_search_play requires 'query' or 'url'",
            )
        if params.action == BrowserControlAction.YOUTUBE_CONTROL and params.youtube_command is None:
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "youtube_control requires 'youtubeCommand'",
            )
        if params.action == BrowserControlAction.SWITCH_TAB and (
            params.tab_query is None
            and params.tab_index is None
            and params.tab_direction is None
        ):
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "switch_tab requires 'tabQuery', 'tabIndex', or 'tabDirection'",
            )

        close_actions = {
            BrowserControlAction.CLOSE_TAB,
            BrowserControlAction.CLOSE_YOUTUBE_TAB,
        }
        has_custom_tab_driver = params.action in close_actions and self._tab_closer is not None
        if self._platform_name != "linux" and not has_custom_tab_driver:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux browser automation requires a Linux host",
            )

        if params.action in close_actions:
            return await self._close_browser_tab(params)

        bin_candidates = {
            BrowserTarget.BRAVE: ("brave-browser", "brave"),
            BrowserTarget.CHROME: ("google-chrome", "chromium", "chromium-browser"),
            BrowserTarget.MSEDGE: ("microsoft-edge", "microsoft-edge-stable"),
            BrowserTarget.FIREFOX: ("firefox",),
        }[target_browser]
        browser_bin = next(
            (shutil.which(cand) for cand in bin_candidates if shutil.which(cand)),
            None,
        )

        if params.action == BrowserControlAction.YOUTUBE_SEARCH_PLAY:
            if not browser_bin:
                raise LinuxToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Browser executable for '{target_browser.value}' was not found",
                )
            if params.url and params.url.strip():
                target_url = validate_youtube_url(params.url)
            else:
                q_enc = urllib.parse.quote_plus(str(params.query or "").strip())
                target_url = f"https://www.youtube.com/results?search_query={q_enc}"
            await asyncio.create_subprocess_exec(
                browser_bin,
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
                detail=f"Opened YouTube in {target_browser.value}",
            )

        if params.action == BrowserControlAction.NEW_PRIVATE_WINDOW:
            if not browser_bin:
                raise LinuxToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Browser executable for '{target_browser.value}' was not found",
                )
            flag_map = {
                BrowserTarget.BRAVE: "--incognito",
                BrowserTarget.CHROME: "--incognito",
                BrowserTarget.MSEDGE: "--inprivate",
                BrowserTarget.FIREFOX: "-private-window",
            }
            await asyncio.create_subprocess_exec(
                browser_bin,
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
                detail=f"Opened blank private window in {target_browser.value}",
            )

        xdotool = shutil.which("xdotool")
        if not xdotool:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Browser hotkey automation on Linux requires xdotool under X11",
            )
        proc_name, win_title = await asyncio.to_thread(self._foreground_provider)
        priv = self._privacy_filter.check_partial_metadata(proc_name, win_title)
        if not priv.allowed:
            raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, priv.reason)

        _key_map = {
            "play_pause": "k",
            "fullscreen": "f",
            "theater": "t",
            "mute": "m",
            "captions": "c",
            "skip_forward": "l",
            "skip_backward": "j",
            "next_video": "shift+N",
            "prev_video": "shift+P",
        }
        if params.action == BrowserControlAction.YOUTUBE_CONTROL and params.youtube_command:
            shortcut_combo = _key_map[params.youtube_command.value]
        elif params.action == BrowserControlAction.REOPEN_CLOSED_TAB:
            shortcut_combo = "ctrl+shift+T"
        elif params.action == BrowserControlAction.OPEN_BOOKMARKS:
            shortcut_combo = "ctrl+shift+O"
        elif params.action == BrowserControlAction.OPEN_HISTORY:
            shortcut_combo = "ctrl+h"
        elif params.action == BrowserControlAction.SWITCH_TAB:
            if params.tab_index is not None:
                shortcut_combo = f"ctrl+{params.tab_index}"
            elif params.tab_direction == TabSwitchDirection.PREV:
                shortcut_combo = "ctrl+shift+Tab"
            else:
                shortcut_combo = "ctrl+Tab"
        else:
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                f"Unsupported browser.control action: {params.action.value}",
            )

        proc = await asyncio.create_subprocess_exec(
            xdotool,
            "key",
            "--clearmodifiers",
            shortcut_combo,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()
        return BrowserControlOutput(
            executed=True,
            action=params.action.value,
            browser=target_browser.value,
            target_url=None,
            detail=f"Dispatched {shortcut_combo} to {target_browser.value}",
        )

    async def input_dictate(self, params: InputDictateInput) -> InputDictateOutput:
        """Type Unicode dictation safely on Linux after terminal/password/privacy checks."""
        clean_text = sanitize_dictation_text(params.text, max_chars=1000)
        if not clean_text:
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Dictation text became empty after control sanitization",
            )
        if self._platform_name != "linux":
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
                raise LinuxToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, hint_block)
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux Unicode dictation requires a Linux host",
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        block_reason = check_dictation_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            raise LinuxToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, block_reason)

        wtype_bin = shutil.which("wtype")
        xdotool_bin = shutil.which("xdotool")
        if not wtype_bin and not xdotool_bin:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux dictation requires wtype (Wayland) or xdotool (X11)",
            )
        if wtype_bin:
            proc_type = await asyncio.create_subprocess_exec(
                wtype_bin,
                "--",
                clean_text,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc_type.wait()
            if params.press_enter:
                proc_ret = await asyncio.create_subprocess_exec(
                    wtype_bin,
                    "-k",
                    "Return",
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await proc_ret.wait()
        elif xdotool_bin is not None:
            proc_type = await asyncio.create_subprocess_exec(
                xdotool_bin,
                "type",
                "--clearmodifiers",
                "--delay",
                "2",
                "--",
                clean_text,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc_type.wait()
            if params.press_enter:
                proc_ret = await asyncio.create_subprocess_exec(
                    xdotool_bin,
                    "key",
                    "--clearmodifiers",
                    "Return",
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await proc_ret.wait()
        return InputDictateOutput(
            typed=True,
            char_count=len(clean_text),
            pressed_enter=params.press_enter,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Focused Field", max_chars=200),
        )

    async def input_shortcut(self, params: InputShortcutInput) -> InputShortcutOutput:
        """Dispatch universal Linux keyboard shortcut via wtype (Wayland) or xdotool (X11)."""
        if self._platform_name != "linux":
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
                raise LinuxToolError(code, hint_block)
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux OS shortcut injection requires a Linux host",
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
                raise LinuxToolError(code, hint_block)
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
            raise LinuxToolError(code, block_reason)

        shortcut_map: dict[ShortcutAction, tuple[str, tuple[str, ...], str]] = {
            ShortcutAction.ALT_TAB: ("Alt+Tab", ("alt",), "Tab"),
            ShortcutAction.PREV_WINDOW: ("Alt+Shift+Tab", ("alt", "shift"), "Tab"),
            ShortcutAction.SNAP_LEFT: ("Super+Left", ("super",), "Left"),
            ShortcutAction.SNAP_RIGHT: ("Super+Right", ("super",), "Right"),
            ShortcutAction.MAXIMIZE_WINDOW: ("Super+Up", ("super",), "Up"),
            ShortcutAction.MINIMIZE_WINDOW: ("Super+Down", ("super",), "Down"),
            ShortcutAction.SHOW_DESKTOP: ("Ctrl+Alt+D", ("ctrl", "alt"), "d"),
            ShortcutAction.TASK_VIEW: ("Super", (), "Super_L"),
            ShortcutAction.VIRTUAL_DESKTOP_NEXT: ("Ctrl+Alt+Right", ("ctrl", "alt"), "Right"),
            ShortcutAction.VIRTUAL_DESKTOP_PREV: ("Ctrl+Alt+Left", ("ctrl", "alt"), "Left"),
            ShortcutAction.NEW_VIRTUAL_DESKTOP: ("Ctrl+Alt+Down", ("ctrl", "alt"), "Down"),
            ShortcutAction.COPY: ("Ctrl+C", ("ctrl",), "c"),
            ShortcutAction.PASTE: ("Ctrl+V", ("ctrl",), "v"),
            ShortcutAction.CUT: ("Ctrl+X", ("ctrl",), "x"),
            ShortcutAction.SELECT_ALL: ("Ctrl+A", ("ctrl",), "a"),
            ShortcutAction.UNDO: ("Ctrl+Z", ("ctrl",), "z"),
            ShortcutAction.REDO: ("Ctrl+Y", ("ctrl",), "y"),
            ShortcutAction.FIND: ("Ctrl+F", ("ctrl",), "f"),
            ShortcutAction.SAVE: ("Ctrl+S", ("ctrl",), "s"),
            ShortcutAction.ESCAPE: ("Escape", (), "Escape"),
            ShortcutAction.ENTER: ("Return", (), "Return"),
            ShortcutAction.DELETE_SELECTION: ("Delete", (), "Delete"),
            ShortcutAction.PAGE_UP: ("Page_Up", (), "Page_Up"),
            ShortcutAction.PAGE_DOWN: ("Page_Down", (), "Page_Down"),
            ShortcutAction.HOME: ("Home", (), "Home"),
            ShortcutAction.END: ("End", (), "End"),
            ShortcutAction.BACK: ("Alt+Left", ("alt",), "Left"),
            ShortcutAction.FORWARD: ("Alt+Right", ("alt",), "Right"),
            ShortcutAction.ZOOM_IN: ("Ctrl++", ("ctrl",), "plus"),
            ShortcutAction.ZOOM_OUT: ("Ctrl+-", ("ctrl",), "minus"),
            ShortcutAction.ZOOM_RESET: ("Ctrl+0", ("ctrl",), "0"),
        }
        label, mods, keysym = shortcut_map[params.action]
        xdotool_bin = shutil.which("xdotool")
        wtype_bin = shutil.which("wtype")

        if wtype_bin and (not xdotool_bin or bool(os.environ.get("WAYLAND_DISPLAY"))):
            wtype_mod_map = {"alt": "alt", "ctrl": "ctrl", "shift": "shift", "super": "logo"}
            wtype_mods = [wtype_mod_map[m] for m in mods if m in wtype_mod_map]
            cmd_args: list[str] = [wtype_bin]
            for mod in wtype_mods:
                cmd_args.extend(["-M", mod])
            for _ in range(params.repeat):
                cmd_args.extend(["-k", keysym])
            for mod in reversed(wtype_mods):
                cmd_args.extend(["-m", mod])
            proc = await asyncio.create_subprocess_exec(
                *cmd_args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
        elif xdotool_bin:
            if mods and params.repeat > 1:
                xdotool_mod_keys = {
                    "alt": "Alt_L",
                    "ctrl": "Control_L",
                    "shift": "Shift_L",
                    "super": "Super_L",
                }
                seq_args: list[str] = [xdotool_bin]
                for mod in mods:
                    seq_args.extend(["keydown", xdotool_mod_keys[mod]])
                for _ in range(params.repeat):
                    seq_args.extend(["key", keysym])
                for mod in reversed(mods):
                    seq_args.extend(["keyup", xdotool_mod_keys[mod]])
                proc = await asyncio.create_subprocess_exec(
                    *seq_args,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
            else:
                shortcut_combo = "+".join([*mods, keysym]) if mods else keysym
                proc = await asyncio.create_subprocess_exec(
                    xdotool_bin,
                    "key",
                    "--clearmodifiers",
                    "--repeat",
                    str(params.repeat),
                    shortcut_combo,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
            await proc.wait()
        else:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux OS shortcut injection requires xdotool (X11) or wtype (Wayland)",
            )

        return InputShortcutOutput(
            executed=True,
            action=params.action.value,
            shortcut_used=label,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            repeat_count=params.repeat,
        )

    async def input_scroll(self, params: InputScrollInput) -> InputScrollOutput:
        """Dispatch smooth mouse wheel scroll on Linux via xdotool after privacy checks."""
        if self._platform_name != "linux":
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
                raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, hint_block)
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux mouse wheel scroll requires a Linux host",
            )

        if params.target_app_hint:
            hint_block = check_scroll_target_safety(
                self._privacy_filter,
                None,
                None,
                target_app_hint=params.target_app_hint,
            )
            if hint_block is not None:
                raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, hint_block)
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
            raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, block_reason)

        xdotool_bin = shutil.which("xdotool")
        if not xdotool_bin:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux pointer wheel scrolling requires xdotool under X11/XWayland",
            )

        coords_used: list[int] | None = None
        if params.coordinates is not None:
            x, y = int(params.coordinates[0]), int(params.coordinates[1])
            coords_used = [x, y]
            move_proc = await asyncio.create_subprocess_exec(
                xdotool_bin,
                "mousemove",
                "--sync",
                str(x),
                str(y),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await move_proc.wait()

        button_map = {
            ScrollDirection.UP: "4",
            ScrollDirection.DOWN: "5",
            ScrollDirection.LEFT: "6",
            ScrollDirection.RIGHT: "7",
        }
        proc = await asyncio.create_subprocess_exec(
            xdotool_bin,
            "click",
            "--repeat",
            str(params.amount),
            button_map[params.direction],
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

        return InputScrollOutput(
            scrolled=True,
            direction=params.direction.value,
            amount=params.amount,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            coordinates_used=coords_used,
        )

    async def screen_find_text(self, params: ScreenFindTextInput) -> ScreenFindTextOutput:
        """Locate visible words on Linux via AT-SPI walk (or tesseract) and optionally click."""
        has_custom = self._atspi_walker is not None
        if not has_custom and self._platform_name != "linux":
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
                raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, priv_hint)
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux screen text recognition requires a Linux host",
            )

        if params.target_app_hint:
            hint_block = check_scroll_target_safety(
                self._privacy_filter,
                None,
                None,
                target_app_hint=params.target_app_hint,
            )
            if hint_block is not None:
                raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, hint_block)
            await self.app_focus(
                AppFocusInput(target_query=params.target_app_hint, action=AppFocusAction.FOCUS)
            )

        proc_name, window_title = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise LinuxToolError(ToolErrorCode.PRIVACY_REDACTED, privacy.reason)

        nodes = (
            await asyncio.to_thread(self._atspi_walker, 8, 150, None)
            if self._atspi_walker is not None
            else await asyncio.to_thread(self._default_atspi_walk, 8, 150, None)
        )

        q_clean = " ".join(params.query.strip().split())
        q_cmp = q_clean if params.match_case else q_clean.lower()
        raw_hits: list[tuple[int, LinuxUiNodeSnapshot, tuple[int, int, int, int]]] = []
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
                raise LinuxToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Could not find text '{params.query}' on Linux screen",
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
                    raise LinuxToolError(
                        ToolErrorCode.POLICY_TIER_3_BLOCKED,
                        "Blocked Tier-3 financial transfer, crypto signing, or UAC click target",
                    )
                if TIER_2_UI_CLICK_RE.search(candidate_txt) and not params.confirmation_nonce:
                    raise LinuxToolError(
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
                raise LinuxToolError(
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
        """Locate Search input or Find bar in active Linux window and enter search query."""
        clean_query = sanitize_dictation_text(params.query, max_chars=256)
        if not clean_query:
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Search query became empty after control sanitization",
            )
        has_custom = self._atspi_walker is not None
        if not has_custom and self._platform_name != "linux":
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
                raise LinuxToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, hint_block)
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux in-screen search requires a Linux host",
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
            raise LinuxToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, block_reason)

        strategy = "find_in_page_shortcut"
        resolved_control: str | None = "Find Bar (Ctrl+F)"

        if params.mode != UiSearchMode.FIND_IN_PAGE:
            nodes = (
                await asyncio.to_thread(self._atspi_walker, 8, 150, None)
                if self._atspi_walker is not None
                else await asyncio.to_thread(self._default_atspi_walk, 8, 150, None)
            )
            search_re = re.compile(r"(?i)\b(?:search|find|filter|lookup)\b")
            candidates = [
                n
                for n in nodes
                if not n.is_password
                and n.enabled
                and len(n.bounds) == 4
                and n.bounds[2] > n.bounds[0]
                and (
                    "text" in n.role.lower()
                    or "entry" in n.role.lower()
                    or "search" in n.role.lower()
                )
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
                raise LinuxToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    "No Search input box found in active Linux window",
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
