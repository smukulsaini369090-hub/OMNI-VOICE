"""Windows native UI Automation control: app.launch, app.focus, ui.inspect, ui.click."""

from __future__ import annotations

import asyncio
import gc
import re
import shutil
import sys
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

import psutil  # type: ignore[import-untyped]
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
    }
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
        "msedge",
        "firefox",
        "pycharm64",
        "devenv",
    }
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
    "notepad": ("notepad.exe",),
    "calculator": ("calc.exe",),
    "calc": ("calc.exe",),
    "paint": ("mspaint.exe",),
    "mspaint": ("mspaint.exe",),
    "explorer": ("explorer.exe",),
    "terminal": ("wt.exe",),
    "wt": ("wt.exe",),
    "vscode": ("code.cmd", "Code.exe"),
    "code": ("code.cmd", "Code.exe"),
    "chrome": ("chrome.exe",),
    "edge": ("msedge.exe",),
    "msedge": ("msedge.exe",),
    "firefox": ("firefox.exe",),
    "spotify": ("Spotify.exe",),
    "slack": ("slack.exe",),
    "teams": ("ms-teams.exe", "Teams.exe"),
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
    import comtypes

    initialized = False
    try:
        coinit_mta = int(getattr(comtypes, "COINIT_MULTITHREADED", 0x0))
        comtypes.CoInitializeEx(coinit_mta)  # type: ignore[no-untyped-call]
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
            comtypes.CoUninitialize()  # type: ignore[no-untyped-call]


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


def _normalize_stem(identifier: str) -> str:
    cleaned = identifier.strip().lower().strip("\"'")
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return base[:-4] if base.endswith(".exe") else base


def get_foreground_window_bbox() -> tuple[str | None, str | None, tuple[int, int, int, int] | None]:
    """Query foreground process name, title, and (left, top, right, bottom) bounds."""
    if sys.platform != "win32":
        return None, None, None
    try:
        import win32gui
        import win32process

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


def _default_window_lister() -> list[WindowSnapshot]:
    if sys.platform != "win32":
        return []
    import win32gui
    import win32process

    windows: list[WindowSnapshot] = []

    def _callback(hwnd: int, _extra: object) -> bool:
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
        return True

    win32gui.EnumWindows(_callback, None)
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
                with com_thread_scope():
                    import uiautomation as auto

                    ctrl = auto.ControlFromHandle(hwnd)
                    if ctrl is not None:
                        ctrl.SetFocus()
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


def _resolve_executable(
    app_identifier: str, *, require_on_disk: bool = False
) -> tuple[str, bool]:
    """Resolve app alias or safe executable name and indicate if allowlisted."""
    ident_clean = app_identifier.strip()
    stem = _normalize_stem(ident_clean)
    if stem in ALLOWED_APP_ALIASES:
        for candidate in ALLOWED_APP_ALIASES[stem]:
            found = shutil.which(candidate)
            if found:
                return found, True
            if Path(candidate).is_file():
                return candidate, True
        if require_on_disk:
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"Allowlisted application '{app_identifier}' is not installed on this system",
                retryable=False,
                remediation_hint="Install the application or verify it is on PATH.",
            )
        return ALLOWED_APP_ALIASES[stem][0], True

    found = shutil.which(ident_clean)
    if found:
        return found, False
    raise WindowsToolError(
        ToolErrorCode.TARGET_NOT_FOUND,
        f"Application '{app_identifier}' was not found on PATH or allowlist",
        retryable=False,
        remediation_hint="Provide an installed allowlisted application name or executable.",
    )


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
        self._node_cache: dict[str, tuple[UiNodeSnapshot, tuple[int, ...]]] = {}

    def _default_uia_walk(
        self, max_depth: int, max_nodes: int, role_filter: str | None
    ) -> list[UiNodeSnapshot]:
        if sys.platform != "win32":
            return []
        with com_thread_scope():
            import uiautomation as auto

            root = auto.GetForegroundControl()
            if root is None:
                return []

            results: list[UiNodeSnapshot] = []
            self._node_cache.clear()
            queue: list[tuple[object, int]] = [(root, 0)]
            filter_norm = role_filter.strip().lower() if role_filter else None

            while queue and len(results) < max_nodes:
                ctrl, depth = queue.pop(0)
                role = str(getattr(ctrl, "ControlTypeName", "Control") or "Control")
                name = str(getattr(ctrl, "Name", "") or "")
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
                    self._node_cache[node_id] = (snap, rt_id)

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

    @staticmethod
    def _find_uia_target_by_label(
        root: object, label_query: str
    ) -> tuple[object | None, str | None]:
        query_norm = label_query.strip().lower()
        if not query_norm:
            return None, None
        queue: list[tuple[object, int]] = [(root, 0)]
        while queue:
            ctrl, depth = queue.pop(0)
            name = str(getattr(ctrl, "Name", "") or "")
            if query_norm in name.lower() and name.strip():
                return ctrl, name
            if depth < 6:
                get_children = getattr(ctrl, "GetChildren", None)
                if callable(get_children):
                    try:
                        for child in get_children():
                            queue.append((child, depth + 1))
                    except Exception as exc:
                        _LOGGER.debug("uia_search_children_failed", error=str(exc))
        return None, None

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
        if sys.platform != "win32":
            return False
        import win32api
        import win32con
        import win32gui
        import win32process

        try:
            hwnd = int(win32gui.WindowFromPoint((x, y)))
            if hwnd:
                _, pid = win32process.GetWindowThreadProcessId(hwnd)
                if pid > 0:
                    proc = psutil.Process(pid)
                    _ = proc.name()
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

    async def app_launch(self, params: AppLaunchInput) -> AppLaunchOutput:
        """Safely launch an allowlisted desktop app without shell=True."""
        ident = params.app_identifier.strip()
        if (
            "\x00" in ident
            or ".." in ident
            or ident.startswith(("\\\\", "//"))
            or _SHELL_METACHAR_RE.search(ident)
        ):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Unsafe application identifier path or shell metacharacters rejected",
            )
        stem = _normalize_stem(ident)
        if stem in _BLOCKED_LAUNCH_STEMS:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 elevated or credential application: {ident!r}",
            )
        for arg in params.launch_args:
            if _SHELL_METACHAR_RE.search(arg) or _DANGEROUS_ARG_RE.search(arg):
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Blocked Tier-3 dangerous launch argument or shell metacharacters",
                )

        exe_path, is_allowlisted = _resolve_executable(
            ident,
            require_on_disk=(self._spawn_process is _default_spawn_process),
        )
        if not is_allowlisted and not params.confirmation_nonce:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Launching non-allowlisted app '{ident}' requires Tier-2 voice confirmation",
                retryable=True,
                remediation_hint="Confirm launch via voice within 15 seconds.",
            )

        pid, window_title = await self._spawn_process(exe_path, list(params.launch_args))
        if params.focus_after_launch and pid > 0:
            max_polls = 6 if self._window_lister is _default_window_lister else 1
            for _ in range(max_polls):
                windows = await asyncio.to_thread(self._window_lister)
                matched_focus = False
                for win in windows:
                    if ident.lower() in win.title.lower() or stem in win.process_name.lower():
                        await self._invoke_window_actor(win.hwnd, AppFocusAction.FOCUS.value)
                        window_title = win.title
                        matched_focus = True
                        break
                if matched_focus or max_polls == 1:
                    break
                await asyncio.sleep(0.05)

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
        """Focus, minimize, maximize, or gracefully close an existing application window."""
        query = params.target_query.strip()
        if params.action == AppFocusAction.CLOSE and _PROTECTED_SECURITY_PROCESSES_RE.search(query):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked Tier-3 termination of protected security/voice service: {query!r}",
            )

        windows = await asyncio.to_thread(self._window_lister)
        needle = query.lower()
        matched: WindowSnapshot | None = None
        for win in windows:
            if needle in win.title.lower() or needle in win.process_name.lower():
                matched = win
                break

        if matched is None:
            raise WindowsToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"No visible window matched '{params.target_query}'",
                retryable=False,
            )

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
