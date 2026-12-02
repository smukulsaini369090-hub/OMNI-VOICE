"""Windows native Control Center & Quick Settings driver (PyWinRT Radios + Win+A UIA)."""

from __future__ import annotations

import asyncio
import ctypes
import gc
import importlib
import os
import re
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final

import structlog
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    ControlCenterAction,
    ControlCenterTarget,
    ControlToggleSnapshot,
    ControlToggleState,
    SystemControlCenterInput,
    SystemControlCenterOutput,
)

from omni_mcp_windows.navigation import (
    VK_ESCAPE,
    VK_LWIN,
    ShortcutKeyStep,
    send_shortcut_steps_win32,
)
from omni_mcp_windows.uia_control import WindowsToolError, com_thread_scope

_LOGGER = structlog.get_logger(__name__)

SAFE_MS_SETTINGS_URIS: Final[dict[ControlCenterTarget, str]] = {
    ControlCenterTarget.ALL_STATUS: "ms-settings:",
    ControlCenterTarget.WIFI: "ms-settings:network-wifi",
    ControlCenterTarget.BLUETOOTH: "ms-settings:bluetooth",
    ControlCenterTarget.AIRPLANE_MODE: "ms-settings:network-airplanemode",
    ControlCenterTarget.HOTSPOT: "ms-settings:network-mobilehotspot",
    ControlCenterTarget.MOBILE_DATA: "ms-settings:network-cellular",
    ControlCenterTarget.NIGHT_LIGHT: "ms-settings:nightlight",
    ControlCenterTarget.BATTERY_SAVER: "ms-settings:batterysaver",
    ControlCenterTarget.DND: "ms-settings:quiethours",
    ControlCenterTarget.LOCATION: "ms-settings:privacy-location",
    ControlCenterTarget.ROTATION_LOCK: "ms-settings:display",
    ControlCenterTarget.CAST: "ms-settings:connecteddevices",
    ControlCenterTarget.DARK_THEME: "ms-settings:colors",
    ControlCenterTarget.FLASHLIGHT: "ms-settings:",
}

_SAFE_MS_SETTINGS_RE = re.compile(r"^ms-settings:[a-z0-9-]*$")

_QS_TILE_ALIASES: Final[dict[ControlCenterTarget, tuple[str, ...]]] = {
    ControlCenterTarget.WIFI: ("Wi-Fi", "WiFi", "Internet"),
    ControlCenterTarget.BLUETOOTH: ("Bluetooth",),
    ControlCenterTarget.AIRPLANE_MODE: ("Airplane mode", "Flight mode"),
    ControlCenterTarget.HOTSPOT: ("Mobile hotspot", "Hotspot"),
    ControlCenterTarget.MOBILE_DATA: ("Cellular", "Mobile data"),
    ControlCenterTarget.NIGHT_LIGHT: ("Night light", "Night Light"),
    ControlCenterTarget.BATTERY_SAVER: ("Energy saver", "Battery saver", "Power saver"),
    ControlCenterTarget.DND: ("Do not disturb", "Focus assist", "Focus"),
    ControlCenterTarget.LOCATION: ("Location",),
    ControlCenterTarget.ROTATION_LOCK: ("Rotation lock",),
    ControlCenterTarget.CAST: ("Cast",),
}

_WINRT_RADIO_KIND_MAP: Final[dict[int, str]] = {
    1: "wifi",
    2: "mobile_broadband",
    3: "bluetooth",
    4: "fm",
}


@dataclass(frozen=True)
class QuickSettingsOutcome:
    """Result from inspecting or clicking a Windows Quick Settings tile via UIA."""

    ok: bool
    state: ControlToggleState
    changed: bool
    already_in_state: bool
    detail: str


RadioReader = Callable[[], Awaitable[dict[str, ControlToggleState]]]
RadioSetter = Callable[[str, bool], Awaitable[bool]]
TetheringReader = Callable[[], Awaitable[ControlToggleState]]
TetheringSetter = Callable[[bool], Awaitable[bool]]
ToggleStateReader = Callable[[], ControlToggleState]
QuickSettingsExecutor = Callable[
    [ControlCenterTarget, ControlCenterAction],
    Awaitable[QuickSettingsOutcome] | QuickSettingsOutcome,
]
UriOpener = Callable[[str], None]


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_ubyte),
        ("BatteryFlag", ctypes.c_ubyte),
        ("BatteryLifePercent", ctypes.c_ubyte),
        ("SystemStatusFlag", ctypes.c_ubyte),
        ("BatteryLifeTime", ctypes.c_ulong),
        ("BatteryFullLifeTime", ctypes.c_ulong),
    ]


def _winrt_radios_available() -> bool:
    if sys.platform != "win32":
        return False
    try:
        importlib.import_module("winrt.windows.devices.radios")
        return True
    except Exception:  # noqa: BLE001
        return False


async def _default_radio_reader() -> dict[str, ControlToggleState]:
    if sys.platform != "win32":
        return {}
    try:
        radios_mod: Any = importlib.import_module("winrt.windows.devices.radios")
        radios = await radios_mod.Radio.get_radios_async()
        out: dict[str, ControlToggleState] = {}
        for radio in radios:
            kind_int = int(radio.kind)
            key = _WINRT_RADIO_KIND_MAP.get(kind_int)
            if not key:
                continue
            state_int = int(radio.state)
            if state_int == 1:
                out[key] = ControlToggleState.ON
            elif state_int in (2, 3):
                out[key] = ControlToggleState.OFF
            else:
                out.setdefault(key, ControlToggleState.UNKNOWN)
        return out
    except Exception as exc:  # noqa: BLE001
        _LOGGER.debug("windows.winrt_radio_read_failed", error=str(exc))
        return {}


async def _default_radio_setter(kind: str, turn_on: bool) -> bool:
    if sys.platform != "win32":
        return False
    target_kind = {"wifi": 1, "mobile_broadband": 2, "bluetooth": 3}.get(kind)
    if target_kind is None:
        return False
    try:
        radios_mod: Any = importlib.import_module("winrt.windows.devices.radios")
        access = await radios_mod.Radio.request_access_async()
        if int(access) != 1:
            return False
        radios = await radios_mod.Radio.get_radios_async()
        desired = radios_mod.RadioState.ON if turn_on else radios_mod.RadioState.OFF
        matched = False
        for radio in radios:
            if int(radio.kind) == target_kind:
                matched = True
                status = await radio.set_state_async(desired)
                if int(status) != 1:
                    return False
        return matched
    except Exception as exc:  # noqa: BLE001
        _LOGGER.debug("windows.winrt_radio_set_failed", kind=kind, error=str(exc))
        return False


async def _default_tethering_reader() -> ControlToggleState:
    if sys.platform != "win32":
        return ControlToggleState.UNKNOWN
    try:
        conn_mod: Any = importlib.import_module("winrt.windows.networking.connectivity")
        teth_mod: Any = importlib.import_module("winrt.windows.networking.networkoperators")
        profile = conn_mod.NetworkInformation.get_internet_connection_profile()
        if profile is None:
            return ControlToggleState.UNAVAILABLE
        mgr = teth_mod.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        op_int = int(mgr.tethering_operational_state)
        if op_int == 1:
            return ControlToggleState.ON
        if op_int == 2:
            return ControlToggleState.OFF
        if op_int == 3:
            return ControlToggleState.PARTIAL
        return ControlToggleState.UNKNOWN
    except Exception as exc:  # noqa: BLE001
        _LOGGER.debug("windows.winrt_tethering_read_failed", error=str(exc))
        return ControlToggleState.UNKNOWN


async def _default_tethering_setter(turn_on: bool) -> bool:
    if sys.platform != "win32":
        return False
    try:
        conn_mod: Any = importlib.import_module("winrt.windows.networking.connectivity")
        teth_mod: Any = importlib.import_module("winrt.windows.networking.networkoperators")
        profile = conn_mod.NetworkInformation.get_internet_connection_profile()
        if profile is None:
            return False
        mgr = teth_mod.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        op_res = await (mgr.start_tethering_async() if turn_on else mgr.stop_tethering_async())
        return int(op_res.status) == 0
    except Exception as exc:  # noqa: BLE001
        _LOGGER.debug("windows.winrt_tethering_set_failed", error=str(exc))
        return False


def _default_battery_saver_reader() -> ControlToggleState:
    if sys.platform != "win32":
        return ControlToggleState.UNKNOWN
    try:
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return ControlToggleState.UNKNOWN
        sps = _SYSTEM_POWER_STATUS()
        if not windll.kernel32.GetSystemPowerStatus(ctypes.byref(sps)):
            return ControlToggleState.UNKNOWN
        return ControlToggleState.ON if int(sps.SystemStatusFlag) == 1 else ControlToggleState.OFF
    except Exception:  # noqa: BLE001
        return ControlToggleState.UNKNOWN


def _default_dark_theme_reader() -> ControlToggleState:
    if sys.platform != "win32":
        return ControlToggleState.UNKNOWN
    try:
        winreg: Any = importlib.import_module("winreg")
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
        return ControlToggleState.ON if int(val) == 0 else ControlToggleState.OFF
    except Exception:  # noqa: BLE001
        return ControlToggleState.UNKNOWN


def _default_night_light_reader() -> ControlToggleState:
    if sys.platform != "win32":
        return ControlToggleState.UNKNOWN
    try:
        winreg: Any = importlib.import_module("winreg")
        subkey = (
            r"Software\Microsoft\Windows\CurrentVersion\CloudStore\Store\DefaultAccount"
            r"\Current\default$windows.data.bluelightreduction.bluelightreductionstate"
            r"\windows.data.bluelightreduction.bluelightreductionstate"
        )
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            raw, _ = winreg.QueryValueEx(key, "Data")
        if isinstance(raw, (bytes, bytearray)) and len(raw) >= 19:
            # CloudStore bluelightreduction header toggles active state at offset 18 (0x15 vs 0x13)
            # and Windows 11 inserts 0x10 0x00 at bytes 23:25 when Night Light is enabled.
            if raw[18] == 0x15:
                return ControlToggleState.ON
            if raw[18] == 0x13:
                return ControlToggleState.OFF
            if len(raw) >= 25 and bytes(raw[23:25]) == b"\x10\x00":
                return ControlToggleState.ON
            if len(raw) >= 25 and bytes(raw[19:23]) == b"\x43\x42\x01\x00":
                return ControlToggleState.OFF
        return ControlToggleState.UNKNOWN
    except Exception:
        return ControlToggleState.UNKNOWN


def _suppress_uiautomation_file_log(auto_mod: Any) -> None:
    """Disable uiautomation's default @AutomationLog.txt file logger."""
    logger_cls: Any = getattr(auto_mod, "Logger", None)
    if logger_cls is None:
        return
    set_log_file = getattr(logger_cls, "SetLogFile", None)
    if callable(set_log_file):
        set_log_file("")
    if getattr(logger_cls, "FilePath", None):
        logger_cls.FilePath = ""


def _get_toggle_pattern(control: Any, auto_mod: Any | None = None) -> Any:
    get_toggle = getattr(control, "GetTogglePattern", None)
    if callable(get_toggle):
        pat = get_toggle()
        if pat is not None:
            return pat
    get_pattern = getattr(control, "GetPattern", None)
    pattern_ids = getattr(auto_mod, "PatternId", None) if auto_mod is not None else None
    toggle_pat_id = getattr(pattern_ids, "TogglePattern", None)
    if callable(get_pattern) and toggle_pat_id is not None:
        return get_pattern(toggle_pat_id)
    return None


def _get_invoke_pattern(control: Any, auto_mod: Any | None = None) -> Any:
    get_invoke = getattr(control, "GetInvokePattern", None)
    if callable(get_invoke):
        pat = get_invoke()
        if pat is not None:
            return pat
    get_pattern = getattr(control, "GetPattern", None)
    pattern_ids = getattr(auto_mod, "PatternId", None) if auto_mod is not None else None
    invoke_pat_id = getattr(pattern_ids, "InvokePattern", None)
    if callable(get_pattern) and invoke_pat_id is not None:
        return get_pattern(invoke_pat_id)
    return None


def _has_non_zero_bounds(control: Any) -> bool:
    rect: Any = getattr(control, "BoundingRectangle", None)
    if rect is None:
        return False
    if isinstance(rect, tuple) and len(rect) == 4:
        left, top, right, bottom = rect
        return bool(int(right) > int(left) and int(bottom) > int(top))
    width_attr = getattr(rect, "width", None)
    height_attr = getattr(rect, "height", None)
    if width_attr is not None and height_attr is not None:
        width = int(width_attr() if callable(width_attr) else width_attr)
        height = int(height_attr() if callable(height_attr) else height_attr)
        return width > 0 and height > 0
    left_attr = getattr(rect, "left", None)
    top_attr = getattr(rect, "top", None)
    right_attr = getattr(rect, "right", None)
    bottom_attr = getattr(rect, "bottom", None)
    if (
        left_attr is not None
        and top_attr is not None
        and right_attr is not None
        and bottom_attr is not None
    ):
        return bool(int(right_attr) > int(left_attr) and int(bottom_attr) > int(top_attr))
    return False


def _read_uia_toggle_state(control: Any, auto_mod: Any | None = None) -> ControlToggleState:
    pat: Any = None
    try:
        pat = _get_toggle_pattern(control, auto_mod)
        if pat is not None:
            t_state = int(getattr(pat, "ToggleState", -1))
            if t_state == 1:
                return ControlToggleState.ON
            if t_state == 0:
                return ControlToggleState.OFF
    except Exception as exc:
        _LOGGER.debug("windows.uia_toggle_state_unavailable", error=str(exc))
    finally:
        if pat is not None:
            del pat
    return ControlToggleState.UNKNOWN


def _find_quick_settings_panel(root: Any) -> Any:
    for child in root.GetChildren():
        name = str(getattr(child, "Name", "") or "")
        low = name.lower()
        if "quick settings" in low or "control center" in low or "action center" in low:
            return child
    return None


def _is_control_enabled_and_focusable(control: Any) -> bool:
    return bool(getattr(control, "IsEnabled", True)) and bool(
        getattr(control, "IsKeyboardFocusable", True)
    )


def _resolve_toggle_descendant(
    container: Any, auto_mod: Any
) -> tuple[Any | None, Any | None]:
    """Return (ready_toggle_ctrl, fallback_toggle_ctrl) inside a matched tile container."""
    toggle_pat = _get_toggle_pattern(container, auto_mod)
    if toggle_pat is not None:
        del toggle_pat
        if _is_control_enabled_and_focusable(container):
            return container, container
        return None, container

    desc_stack: list[Any] = list(container.GetChildren())
    visited = 0
    unready_match: Any = None
    try:
        while desc_stack and visited < 32:
            desc = desc_stack.pop(0)
            visited += 1
            desc_pat = _get_toggle_pattern(desc, auto_mod)
            if desc_pat is not None:
                del desc_pat
                if _is_control_enabled_and_focusable(desc):
                    return desc, desc
                if unready_match is None:
                    unready_match = desc
            for sub in desc.GetChildren():
                desc_stack.append(sub)
        return None, unready_match
    finally:
        desc_stack.clear()


def _find_ready_quick_settings_tile(
    panel: Any, aliases_low: tuple[str, ...], auto_mod: Any
) -> tuple[Any | None, Any | None]:
    """Search Quick Settings panel via BFS for an enabled, focusable, actionable tile."""
    stack: list[Any] = [panel]
    visited = 0
    best_unready: Any = None
    try:
        while stack and visited < 250:
            cur = stack.pop(0)
            visited += 1
            c_name = str(getattr(cur, "Name", "") or "").strip()
            c_low = c_name.lower()
            if c_low and any(c_low == a or c_low.startswith(a) for a in aliases_low):
                ready_toggle, any_toggle = _resolve_toggle_descendant(cur, auto_mod)
                if ready_toggle is not None:
                    return ready_toggle, ready_toggle
                if any_toggle is not None:
                    if best_unready is None:
                        best_unready = any_toggle
                else:
                    if _is_control_enabled_and_focusable(cur):
                        if _has_non_zero_bounds(cur):
                            return cur, cur
                        inv_pat = _get_invoke_pattern(cur, auto_mod)
                        if inv_pat is not None:
                            del inv_pat
                            return cur, cur
                    if best_unready is None:
                        best_unready = cur
            for sub in cur.GetChildren():
                stack.append(sub)
        return None, best_unready
    finally:
        stack.clear()


def _default_quick_settings_sync(
    target: ControlCenterTarget, action: ControlCenterAction
) -> QuickSettingsOutcome:
    if sys.platform != "win32":
        return QuickSettingsOutcome(
            ok=False,
            state=ControlToggleState.UNAVAILABLE,
            changed=False,
            already_in_state=False,
            detail="Windows Quick Settings UIA requires win32 host.",
        )
    aliases = _QS_TILE_ALIASES.get(target, ())
    if not aliases:
        return QuickSettingsOutcome(
            ok=False,
            state=ControlToggleState.UNAVAILABLE,
            changed=False,
            already_in_state=False,
            detail=f"No Quick Settings tile mapping for '{target.value}'.",
        )

    def _press_escape() -> None:
        send_shortcut_steps_win32(
            [
                ShortcutKeyStep(vk=VK_ESCAPE, is_key_up=False),
                ShortcutKeyStep(vk=VK_ESCAPE, is_key_up=True),
            ]
        )

    with com_thread_scope():
        auto: Any = importlib.import_module("uiautomation")
        _suppress_uiautomation_file_log(auto)
        aliases_low = tuple(a.lower() for a in aliases)
        root: Any = auto.GetRootControl()
        panel: Any = None
        found_ctrl: Any = None
        last_candidate: Any = None
        toggle_pattern: Any = None
        invoke_pattern: Any = None
        try:
            panel = _find_quick_settings_panel(root)
            if panel is None:
                # Open Windows 11 Quick Settings flyout via Win+A only if not already open.
                send_shortcut_steps_win32(
                    [
                        ShortcutKeyStep(vk=VK_LWIN, is_key_up=False),
                        ShortcutKeyStep(vk=ord("A"), is_key_up=False),
                        ShortcutKeyStep(vk=ord("A"), is_key_up=True),
                        ShortcutKeyStep(vk=VK_LWIN, is_key_up=True),
                    ]
                )

            poll_deadline = time.monotonic() + 1.5
            while True:
                if panel is None:
                    panel = _find_quick_settings_panel(root)
                if panel is not None:
                    found_ctrl, cand = _find_ready_quick_settings_tile(panel, aliases_low, auto)
                    if cand is not None:
                        last_candidate = cand
                    if found_ctrl is not None:
                        break
                if time.monotonic() >= poll_deadline:
                    break
                time.sleep(0.06)

            if panel is None:
                return QuickSettingsOutcome(
                    ok=False,
                    state=ControlToggleState.UNKNOWN,
                    changed=False,
                    already_in_state=False,
                    detail="Windows Quick Settings panel did not open.",
                )

            if found_ctrl is None:
                if action == ControlCenterAction.STATUS and last_candidate is not None:
                    status_state = _read_uia_toggle_state(last_candidate, auto)
                    _press_escape()
                    return QuickSettingsOutcome(
                        ok=True,
                        state=status_state,
                        changed=False,
                        already_in_state=False,
                        detail=f"{aliases[0]} is currently {status_state.value}.",
                    )
                _press_escape()
                if last_candidate is not None:
                    before_state = _read_uia_toggle_state(last_candidate, auto)
                    return QuickSettingsOutcome(
                        ok=False,
                        state=before_state,
                        changed=False,
                        already_in_state=False,
                        detail=(
                            f"Quick Settings tile '{aliases[0]}' did not become "
                            "enabled/actionable before timeout."
                        ),
                    )
                return QuickSettingsOutcome(
                    ok=False,
                    state=ControlToggleState.UNAVAILABLE,
                    changed=False,
                    already_in_state=False,
                    detail=f"Quick Settings tile '{aliases[0]}' is unavailable or hidden.",
                )

            before_state = _read_uia_toggle_state(found_ctrl, auto)
            if action == ControlCenterAction.STATUS:
                _press_escape()
                return QuickSettingsOutcome(
                    ok=True,
                    state=before_state,
                    changed=False,
                    already_in_state=False,
                    detail=f"{aliases[0]} is currently {before_state.value}.",
                )

            desired = (
                ControlToggleState.ON
                if action == ControlCenterAction.ON
                else ControlToggleState.OFF
                if action == ControlCenterAction.OFF
                else (
                    ControlToggleState.OFF
                    if before_state == ControlToggleState.ON
                    else ControlToggleState.ON
                )
            )
            if (
                action in (ControlCenterAction.ON, ControlCenterAction.OFF)
                and before_state == desired
            ):
                _press_escape()
                return QuickSettingsOutcome(
                    ok=True,
                    state=before_state,
                    changed=False,
                    already_in_state=True,
                    detail=f"{aliases[0]} is already {before_state.value}.",
                )

            invoked = False
            toggle_pattern = _get_toggle_pattern(found_ctrl, auto)
            if toggle_pattern is not None:
                try:
                    toggle_pattern.Toggle(waitTime=0.1)
                except TypeError:
                    toggle_pattern.Toggle()
                invoked = True
            elif _has_non_zero_bounds(found_ctrl):
                found_ctrl.Click(simulateMove=False)
                invoked = True
            else:
                invoke_pattern = _get_invoke_pattern(found_ctrl, auto)
                if invoke_pattern is not None:
                    try:
                        invoke_pattern.Invoke(waitTime=0.1)
                    except TypeError:
                        invoke_pattern.Invoke()
                    invoked = True

            if not invoked:
                _press_escape()
                return QuickSettingsOutcome(
                    ok=False,
                    state=before_state,
                    changed=False,
                    already_in_state=False,
                    detail=(
                        f"Quick Settings tile '{aliases[0]}' cannot be toggled "
                        "(no TogglePattern and non-clickable bounds)."
                    ),
                )

            after_deadline = time.monotonic() + 0.6
            after_state = _read_uia_toggle_state(found_ctrl, auto)
            while after_state != desired:
                if time.monotonic() >= after_deadline:
                    break
                time.sleep(0.06)
                after_state = _read_uia_toggle_state(found_ctrl, auto)

            _press_escape()
            if after_state == desired:
                return QuickSettingsOutcome(
                    ok=True,
                    state=after_state,
                    changed=(after_state != before_state),
                    already_in_state=False,
                    detail=f"{aliases[0]} set to {after_state.value} via Quick Settings.",
                )
            return QuickSettingsOutcome(
                ok=False,
                state=after_state,
                changed=False,
                already_in_state=False,
                detail=(
                    f"{aliases[0]} remained {after_state.value} after Quick Settings toggle "
                    f"(expected {desired.value})."
                ),
            )
        finally:
            del invoke_pattern
            del toggle_pattern
            del last_candidate
            del found_ctrl
            del panel
            del root
            gc.collect(0)


def _default_uri_opener(uri: str) -> None:
    if sys.platform != "win32":
        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "ms-settings: launch requires a Windows host.",
        )
    if not _SAFE_MS_SETTINGS_RE.fullmatch(uri) or uri not in SAFE_MS_SETTINGS_URIS.values():
        raise WindowsToolError(
            ToolErrorCode.POLICY_TIER_3_BLOCKED,
            f"Blocked non-allowlisted Windows Settings URI: {uri!r}",
        )
    startfile = getattr(os, "startfile", None)
    if not callable(startfile):
        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "os.startfile unavailable on current runtime.",
        )
    startfile(uri)


class WindowsControlCenterController:
    """Async Windows Control Panel & Quick Settings controller with PyWinRT + Win+A UIA."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        radio_reader: RadioReader | None = None,
        radio_setter: RadioSetter | None = None,
        tethering_reader: TetheringReader | None = None,
        tethering_setter: TetheringSetter | None = None,
        battery_saver_reader: ToggleStateReader | None = None,
        night_light_reader: ToggleStateReader | None = None,
        dark_theme_reader: ToggleStateReader | None = None,
        quick_settings_executor: QuickSettingsExecutor | None = None,
        uri_opener: UriOpener | None = None,
    ) -> None:
        self._platform_name = platform_name or sys.platform
        self._radio_reader = radio_reader or _default_radio_reader
        self._radio_setter = radio_setter or _default_radio_setter
        self._tethering_reader = tethering_reader or _default_tethering_reader
        self._tethering_setter = tethering_setter or _default_tethering_setter
        self._battery_saver_reader = battery_saver_reader or _default_battery_saver_reader
        self._night_light_reader = night_light_reader or _default_night_light_reader
        self._dark_theme_reader = dark_theme_reader or _default_dark_theme_reader
        self._qs_executor = quick_settings_executor
        self._uri_opener = uri_opener or _default_uri_opener

    async def _invoke_qs(
        self, target: ControlCenterTarget, action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        if self._qs_executor is not None:
            res = self._qs_executor(target, action)
            if isinstance(res, QuickSettingsOutcome):
                return res
            return await res
        if self._platform_name != "win32":
            return QuickSettingsOutcome(
                ok=False,
                state=ControlToggleState.UNAVAILABLE,
                changed=False,
                already_in_state=False,
                detail="Windows Quick Settings UIA requires win32 host.",
            )
        return await asyncio.to_thread(_default_quick_settings_sync, target, action)

    async def _collect_all_status(self) -> SystemControlCenterOutput:
        radios = await self._radio_reader()
        tethering = await self._tethering_reader()
        battery_saver = await asyncio.to_thread(self._battery_saver_reader)
        night_light = await asyncio.to_thread(self._night_light_reader)
        dark_theme = await asyncio.to_thread(self._dark_theme_reader)

        wifi_state = radios.get("wifi", ControlToggleState.UNKNOWN)
        bt_state = radios.get("bluetooth", ControlToggleState.UNKNOWN)
        mobile_present = "mobile_broadband" in radios
        mobile_state = (
            radios["mobile_broadband"] if mobile_present else ControlToggleState.UNAVAILABLE
        )
        if wifi_state == ControlToggleState.OFF and bt_state == ControlToggleState.OFF:
            airplane_state = ControlToggleState.UNKNOWN
        elif wifi_state == ControlToggleState.ON or bt_state == ControlToggleState.ON:
            airplane_state = ControlToggleState.OFF
        else:
            airplane_state = ControlToggleState.UNKNOWN

        toggles = [
            ControlToggleSnapshot(
                target=ControlCenterTarget.WIFI,
                state=wifi_state,
                supported="wifi" in radios or _winrt_radios_available(),
                method_used="winrt_radio",
                detail=f"Wi-Fi radio is {wifi_state.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.BLUETOOTH,
                state=bt_state,
                supported="bluetooth" in radios or _winrt_radios_available(),
                method_used="winrt_radio",
                detail=f"Bluetooth radio is {bt_state.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.AIRPLANE_MODE,
                state=airplane_state,
                supported=True,
                method_used="win_quick_settings_uia",
                detail=f"Airplane mode appears {airplane_state.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.HOTSPOT,
                state=tethering,
                supported=tethering != ControlToggleState.UNAVAILABLE,
                method_used="winrt_tethering",
                detail=f"Mobile hotspot is {tethering.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.MOBILE_DATA,
                state=mobile_state,
                supported=mobile_present,
                method_used="winrt_radio",
                detail=(
                    f"Cellular data is {mobile_state.value}."
                    if mobile_present
                    else "HARDWARE_UNAVAILABLE: No cellular WWAN radio adapter present."
                ),
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.NIGHT_LIGHT,
                state=night_light,
                supported=True,
                method_used="win_quick_settings_uia",
                detail=f"Night light is {night_light.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.BATTERY_SAVER,
                state=battery_saver,
                supported=True,
                method_used="win_power_status",
                detail=f"Battery saver is {battery_saver.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.DND,
                state=ControlToggleState.UNKNOWN,
                supported=True,
                method_used="win_quick_settings_uia",
                detail="Do Not Disturb is controlled via Quick Settings.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.DARK_THEME,
                state=dark_theme,
                supported=True,
                method_used="win_personalize_read",
                detail=f"App dark theme is {dark_theme.value}.",
            ),
            ControlToggleSnapshot(
                target=ControlCenterTarget.FLASHLIGHT,
                state=ControlToggleState.UNAVAILABLE,
                supported=False,
                method_used="none",
                detail="HARDWARE_UNAVAILABLE: Desktop Windows has no camera torch API.",
            ),
        ]
        summary = (
            f"Wi-Fi {wifi_state.value}, Bluetooth {bt_state.value}, "
            f"Battery saver {battery_saver.value}."
        )
        return SystemControlCenterOutput(
            executed=True,
            changed=False,
            already_in_state=False,
            target=ControlCenterTarget.ALL_STATUS.value,
            action=ControlCenterAction.STATUS.value,
            state=ControlToggleState.ON,
            method_used="winrt_and_system_status",
            detail=summary,
            toggles=toggles,
            settings_uri_opened=None,
        )

    async def execute(self, params: SystemControlCenterInput) -> SystemControlCenterOutput:
        """Inspect or safely mutate Windows Control Panel & Quick Settings state."""
        target = params.target
        action = params.action

        if target == ControlCenterTarget.ALL_STATUS and action == ControlCenterAction.STATUS:
            return await self._collect_all_status()

        if action == ControlCenterAction.OPEN_SETTINGS:
            uri = SAFE_MS_SETTINGS_URIS[target]
            await asyncio.to_thread(self._uri_opener, uri)
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=ControlToggleState.UNKNOWN,
                method_used="win_settings_uri",
                detail=f"Opened Windows Settings ({uri}).",
                toggles=[],
                settings_uri_opened=uri,
            )

        if target == ControlCenterTarget.FLASHLIGHT:
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                (
                    "HARDWARE_UNAVAILABLE: System flashlight torch control is not available on "
                    "desktop Windows."
                ),
            )

        # Native PyWinRT Wi-Fi / Bluetooth / Mobile Data radios
        if target in {
            ControlCenterTarget.WIFI,
            ControlCenterTarget.BLUETOOTH,
            ControlCenterTarget.MOBILE_DATA,
        }:
            kind_key = (
                "mobile_broadband" if target == ControlCenterTarget.MOBILE_DATA else target.value
            )
            radios = await self._radio_reader()
            if target == ControlCenterTarget.MOBILE_DATA and kind_key not in radios:
                raise WindowsToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    (
                        "HARDWARE_UNAVAILABLE: No cellular WWAN radio adapter present on this "
                        "Windows device."
                    ),
                    remediation_hint=(
                        "Use Mobile Data on a device with cellular hardware or Android companion."
                    ),
                )
            cur_state = radios.get(kind_key, ControlToggleState.UNKNOWN)
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur_state,
                    method_used="winrt_radio",
                    detail=f"{target.value.replace('_', ' ').title()} is {cur_state.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )

            want_on = (
                True
                if action == ControlCenterAction.ON
                else False
                if action == ControlCenterAction.OFF
                else (cur_state != ControlToggleState.ON)
            )
            desired_state = ControlToggleState.ON if want_on else ControlToggleState.OFF
            if (
                action in {ControlCenterAction.ON, ControlCenterAction.OFF}
                and cur_state == desired_state
            ):
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=True,
                    target=target.value,
                    action=action.value,
                    state=cur_state,
                    method_used="winrt_radio",
                    detail=(
                        f"{target.value.replace('_', ' ').title()} is already {cur_state.value}."
                    ),
                    toggles=[],
                    settings_uri_opened=None,
                )
            if await self._radio_setter(kind_key, want_on):
                return SystemControlCenterOutput(
                    executed=True,
                    changed=True,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=desired_state,
                    method_used="winrt_radio",
                    detail=(
                        f"{target.value.replace('_', ' ').title()} turned {desired_state.value}."
                    ),
                    toggles=[],
                    settings_uri_opened=None,
                )
            # Fall back to Win+A Quick Settings UIA when WinRT returns denied/false
            qs_out = await self._invoke_qs(target, action)
            if qs_out.ok:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=qs_out.changed,
                    already_in_state=qs_out.already_in_state,
                    target=target.value,
                    action=action.value,
                    state=qs_out.state,
                    method_used="win_quick_settings_uia",
                    detail=qs_out.detail,
                    toggles=[],
                    settings_uri_opened=None,
                )
            raise WindowsToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                qs_out.detail or f"Could not toggle {target.value} via WinRT or Quick Settings.",
                remediation_hint="Try action='open_settings' to adjust this toggle manually.",
            )

        # Native PyWinRT Hotspot / Tethering
        if target == ControlCenterTarget.HOTSPOT:
            cur_tether = await self._tethering_reader()
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur_tether,
                    method_used="winrt_tethering",
                    detail=f"Mobile hotspot is {cur_tether.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            want_on = (
                True
                if action == ControlCenterAction.ON
                else False
                if action == ControlCenterAction.OFF
                else (cur_tether != ControlToggleState.ON)
            )
            desired_state = ControlToggleState.ON if want_on else ControlToggleState.OFF
            if (
                action in {ControlCenterAction.ON, ControlCenterAction.OFF}
                and cur_tether == desired_state
            ):
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=True,
                    target=target.value,
                    action=action.value,
                    state=cur_tether,
                    method_used="winrt_tethering",
                    detail=f"Mobile hotspot is already {cur_tether.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            if cur_tether != ControlToggleState.UNAVAILABLE and await self._tethering_setter(
                want_on
            ):
                return SystemControlCenterOutput(
                    executed=True,
                    changed=True,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=desired_state,
                    method_used="winrt_tethering",
                    detail=f"Mobile hotspot turned {desired_state.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            qs_out = await self._invoke_qs(target, action)
            if qs_out.ok:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=qs_out.changed,
                    already_in_state=qs_out.already_in_state,
                    target=target.value,
                    action=action.value,
                    state=qs_out.state,
                    method_used="win_quick_settings_uia",
                    detail=qs_out.detail,
                    toggles=[],
                    settings_uri_opened=None,
                )
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Mobile hotspot requires an active shareable internet connection and adapter.",
                remediation_hint="Use action='open_settings' to configure Mobile Hotspot.",
            )

        # Dark Theme (read-only status; safe open_settings without modifying registry directly)
        if target == ControlCenterTarget.DARK_THEME:
            cur_dark = await asyncio.to_thread(self._dark_theme_reader)
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur_dark,
                    method_used="win_personalize_read",
                    detail=f"Dark theme is {cur_dark.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            desired_dark = (
                ControlToggleState.ON
                if action == ControlCenterAction.ON
                else ControlToggleState.OFF
                if action == ControlCenterAction.OFF
                else (
                    ControlToggleState.OFF
                    if cur_dark == ControlToggleState.ON
                    else ControlToggleState.ON
                )
            )
            if (
                action in {ControlCenterAction.ON, ControlCenterAction.OFF}
                and cur_dark == desired_dark
            ):
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=True,
                    target=target.value,
                    action=action.value,
                    state=cur_dark,
                    method_used="win_personalize_read",
                    detail=f"Dark theme is already {cur_dark.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                (
                    "Windows restricts programmatic theme registry writes; use "
                    "action='open_settings' (ms-settings:colors)."
                ),
                remediation_hint=(
                    "Call system.control_center with target='dark_theme' and "
                    "action='open_settings'."
                ),
            )

        # Airplane Mode, Night Light, Battery Saver, DND, Location, Rotation Lock, Cast via UIA
        known_state: ControlToggleState | None = None
        if target == ControlCenterTarget.BATTERY_SAVER:
            known_state = await asyncio.to_thread(self._battery_saver_reader)
        elif target == ControlCenterTarget.NIGHT_LIGHT:
            known_state = await asyncio.to_thread(self._night_light_reader)

        if action == ControlCenterAction.STATUS and known_state in {
            ControlToggleState.ON,
            ControlToggleState.OFF,
        }:
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=known_state,
                method_used=(
                    "win_power_status"
                    if target == ControlCenterTarget.BATTERY_SAVER
                    else "win_nightlight_read"
                ),
                detail=f"{target.value.replace('_', ' ').title()} is {known_state.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        if (
            action in {ControlCenterAction.ON, ControlCenterAction.OFF}
            and known_state in {ControlToggleState.ON, ControlToggleState.OFF}
            and (
                (action == ControlCenterAction.ON and known_state == ControlToggleState.ON)
                or (action == ControlCenterAction.OFF and known_state == ControlToggleState.OFF)
            )
        ):
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=True,
                target=target.value,
                action=action.value,
                state=known_state,
                method_used="win_power_status"
                if target == ControlCenterTarget.BATTERY_SAVER
                else "win_nightlight_read",
                detail=f"{target.value.replace('_', ' ').title()} is already {known_state.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        if target == ControlCenterTarget.NIGHT_LIGHT and action in {
            ControlCenterAction.ON,
            ControlCenterAction.OFF,
            ControlCenterAction.TOGGLE,
        }:
            nl_desired_state: ControlToggleState | None = (
                ControlToggleState.ON
                if action == ControlCenterAction.ON
                else ControlToggleState.OFF
                if action == ControlCenterAction.OFF
                else (
                    ControlToggleState.OFF
                    if known_state == ControlToggleState.ON
                    else ControlToggleState.ON
                    if known_state == ControlToggleState.OFF
                    else None
                )
            )
            max_attempts = (
                2 if (self._platform_name == "win32" or self._qs_executor is not None) else 1
            )
            last_qs = QuickSettingsOutcome(
                ok=False,
                state=ControlToggleState.UNKNOWN,
                changed=False,
                already_in_state=False,
                detail="Night Light toggle was not attempted.",
            )
            last_verified_state = (
                known_state if known_state is not None else ControlToggleState.UNKNOWN
            )
            attempts_run = 0
            for _attempt in range(max_attempts):
                attempts_run += 1
                qs_res = await self._invoke_qs(target, action)
                last_qs = qs_res

                post_nl = await asyncio.to_thread(self._night_light_reader)
                if (
                    self._night_light_reader is _default_night_light_reader
                    and qs_res.ok
                    and nl_desired_state is not None
                    and post_nl in {ControlToggleState.ON, ControlToggleState.OFF}
                    and post_nl != nl_desired_state
                ):
                    loop = asyncio.get_running_loop()
                    nl_deadline = loop.time() + 0.3
                    while post_nl != nl_desired_state and loop.time() < nl_deadline:
                        await asyncio.sleep(0.06)
                        post_nl = await asyncio.to_thread(self._night_light_reader)
                        if post_nl not in {ControlToggleState.ON, ControlToggleState.OFF}:
                            break

                verified_state: ControlToggleState
                if post_nl in {ControlToggleState.ON, ControlToggleState.OFF}:
                    verified_state = post_nl
                    effective_desired = nl_desired_state
                    if (
                        effective_desired is None
                        and qs_res.ok
                        and qs_res.state in {ControlToggleState.ON, ControlToggleState.OFF}
                    ):
                        effective_desired = qs_res.state
                    verified_ok = (
                        effective_desired is not None and verified_state == effective_desired
                    ) or (effective_desired is None and qs_res.ok)
                else:
                    verified_state = qs_res.state
                    if nl_desired_state is not None:
                        verified_ok = qs_res.ok and qs_res.state == nl_desired_state
                    else:
                        verified_ok = qs_res.ok and qs_res.state in {
                            ControlToggleState.ON,
                            ControlToggleState.OFF,
                        }

                last_verified_state = verified_state
                if verified_ok:
                    changed_flag = (
                        verified_state != known_state
                        if known_state in {ControlToggleState.ON, ControlToggleState.OFF}
                        else qs_res.changed
                    )
                    return SystemControlCenterOutput(
                        executed=True,
                        changed=changed_flag,
                        already_in_state=False,
                        target=target.value,
                        action=action.value,
                        state=verified_state,
                        method_used="win_quick_settings_uia",
                        detail=f"Night light verified {verified_state.value}.",
                        toggles=[],
                        settings_uri_opened=None,
                    )

            err_code = (
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM
                if last_qs.state == ControlToggleState.UNAVAILABLE
                else ToolErrorCode.TARGET_NOT_FOUND
                if (
                    not last_qs.ok
                    and (
                        "did not open" in last_qs.detail.lower()
                        or "unavailable" in last_qs.detail.lower()
                    )
                )
                else ToolErrorCode.INTERNAL_ERROR
            )
            expected_label = nl_desired_state.value if nl_desired_state is not None else "toggled"
            raise WindowsToolError(
                err_code,
                (
                    f"Night Light verification failed after {attempts_run} attempt(s): "
                    f"expected '{expected_label}' but observed '{last_verified_state.value}' "
                    f"({last_qs.detail})."
                ),
                retryable=False,
                remediation_hint="Try action='open_settings' for night_light.",
            )

        qs_res = await self._invoke_qs(target, action)
        if qs_res.ok:
            return SystemControlCenterOutput(
                executed=True,
                changed=qs_res.changed,
                already_in_state=qs_res.already_in_state,
                target=target.value,
                action=action.value,
                state=qs_res.state,
                method_used="win_quick_settings_uia",
                detail=qs_res.detail,
                toggles=[],
                settings_uri_opened=None,
            )

        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM
            if qs_res.state == ControlToggleState.UNAVAILABLE
            else ToolErrorCode.TARGET_NOT_FOUND,
            qs_res.detail,
            remediation_hint=f"Try action='open_settings' for {target.value}.",
        )
