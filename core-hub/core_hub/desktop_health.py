"""Interactive Windows desktop-session diagnostics for Core Hub and health_check."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import sys
from typing import Any

_UOI_NAME = 2


def evaluate_desktop_session_names(
    window_station: str | None,
    desktop_name: str | None,
) -> dict[str, Any]:
    """Build strict diagnostic summary for Windows WindowStation/Desktop isolation."""
    if sys.platform != "win32" and window_station is None and desktop_name is None:
        return {
            "supported": False,
            "windowStation": None,
            "desktopName": None,
            "isInteractiveDefault": True,
            "warning": None,
        }

    ws = (window_station or "").strip() or None
    dn = (desktop_name or "").strip() or None
    is_default = (ws or "").lower() == "winsta0" and (dn or "").lower() == "default"
    warning: str | None = None
    if not is_default:
        ws_label = ws or "unknown"
        dn_label = dn or "unknown"
        warning = (
            f"Hub is running inside isolated desktop '{ws_label}\\{dn_label}' "
            "instead of 'WinSta0\\Default'; launched GUI windows, app focus/close, "
            "and UIA inspect cannot interact with the visible Windows desktop. "
            "Start OMNI-VOICE directly from a normal Windows terminal or desktop shortcut."
        )
    return {
        "supported": True,
        "windowStation": ws,
        "desktopName": dn,
        "isInteractiveDefault": is_default,
        "warning": warning,
    }


def probe_interactive_desktop() -> dict[str, Any]:
    """Inspect current process WindowStation and thread Desktop on Windows."""
    if sys.platform != "win32":
        return evaluate_desktop_session_names(None, None)

    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return evaluate_desktop_session_names(None, None)

    def _read_obj_name(handle: int) -> str | None:
        if not handle:
            return None
        buf = ctypes.create_unicode_buffer(256)
        needed = wt.DWORD()
        ok = windll.user32.GetUserObjectInformationW(
            handle,
            _UOI_NAME,
            buf,
            ctypes.sizeof(buf),
            ctypes.byref(needed),
        )
        return str(buf.value) if ok and buf.value else None

    ws_name = _read_obj_name(int(windll.user32.GetProcessWindowStation()))
    tid = int(windll.kernel32.GetCurrentThreadId())
    desk_name = _read_obj_name(int(windll.user32.GetThreadDesktop(tid)))
    return evaluate_desktop_session_names(ws_name, desk_name)
