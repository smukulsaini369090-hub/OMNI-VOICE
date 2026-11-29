"""Optional global desktop hotkeys (Ctrl+Shift+M mute, Ctrl+Shift+Space listen/interrupt)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import sys
import threading
import time
from collections.abc import Awaitable, Callable
from ctypes import wintypes
from typing import Any, Protocol, runtime_checkable

import structlog

_LOGGER = structlog.get_logger(__name__)

_HOTKEY_MUTE_ID = 1
_HOTKEY_LISTEN_ID = 2
_MOD_CONTROL = 0x0002
_MOD_SHIFT = 0x0004
_MOD_NOREPEAT = 0x4000
_VK_M = 0x4D
_VK_SPACE = 0x20
_WM_HOTKEY = 0x0312
_WM_QUIT = 0x0012

HotkeyCallback = Callable[[], Awaitable[Any] | Any]


@runtime_checkable
class HotkeyBinderProtocol(Protocol):
    """Protocol for registering and unregistering OS hotkey bindings."""

    def start(
        self,
        *,
        on_mute_toggle: Callable[[], None],
        on_listen_toggle: Callable[[], None],
    ) -> bool: ...

    def stop(self) -> None: ...


class Win32HotkeyBinder:
    """Pure ctypes RegisterHotKey message pump; fails gracefully without crashing hub."""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._thread_id: int | None = None
        self._ready = threading.Event()
        self._registered = False
        self._stop_requested = False

    def start(
        self,
        *,
        on_mute_toggle: Callable[[], None],
        on_listen_toggle: Callable[[], None],
    ) -> bool:
        """Start the Win32 hotkey message pump thread if supported."""
        if sys.platform != "win32":
            return False
        if self._thread is not None and self._thread.is_alive():
            return self._registered

        self._ready.clear()
        self._registered = False
        self._stop_requested = False

        def _pump() -> None:
            windll = getattr(ctypes, "windll", None)
            if windll is None:
                self._ready.set()
                return
            user32 = windll.user32
            kernel32 = windll.kernel32
            self._thread_id = int(kernel32.GetCurrentThreadId())

            class _MSG(ctypes.Structure):
                _fields_ = [
                    ("hwnd", wintypes.HWND),
                    ("message", wintypes.UINT),
                    ("wParam", wintypes.WPARAM),
                    ("lParam", wintypes.LPARAM),
                    ("time", wintypes.DWORD),
                    ("pt", wintypes.POINT),
                ]

            with contextlib.suppress(AttributeError, TypeError):
                user32.PeekMessageW.argtypes = [
                    ctypes.POINTER(_MSG),
                    wintypes.HWND,
                    wintypes.UINT,
                    wintypes.UINT,
                    wintypes.UINT,
                ]
                user32.PeekMessageW.restype = wintypes.BOOL
                user32.GetMessageW.argtypes = [
                    ctypes.POINTER(_MSG),
                    wintypes.HWND,
                    wintypes.UINT,
                    wintypes.UINT,
                ]
                user32.GetMessageW.restype = wintypes.BOOL
                user32.RegisterHotKey.argtypes = [
                    wintypes.HWND,
                    ctypes.c_int,
                    wintypes.UINT,
                    wintypes.UINT,
                ]
                user32.RegisterHotKey.restype = wintypes.BOOL
                user32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
                user32.UnregisterHotKey.restype = wintypes.BOOL
                user32.PostThreadMessageW.argtypes = [
                    wintypes.DWORD,
                    wintypes.UINT,
                    wintypes.WPARAM,
                    wintypes.LPARAM,
                ]
                user32.PostThreadMessageW.restype = wintypes.BOOL

            msg = _MSG()
            # Force thread message queue creation before signaling readiness to PostThreadMessageW
            user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)

            ok_mute = bool(
                user32.RegisterHotKey(
                    None,
                    _HOTKEY_MUTE_ID,
                    _MOD_CONTROL | _MOD_SHIFT | _MOD_NOREPEAT,
                    _VK_M,
                )
            )
            ok_listen = bool(
                user32.RegisterHotKey(
                    None,
                    _HOTKEY_LISTEN_ID,
                    _MOD_CONTROL | _MOD_SHIFT | _MOD_NOREPEAT,
                    _VK_SPACE,
                )
            )
            if ok_mute != ok_listen:
                _LOGGER.warning(
                    "hotkeys.partial_registration",
                    ok_mute=ok_mute,
                    ok_listen=ok_listen,
                )
            self._registered = ok_mute or ok_listen
            self._ready.set()
            if not self._registered or self._stop_requested:
                if ok_mute:
                    user32.UnregisterHotKey(None, _HOTKEY_MUTE_ID)
                if ok_listen:
                    user32.UnregisterHotKey(None, _HOTKEY_LISTEN_ID)
                return

            try:
                while not self._stop_requested and (
                    user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0
                ):
                    if self._stop_requested:
                        break
                    if msg.message == _WM_HOTKEY:
                        if msg.wParam == _HOTKEY_MUTE_ID:
                            on_mute_toggle()
                        elif msg.wParam == _HOTKEY_LISTEN_ID:
                            on_listen_toggle()
            finally:
                if ok_mute:
                    user32.UnregisterHotKey(None, _HOTKEY_MUTE_ID)
                if ok_listen:
                    user32.UnregisterHotKey(None, _HOTKEY_LISTEN_ID)

        self._thread = threading.Thread(target=_pump, name="omni-win32-hotkeys", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=1.5)
        if not self._registered:
            _LOGGER.info("hotkeys.unavailable_or_claimed")
        return self._registered

    def stop(self) -> None:
        """Stop the Win32 hotkey message pump cleanly."""
        self._stop_requested = True
        windll = getattr(ctypes, "windll", None)
        if sys.platform == "win32" and windll is not None and self._thread_id is not None:
            for _ in range(5):
                posted = False
                with contextlib.suppress(Exception):
                    posted = bool(
                        windll.user32.PostThreadMessageW(self._thread_id, _WM_QUIT, 0, 0)
                    )
                if posted:
                    break
                time.sleep(0.01)
        if self._thread is not None:
            self._thread.join(timeout=1.5)
        self._thread = None
        self._thread_id = None
        self._registered = False


class DesktopHotkeyManager:
    """Async bridge dispatching OS hotkey presses onto the running asyncio event loop."""

    def __init__(
        self,
        *,
        on_mute_toggle: HotkeyCallback,
        on_listen_toggle: HotkeyCallback,
        binder: HotkeyBinderProtocol | None = None,
    ) -> None:
        self._on_mute_toggle = on_mute_toggle
        self._on_listen_toggle = on_listen_toggle
        self._binder: HotkeyBinderProtocol = binder or Win32HotkeyBinder()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._active = False
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    @property
    def active(self) -> bool:
        """Return True if global hotkeys were registered cleanly."""
        return self._active

    def _schedule(self, cb: HotkeyCallback) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        def _invoke() -> None:
            if not self._active:
                return
            res = cb()
            if asyncio.iscoroutine(res) or hasattr(res, "__await__"):
                task = asyncio.ensure_future(res)
                self._pending_tasks.add(task)
                task.add_done_callback(self._pending_tasks.discard)

        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(_invoke)

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> bool:
        """Register Ctrl+Shift+M and Ctrl+Shift+Space hotkeys gracefully."""
        self._loop = loop or asyncio.get_running_loop()
        try:
            self._active = self._binder.start(
                on_mute_toggle=lambda: self._schedule(self._on_mute_toggle),
                on_listen_toggle=lambda: self._schedule(self._on_listen_toggle),
            )
        except Exception as exc:
            _LOGGER.warning("hotkeys.start_failed", error=str(exc))
            self._active = False
        return self._active

    def stop(self) -> None:
        """Unregister global hotkeys cleanly and cancel pending hotkey tasks."""
        self._active = False
        with contextlib.suppress(Exception):
            self._binder.stop()
        loop = self._loop
        if loop is not None and not loop.is_closed() and self._pending_tasks:
            def _cancel_all() -> None:
                for task in list(self._pending_tasks):
                    task.cancel()

            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is loop:
                _cancel_all()
            else:
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(_cancel_all)
