"""Customizable global desktop hotkeys with Win32 RegisterHotKey & safety validation."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Final, Protocol, runtime_checkable

import structlog

_LOGGER = structlog.get_logger(__name__)

_HOTKEY_MUTE_ID = 1
_HOTKEY_LISTEN_ID = 2
_HOTKEY_INTERRUPT_ID = 3
_HOTKEY_TIER2_APPROVE_ID = 4
_HOTKEY_TIER2_CANCEL_ID = 5

_MOD_ALT = 0x0001
_MOD_CONTROL = 0x0002
_MOD_SHIFT = 0x0004
_MOD_WIN = 0x0008
_MOD_NOREPEAT = 0x4000
_VK_SPACE = 0x20
_WM_HOTKEY = 0x0312
_WM_QUIT = 0x0012

HOTKEY_ACTION_DEFAULTS: Final[dict[str, str]] = {
    "muteToggle": "ctrl+shift+m",
    "pushToTalk": "ctrl+shift+space",
    "pushToInterrupt": "ctrl+shift+x",
    "tier2Approve": "ctrl+shift+y",
    "tier2Cancel": "ctrl+shift+n",
}

OS_RESERVED_HOTKEYS: Final[frozenset[str]] = frozenset(
    {
        "ctrl+alt+del",
        "ctrl+alt+delete",
        "alt+f4",
        "win+l",
        "ctrl+shift+esc",
        "ctrl+shift+escape",
        "alt+tab",
        "alt+shift+tab",
    }
)

_MODIFIER_ALIASES: Final[dict[str, tuple[str, int]]] = {
    "ctrl": ("ctrl", _MOD_CONTROL),
    "control": ("ctrl", _MOD_CONTROL),
    "alt": ("alt", _MOD_ALT),
    "shift": ("shift", _MOD_SHIFT),
    "win": ("win", _MOD_WIN),
    "super": ("win", _MOD_WIN),
}

_MODIFIER_ORDER: Final[dict[str, int]] = {"ctrl": 0, "alt": 1, "shift": 2, "win": 3}

_SPECIAL_KEY_VKS: Final[dict[str, tuple[str, int]]] = {
    "space": ("space", 0x20),
    "enter": ("enter", 0x0D),
    "return": ("enter", 0x0D),
    "esc": ("esc", 0x1B),
    "escape": ("esc", 0x1B),
    "tab": ("tab", 0x09),
    "backspace": ("backspace", 0x08),
    "del": ("del", 0x2E),
    "delete": ("del", 0x2E),
    "insert": ("insert", 0x2D),
    "home": ("home", 0x24),
    "end": ("end", 0x23),
    "pageup": ("pageup", 0x21),
    "pagedown": ("pagedown", 0x22),
    "up": ("up", 0x26),
    "down": ("down", 0x28),
    "left": ("left", 0x25),
    "right": ("right", 0x27),
    **{f"f{i}": (f"f{i}", 0x6F + i) for i in range(1, 13)},
}


@dataclass(frozen=True, slots=True)
class ParsedHotkey:
    """Canonicalized keyboard shortcut ready for validation and Win32 RegisterHotKey."""

    canonical: str
    modifiers: int
    vk: int
    mod_names: tuple[str, ...]
    key_name: str


def parse_hotkey_combo(combo: str) -> ParsedHotkey:
    """Validate and canonicalize a hotkey combo string, rejecting OS-reserved/unmodified keys."""
    cleaned = combo.strip().lower()
    if not cleaned:
        raise ValueError("Hotkey combination must not be empty")
    raw_tokens = [tok.strip() for tok in cleaned.split("+") if tok.strip()]
    if len(raw_tokens) < 2:
        raise ValueError(
            f"Hotkey {combo!r} must include at least one modifier (ctrl/alt/shift/win) and a key"
        )

    mod_map: dict[str, int] = {}
    key_tokens: list[str] = []
    for tok in raw_tokens:
        mod_entry = _MODIFIER_ALIASES.get(tok)
        if mod_entry is not None:
            norm_mod, flag = mod_entry
            mod_map[norm_mod] = flag
        else:
            key_tokens.append(tok)

    if not mod_map:
        raise ValueError(f"Hotkey {combo!r} requires at least one modifier key")
    if len(key_tokens) != 1:
        raise ValueError(f"Hotkey {combo!r} must specify exactly one primary trigger key")

    raw_key = key_tokens[0]
    norm_key: str
    vk: int
    if raw_key in _SPECIAL_KEY_VKS:
        norm_key, vk = _SPECIAL_KEY_VKS[raw_key]
    elif len(raw_key) == 1 and raw_key.isalnum():
        norm_key = raw_key
        vk = ord(raw_key.upper())
    else:
        raise ValueError(f"Unsupported primary key {raw_key!r} in hotkey {combo!r}")

    ordered_mods = tuple(sorted(mod_map.keys(), key=lambda m: _MODIFIER_ORDER[m]))
    canonical = "+".join([*ordered_mods, norm_key])
    if canonical in OS_RESERVED_HOTKEYS:
        raise ValueError(f"Hotkey {canonical!r} is reserved by the operating system")

    mod_mask = 0
    for mod_flag in mod_map.values():
        mod_mask |= mod_flag
    return ParsedHotkey(
        canonical=canonical,
        modifiers=mod_mask,
        vk=vk,
        mod_names=ordered_mods,
        key_name=norm_key,
    )


def validate_hotkey_map(hotkeys: Mapping[str, str]) -> dict[str, str]:
    """Validate and normalize action hotkey bindings, rejecting unknown actions and duplicates."""
    merged = dict(HOTKEY_ACTION_DEFAULTS)
    for action_name, combo in hotkeys.items():
        if action_name not in HOTKEY_ACTION_DEFAULTS:
            raise ValueError(f"Unknown hotkey action: {action_name!r}")
        if not isinstance(combo, str):
            raise ValueError(f"Hotkey for {action_name!r} must be a string")
        merged[action_name] = combo

    normalized: dict[str, str] = {}
    seen_combos: dict[str, str] = {}
    for action_name in HOTKEY_ACTION_DEFAULTS:
        parsed = parse_hotkey_combo(merged[action_name])
        existing_action = seen_combos.get(parsed.canonical)
        if existing_action is not None:
            raise ValueError(
                f"Duplicate hotkey {parsed.canonical!r} assigned to "
                f"{existing_action} and {action_name}"
            )
        seen_combos[parsed.canonical] = action_name
        normalized[action_name] = parsed.canonical
    return normalized


HotkeyCallback = Callable[[], Awaitable[Any] | Any]


@runtime_checkable
class HotkeyBinderProtocol(Protocol):
    """Protocol for registering and unregistering OS hotkey bindings."""

    def start(
        self,
        *,
        on_mute_toggle: Callable[[], None],
        on_listen_toggle: Callable[[], None],
        bindings: Mapping[str, str] | None = None,
        on_interrupt: Callable[[], None] | None = None,
        on_tier2_approve: Callable[[], None] | None = None,
        on_tier2_cancel: Callable[[], None] | None = None,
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
        bindings: Mapping[str, str] | None = None,
        on_interrupt: Callable[[], None] | None = None,
        on_tier2_approve: Callable[[], None] | None = None,
        on_tier2_cancel: Callable[[], None] | None = None,
    ) -> bool:
        """Start the Win32 hotkey message pump thread if supported."""
        normalized_map = validate_hotkey_map(bindings or HOTKEY_ACTION_DEFAULTS)
        if sys.platform != "win32":
            return False
        if self._thread is not None and self._thread.is_alive():
            return self._registered

        self._ready.clear()
        self._registered = False
        self._stop_requested = False

        action_specs: list[tuple[int, str, Callable[[], None] | None]] = [
            (_HOTKEY_MUTE_ID, "muteToggle", on_mute_toggle),
            (_HOTKEY_LISTEN_ID, "pushToTalk", on_listen_toggle),
            (_HOTKEY_INTERRUPT_ID, "pushToInterrupt", on_interrupt),
            (_HOTKEY_TIER2_APPROVE_ID, "tier2Approve", on_tier2_approve),
            (_HOTKEY_TIER2_CANCEL_ID, "tier2Cancel", on_tier2_cancel),
        ]
        parsed_specs = [
            (hk_id, parse_hotkey_combo(normalized_map[act_name]), cb)
            for hk_id, act_name, cb in action_specs
            if cb is not None
        ]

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

            registered_callbacks: dict[int, Callable[[], None]] = {}
            for hk_id, parsed_hk, cb in parsed_specs:
                ok = bool(
                    user32.RegisterHotKey(
                        None,
                        hk_id,
                        parsed_hk.modifiers | _MOD_NOREPEAT,
                        parsed_hk.vk,
                    )
                )
                if ok:
                    registered_callbacks[hk_id] = cb
            if len(registered_callbacks) != len(parsed_specs):
                _LOGGER.warning(
                    "hotkeys.partial_registration",
                    registered=len(registered_callbacks),
                    requested=len(parsed_specs),
                )
            self._registered = bool(registered_callbacks)
            self._ready.set()
            if not self._registered or self._stop_requested:
                for hk_id in registered_callbacks:
                    user32.UnregisterHotKey(None, hk_id)
                return

            try:
                while not self._stop_requested and (
                    user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0
                ):
                    if self._stop_requested:
                        break
                    if msg.message == _WM_HOTKEY:
                        hit_cb = registered_callbacks.get(int(msg.wParam))
                        if hit_cb is not None:
                            hit_cb()
            finally:
                for hk_id in registered_callbacks:
                    user32.UnregisterHotKey(None, hk_id)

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
    """Async bridge dispatching customizable OS hotkey presses onto the running asyncio loop."""

    def __init__(
        self,
        *,
        on_mute_toggle: HotkeyCallback,
        on_listen_toggle: HotkeyCallback,
        on_interrupt: HotkeyCallback | None = None,
        on_tier2_approve: HotkeyCallback | None = None,
        on_tier2_cancel: HotkeyCallback | None = None,
        bindings: Mapping[str, str] | None = None,
        binder: HotkeyBinderProtocol | None = None,
    ) -> None:
        self._on_mute_toggle = on_mute_toggle
        self._on_listen_toggle = on_listen_toggle
        self._on_interrupt = on_interrupt
        self._on_tier2_approve = on_tier2_approve
        self._on_tier2_cancel = on_tier2_cancel
        self._bindings = validate_hotkey_map(bindings or HOTKEY_ACTION_DEFAULTS)
        self._binder: HotkeyBinderProtocol = binder or Win32HotkeyBinder()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._active = False
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    @property
    def active(self) -> bool:
        """Return True if global hotkeys were registered cleanly."""
        return self._active

    @property
    def bindings(self) -> dict[str, str]:
        """Return currently validated canonical hotkey bindings."""
        return dict(self._bindings)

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

    def _start_with_bindings(self) -> bool:
        kwargs: dict[str, Any] = {
            "on_mute_toggle": lambda: self._schedule(self._on_mute_toggle),
            "on_listen_toggle": lambda: self._schedule(self._on_listen_toggle),
        }
        if self._on_interrupt is not None:
            cb_int = self._on_interrupt
            kwargs["on_interrupt"] = lambda: self._schedule(cb_int)
        if self._on_tier2_approve is not None:
            cb_app = self._on_tier2_approve
            kwargs["on_tier2_approve"] = lambda: self._schedule(cb_app)
        if self._on_tier2_cancel is not None:
            cb_can = self._on_tier2_cancel
            kwargs["on_tier2_cancel"] = lambda: self._schedule(cb_can)
        try:
            return bool(self._binder.start(bindings=self._bindings, **kwargs))
        except TypeError:
            return bool(
                self._binder.start(
                    on_mute_toggle=kwargs["on_mute_toggle"],
                    on_listen_toggle=kwargs["on_listen_toggle"],
                )
            )

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> bool:
        """Register configured global hotkeys cleanly."""
        self._loop = loop or asyncio.get_running_loop()
        try:
            self._active = self._start_with_bindings()
        except Exception as exc:
            _LOGGER.warning("hotkeys.start_failed", error=str(exc))
            self._active = False
        return self._active

    def reconfigure(self, bindings: Mapping[str, str]) -> bool:
        """Validate new hotkey bindings and re-register active OS shortcuts cleanly."""
        validated = validate_hotkey_map(bindings)
        self._bindings = validated
        self.stop()
        if self._loop is None:
            return False
        return self.start(self._loop)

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
