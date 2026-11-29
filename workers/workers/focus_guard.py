"""Focus Guard detector for active meetings, fullscreen games, microphone use, and DND overrides."""

from __future__ import annotations

import asyncio
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass

import psutil  # type: ignore[import-untyped]
import structlog
from shared_contracts.tool_schemas import FocusOverride

_LOGGER = structlog.get_logger(__name__)

ForegroundProbe = Callable[[], tuple[str | None, str | None, bool]]
MicActiveProbe = Callable[[], bool]
ProcessListProbe = Callable[[], Iterable[str]]
DndProbe = Callable[[], bool]

_MEETING_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "zoom",
        "cpthost",
        "ms-teams",
        "teams",
        "webex",
        "ciscowebex",
        "ptoneclk",
        "discord",
        "skype",
        "obs64",
        "obs32",
        "streamlabs",
    }
)

_MEETING_TITLE_RE = re.compile(
    r"(?i)\b(?:"
    r"zoom\s+meeting|zoom\s+workplace|"
    r"microsoft\s+teams|ms\s+teams|"
    r"google\s+meet|meet\.google\.com|"
    r"cisco\s+webex|webex|"
    r"discord\b.*\b(?:voice|call|channel)|"
    r"slack\s+huddle"
    r")\b"
)

_GAME_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "eldenring",
        "cyberpunk2077",
        "valorant",
        "cs2",
        "dota2",
        "minecraft",
        "javaw",
        "forza",
        "starfield",
        "witcher3",
        "balatro",
        "steamwebhelper",
    }
)

_SHELL_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "explorer",
        "shellexperiencehost",
        "searchhost",
        "startmenuexperiencehost",
        "lockapp",
        "dwm",
        "applicationframehost",
    }
)


@dataclass(frozen=True)
class FocusState:
    """Evaluated Focus Guard state controlling non-VIP alert suppression."""

    active: bool
    reason: str | None = None
    allow_vip_override: bool = True


def _normalize_stem(process_name: str | None) -> str:
    if not process_name:
        return ""
    base = process_name.strip().lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return base[:-4] if base.endswith(".exe") else base


def _default_foreground_probe() -> tuple[str | None, str | None, bool]:
    """Query foreground window process, title, and fullscreen state without raising."""
    if sys.platform != "win32":
        return None, None, False
    try:
        import win32api
        import win32gui
        import win32process

        hwnd = int(win32gui.GetForegroundWindow())
        if hwnd == 0:
            return None, None, False
        title = str(win32gui.GetWindowText(hwnd) or "")
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc_name: str | None = None
        if pid > 0:
            try:
                proc_name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = None

        left, top, right, bottom = win32gui.GetWindowRect(hwnd)
        screen_w = int(win32api.GetSystemMetrics(0))
        screen_h = int(win32api.GetSystemMetrics(1))
        is_fullscreen = (
            screen_w > 0
            and screen_h > 0
            and left <= 0
            and top <= 0
            and right >= screen_w
            and bottom >= screen_h
        )
        return proc_name, title, is_fullscreen
    except Exception as exc:
        _LOGGER.debug("focus_guard_foreground_probe_failed", error=str(exc))
        return None, None, False


def _default_mic_active_probe() -> bool:
    """Check Windows CapabilityAccessManager microphone registry keys for active handles."""
    if sys.platform != "win32":
        return False
    try:
        import winreg

        base_path = (
            r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager"
            r"\ConsentStore\microphone"
        )
        return _scan_mic_reg_key(winreg.HKEY_CURRENT_USER, base_path)
    except OSError:
        return False


def _scan_mic_reg_key(root: int, subkey_path: str) -> bool:
    import winreg

    try:
        with winreg.OpenKey(root, subkey_path, 0, winreg.KEY_READ) as key:
            num_subkeys, _, _ = winreg.QueryInfoKey(key)
            for idx in range(num_subkeys):
                name = winreg.EnumKey(key, idx)
                child_path = f"{subkey_path}\\{name}"
                try:
                    with winreg.OpenKey(root, child_path, 0, winreg.KEY_READ) as child:
                        try:
                            val, _ = winreg.QueryValueEx(child, "LastUsedTimeStop")
                            if isinstance(val, int) and val == 0:
                                return True
                        except FileNotFoundError:
                            if name.lower() == "nonpackaged" and _scan_mic_reg_key(
                                root, child_path
                            ):
                                return True
                except OSError:
                    continue
    except OSError:
        return False
    return False


def _default_process_list_probe() -> list[str]:
    names: list[str] = []
    for proc in psutil.process_iter(["name"]):
        try:
            proc_name = proc.info.get("name")
            if isinstance(proc_name, str) and proc_name:
                names.append(proc_name)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return names


class FocusGuard:
    """Detects active meeting, fullscreen game, microphone, or DND focus contexts."""

    def __init__(
        self,
        *,
        override: FocusOverride | str = FocusOverride.AUTO,
        foreground_probe: ForegroundProbe | None = None,
        mic_active_probe: MicActiveProbe | None = None,
        process_list_probe: ProcessListProbe | None = None,
        dnd_probe: DndProbe | None = None,
        extra_meeting_processes: tuple[str, ...] = (),
        extra_game_processes: tuple[str, ...] = (),
    ) -> None:
        self._override = (
            override if isinstance(override, FocusOverride) else FocusOverride(override)
        )
        self._foreground_probe = foreground_probe or _default_foreground_probe
        self._mic_active_probe = mic_active_probe or _default_mic_active_probe
        self._process_list_probe = process_list_probe
        self._dnd_probe = dnd_probe
        self._meeting_stems = _MEETING_PROCESS_STEMS | frozenset(
            _normalize_stem(p) for p in extra_meeting_processes if p.strip()
        )
        self._game_stems = _GAME_PROCESS_STEMS | frozenset(
            _normalize_stem(p) for p in extra_game_processes if p.strip()
        )

    def get_override(self) -> FocusOverride:
        """Return the current manual Focus Guard override mode."""
        return self._override

    def set_override(self, override: FocusOverride | str) -> FocusOverride:
        """Set manual Focus Guard override ('auto', 'dnd', or 'allow_all')."""
        parsed = override if isinstance(override, FocusOverride) else FocusOverride(override)
        self._override = parsed
        return self._override

    def _evaluate_with_values(
        self,
        proc_name: str | None,
        window_title: str | None,
        is_fullscreen: bool,
        mic_active: bool,
        dnd_active: bool,
        running_stems: frozenset[str],
    ) -> FocusState:
        if self._override == FocusOverride.DND:
            return FocusState(active=True, reason="manual_dnd_override", allow_vip_override=True)
        if self._override == FocusOverride.ALLOW_ALL:
            return FocusState(
                active=False, reason="manual_allow_all_override", allow_vip_override=True
            )

        proc_stem = _normalize_stem(proc_name)
        if proc_stem and proc_stem in self._meeting_stems:
            return FocusState(
                active=True,
                reason=f"active_meeting_process:{proc_stem}",
                allow_vip_override=True,
            )

        if window_title and _MEETING_TITLE_RE.search(window_title):
            return FocusState(
                active=True,
                reason="active_meeting_window",
                allow_vip_override=True,
            )

        if is_fullscreen and proc_stem not in _SHELL_PROCESS_STEMS:
            if proc_stem in self._game_stems:
                return FocusState(
                    active=True,
                    reason=f"fullscreen_game:{proc_stem}",
                    allow_vip_override=True,
                )
            return FocusState(
                active=True,
                reason="fullscreen_app",
                allow_vip_override=True,
            )

        if mic_active:
            return FocusState(active=True, reason="microphone_active", allow_vip_override=True)

        if dnd_active:
            return FocusState(active=True, reason="os_dnd_active", allow_vip_override=True)

        for meeting_stem in self._meeting_stems:
            if meeting_stem in running_stems:
                return FocusState(
                    active=True,
                    reason=f"background_meeting_process:{meeting_stem}",
                    allow_vip_override=True,
                )

        return FocusState(active=False, reason=None, allow_vip_override=True)

    def evaluate(
        self,
        *,
        process_name: str | None = None,
        window_title: str | None = None,
        is_fullscreen: bool | None = None,
        mic_active: bool | None = None,
    ) -> FocusState:
        """Synchronously evaluate Focus Guard status from probes or supplied context."""
        if self._override in (FocusOverride.DND, FocusOverride.ALLOW_ALL):
            return self._evaluate_with_values(None, None, False, False, False, frozenset())

        probed_proc, probed_title, probed_fs = (
            (process_name, window_title, bool(is_fullscreen))
            if process_name is not None or window_title is not None or is_fullscreen is not None
            else self._foreground_probe()
        )
        eff_proc = process_name if process_name is not None else probed_proc
        eff_title = window_title if window_title is not None else probed_title
        eff_fs = bool(is_fullscreen) if is_fullscreen is not None else probed_fs
        eff_mic = bool(mic_active) if mic_active is not None else bool(self._mic_active_probe())
        eff_dnd = bool(self._dnd_probe()) if self._dnd_probe is not None else False
        running = (
            frozenset(_normalize_stem(name) for name in self._process_list_probe())
            if self._process_list_probe is not None
            else frozenset()
        )
        return self._evaluate_with_values(
            eff_proc, eff_title, eff_fs, eff_mic, eff_dnd, running
        )

    async def aevaluate(
        self,
        *,
        process_name: str | None = None,
        window_title: str | None = None,
        is_fullscreen: bool | None = None,
        mic_active: bool | None = None,
    ) -> FocusState:
        """Evaluate Focus Guard status without blocking the asyncio event loop."""
        return await asyncio.to_thread(
            self.evaluate,
            process_name=process_name,
            window_title=window_title,
            is_fullscreen=is_fullscreen,
            mic_active=mic_active,
        )
