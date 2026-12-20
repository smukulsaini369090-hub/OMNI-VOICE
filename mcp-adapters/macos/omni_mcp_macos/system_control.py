"""macOS native system controls: CoreAudio/osascript, brightness, media, power, clipboard, fs."""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import json
import re
import shutil
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import psutil  # type: ignore[import-untyped]
import structlog
from security_policy import (
    PathGuard,
    PathSecurityError,
    quarantine_untrusted_text,
    redact_secrets,
    unwrap_untrusted_clipboard_text,
)
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    AllowedShellCommandId,
    ClipboardAction,
    ClipboardManageInput,
    ClipboardManageOutput,
    ControlCenterAction,
    ControlCenterTarget,
    ControlToggleSnapshot,
    ControlToggleState,
    FileMatch,
    FileSearchInput,
    FileSearchOutput,
    MediaCommand,
    PowerAction,
    ShellSafeRunInput,
    ShellSafeRunOutput,
    SystemControlCenterInput,
    SystemControlCenterOutput,
    SystemMediaInput,
    SystemMediaOutput,
    SystemPowerInput,
    SystemPowerOutput,
    SystemVolumeBrightnessInput,
    SystemVolumeBrightnessOutput,
    VolumeBrightnessMode,
    VolumeBrightnessTarget,
)

from omni_mcp_macos.ax_bridge import MacosToolError, run_osascript

_LOGGER = structlog.get_logger(__name__)

_MAX_OUTPUT_CHARS = 2048
_SKIP_SEARCH_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "node_modules", "__pycache__", ".ssh", ".aws", ".gnupg"}
)

MediaHandler = Callable[[str, str | None], tuple[bool, str | None]]
PowerExecutor = Callable[[str], bool]
VolumeGetter = Callable[[], tuple[int, bool]]
VolumeSetter = Callable[[int | None, bool | None], tuple[int, bool]]
BrightnessGetter = Callable[[int], int | None]
BrightnessSetter = Callable[[int, int], int | None]
ClipboardReader = Callable[[], str]
ClipboardWriter = Callable[[str | None], None]
ControlCmdRunner = Callable[[list[str]], Awaitable[tuple[int, str]]]
UriOpener = Callable[[str], None]

_MACOS_SETTINGS_URLS: Final[dict[ControlCenterTarget, str]] = {
    ControlCenterTarget.ALL_STATUS: "x-apple.systempreferences:",
    ControlCenterTarget.WIFI: "x-apple.systempreferences:com.apple.wifi-settings-extension",
    ControlCenterTarget.BLUETOOTH: "x-apple.systempreferences:com.apple.BluetoothSettings",
    ControlCenterTarget.AIRPLANE_MODE: (
        "x-apple.systempreferences:com.apple.Network-Settings.extension"
    ),
    ControlCenterTarget.HOTSPOT: (
        "x-apple.systempreferences:com.apple.Network-Settings.extension"
    ),
    ControlCenterTarget.MOBILE_DATA: (
        "x-apple.systempreferences:com.apple.Network-Settings.extension"
    ),
    ControlCenterTarget.NIGHT_LIGHT: (
        "x-apple.systempreferences:com.apple.Displays-Settings.extension"
    ),
    ControlCenterTarget.BATTERY_SAVER: (
        "x-apple.systempreferences:com.apple.Battery-Settings.extension"
    ),
    ControlCenterTarget.DND: (
        "x-apple.systempreferences:com.apple.Focus-Settings.extension"
    ),
    ControlCenterTarget.LOCATION: (
        "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
    ),
    ControlCenterTarget.ROTATION_LOCK: (
        "x-apple.systempreferences:com.apple.Displays-Settings.extension"
    ),
    ControlCenterTarget.CAST: (
        "x-apple.systempreferences:com.apple.Displays-Settings.extension"
    ),
    ControlCenterTarget.DARK_THEME: (
        "x-apple.systempreferences:com.apple.Appearance-Settings.extension"
    ),
    ControlCenterTarget.FLASHLIGHT: "x-apple.systempreferences:",
}


async def _exec_cmd(
    cmd: list[str], *, stdin_bytes: bytes | None = None, timeout_s: float = 3.0
) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, _ = await asyncio.wait_for(proc.communicate(input=stdin_bytes), timeout=timeout_s)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise MacosToolError(
            ToolErrorCode.TIMEOUT,
            f"macOS command timed out: {cmd[0]}",
            retryable=True,
        ) from exc
    return int(proc.returncode or 0), out_b.decode("utf-8", errors="replace").strip()


def _probe_coredisplay_brightness(display_index: int) -> int | None:
    if sys.platform != "darwin":
        return None
    lib_path = ctypes.util.find_library("CoreDisplay")
    if not lib_path:
        return None
    try:
        lib = ctypes.CDLL(lib_path)
        get_fn = getattr(lib, "CoreDisplay_Display_GetUserLinearBrightness", None)
        if get_fn is None:
            return None
        get_fn.argtypes = [ctypes.c_uint32]
        get_fn.restype = ctypes.c_double
        quartz_lib = ctypes.util.find_library("CoreGraphics")
        if not quartz_lib:
            return None
        cg = ctypes.CDLL(quartz_lib)
        main_disp = getattr(cg, "CGMainDisplayID", None)
        if main_disp is None or display_index != 0:
            return None
        main_disp.restype = ctypes.c_uint32
        val = float(get_fn(main_disp()))
        if 0.0 <= val <= 1.0:
            return max(0, min(100, round(val * 100)))
    except Exception as exc:
        _LOGGER.debug("coredisplay_brightness_get_failed", error=str(exc))
    return None


def _set_coredisplay_brightness(percent: int, display_index: int) -> int | None:
    if sys.platform != "darwin" or display_index != 0:
        return None
    lib_path = ctypes.util.find_library("CoreDisplay")
    quartz_lib = ctypes.util.find_library("CoreGraphics")
    if not lib_path or not quartz_lib:
        return None
    try:
        lib = ctypes.CDLL(lib_path)
        cg = ctypes.CDLL(quartz_lib)
        set_fn = getattr(lib, "CoreDisplay_Display_SetUserLinearBrightness", None)
        main_disp = getattr(cg, "CGMainDisplayID", None)
        if set_fn is None or main_disp is None:
            return None
        main_disp.restype = ctypes.c_uint32
        set_fn.argtypes = [ctypes.c_uint32, ctypes.c_double]
        clamped = max(0, min(100, int(percent)))
        set_fn(main_disp(), clamped / 100.0)
        return clamped
    except Exception as exc:
        _LOGGER.debug("coredisplay_brightness_set_failed", error=str(exc))
        return None


async def _extract_gateway_ip() -> str:
    if sys.platform == "darwin":
        route_bin = shutil.which("route")
        if route_bin:
            try:
                rc, out = await _exec_cmd([route_bin, "-n", "get", "default"], timeout_s=1.5)
                if rc == 0:
                    m = re.search(r"gateway:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
                    if m:
                        return m.group(1)
            except Exception as exc:
                _LOGGER.debug("darwin_gateway_probe_failed", error=str(exc))
    return "127.0.0.1"


class MacosSystemController:
    """Implements media, power, volume/brightness, clipboard, file search, and safe shell."""

    def __init__(
        self,
        *,
        path_guard: PathGuard | None = None,
        media_handler: MediaHandler | None = None,
        power_executor: PowerExecutor | None = None,
        volume_getter: VolumeGetter | None = None,
        volume_setter: VolumeSetter | None = None,
        brightness_getter: BrightnessGetter | None = None,
        brightness_setter: BrightnessSetter | None = None,
        clipboard_reader: ClipboardReader | None = None,
        clipboard_writer: ClipboardWriter | None = None,
        platform_name: str | None = None,
        control_cmd_runner: ControlCmdRunner | None = None,
        uri_opener: UriOpener | None = None,
    ) -> None:
        self._path_guard = path_guard or PathGuard()
        self._media_handler = media_handler
        self._power_executor = power_executor
        self._volume_getter = volume_getter
        self._volume_setter = volume_setter
        self._brightness_getter = brightness_getter
        self._brightness_setter = brightness_setter
        self._clipboard_reader = clipboard_reader
        self._clipboard_writer = clipboard_writer
        self._platform_name = platform_name or sys.platform
        self._control_cmd_runner = control_cmd_runner
        self._uri_opener = uri_opener

    def _require_darwin(self, feature: str) -> None:
        if self._platform_name != "darwin":
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                f"{feature} is only supported on macOS (darwin)",
            )

    async def system_media(self, params: SystemMediaInput) -> SystemMediaOutput:
        """Control macOS Music / Spotify / NowPlaying playback via osascript."""
        if self._media_handler is not None:
            executed, active_track = await asyncio.to_thread(
                self._media_handler, params.command.value, params.target_player
            )
            return SystemMediaOutput(
                executed=bool(executed),
                command=params.command.value,
                active_track=active_track,
            )

        self._require_darwin("macOS media control")
        player_name = "Spotify" if (params.target_player or "").lower() == "spotify" else "Music"
        cmd_map = {
            MediaCommand.PLAY.value: "play",
            MediaCommand.PAUSE.value: "pause",
            MediaCommand.TOGGLE.value: "playpause",
            MediaCommand.NEXT.value: "next track",
            MediaCommand.PREVIOUS.value: "previous track",
            MediaCommand.STOP.value: "stop",
        }
        action_verb = cmd_map[params.command.value]
        script = (
            f'tell application "{player_name}"\n'
            f"  {action_verb}\n"
            "  try\n"
            '    return (name of current track) & " - " & (artist of current track)\n'
            "  on error\n"
            '    return ""\n'
            "  end try\n"
            "end tell"
        )
        rc, out, err = await run_osascript(script)
        if rc != 0:
            raise MacosToolError(
                ToolErrorCode.TARGET_NOT_FOUND,
                f"macOS media command failed for {player_name}: {err}",
            )
        return SystemMediaOutput(
            executed=True,
            command=params.command.value,
            active_track=out or None,
        )

    async def system_power(self, params: SystemPowerInput) -> SystemPowerOutput:
        """Query battery/AC status or execute Tier-1/Tier-2 macOS power actions."""
        battery = await asyncio.to_thread(psutil.sensors_battery)
        battery_pct = (
            max(0, min(100, int(round(battery.percent)))) if battery is not None else None
        )
        on_ac = bool(battery.power_plugged) if battery is not None else None

        if params.action == PowerAction.STATUS:
            return SystemPowerOutput(
                executed=True,
                action=params.action.value,
                battery_percent=battery_pct,
                on_ac_power=on_ac,
            )

        if (
            params.action in (PowerAction.RESTART, PowerAction.SHUTDOWN)
            and not params.confirmation_nonce
        ):
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Power action '{params.action.value}' requires Tier-2 voice confirmation",
                retryable=True,
                remediation_hint="Confirm shutdown/restart via voice within 15 seconds.",
            )

        if self._power_executor is not None:
            executed = await asyncio.to_thread(self._power_executor, params.action.value)
            return SystemPowerOutput(
                executed=bool(executed),
                action=params.action.value,
                battery_percent=battery_pct,
                on_ac_power=on_ac,
            )

        self._require_darwin("macOS power management")
        pmset_bin = shutil.which("pmset") or "/usr/bin/pmset"
        if params.action in (PowerAction.LOCK, PowerAction.DISPLAY_OFF):
            rc, _ = await _exec_cmd([pmset_bin, "displaysleepnow"])
            executed = rc == 0
        elif params.action == PowerAction.SLEEP:
            rc, _ = await _exec_cmd([pmset_bin, "sleepnow"])
            executed = rc == 0
        elif params.action == PowerAction.RESTART:
            rc, _, _ = await run_osascript('tell application "System Events" to restart')
            executed = rc == 0
        elif params.action == PowerAction.SHUTDOWN:
            rc, _, _ = await run_osascript('tell application "System Events" to shut down')
            executed = rc == 0
        else:
            executed = False

        return SystemPowerOutput(
            executed=executed,
            action=params.action.value,
            battery_percent=battery_pct,
            on_ac_power=on_ac,
        )

    async def _native_volume_get(self) -> tuple[int, bool]:
        self._require_darwin("CoreAudio volume query")
        rc, out, err = await run_osascript("get volume settings")
        if rc != 0:
            raise MacosToolError(ToolErrorCode.INTERNAL_ERROR, f"osascript volume failed: {err}")
        vol_match = re.search(r"output volume:(\d+)", out)
        mute_match = re.search(r"output muted:(true|false)", out, re.IGNORECASE)
        vol = max(0, min(100, int(vol_match.group(1)))) if vol_match else 0
        muted = bool(mute_match and mute_match.group(1).lower() == "true")
        return vol, muted

    async def _native_volume_set(
        self, percent: int | None, muted: bool | None
    ) -> tuple[int, bool]:
        self._require_darwin("CoreAudio volume update")
        parts: list[str] = []
        if percent is not None:
            clamped = max(0, min(100, int(percent)))
            parts.append(f"output volume {clamped}")
        if muted is not None:
            parts.append("with output muted" if muted else "without output muted")
        if parts:
            rc, _, err = await run_osascript(f"set volume {' '.join(parts)}")
            if rc != 0:
                raise MacosToolError(
                    ToolErrorCode.INTERNAL_ERROR, f"osascript volume set failed: {err}"
                )
        return await self._native_volume_get()

    async def _native_brightness_get(self, display_index: int) -> int | None:
        self._require_darwin("macOS display brightness")
        bright_bin = shutil.which("brightness")
        if bright_bin:
            rc, out = await _exec_cmd([bright_bin, "-l"])
            if rc == 0:
                m = re.search(r"brightness\s+([0-9]*\.?[0-9]+)", out)
                if m:
                    return max(0, min(100, round(float(m.group(1)) * 100)))
        return await asyncio.to_thread(_probe_coredisplay_brightness, display_index)

    async def _native_brightness_set(self, percent: int, display_index: int) -> int | None:
        self._require_darwin("macOS display brightness")
        clamped = max(0, min(100, int(percent)))
        bright_bin = shutil.which("brightness")
        if bright_bin:
            rc, _ = await _exec_cmd([bright_bin, f"{clamped / 100.0:.3f}"])
            if rc == 0:
                return clamped
        return await asyncio.to_thread(_set_coredisplay_brightness, clamped, display_index)

    async def system_volume_brightness(
        self, params: SystemVolumeBrightnessInput
    ) -> SystemVolumeBrightnessOutput:
        """Read or update macOS CoreAudio master volume/mute and display brightness."""
        mode = params.mode
        target = params.target
        if mode == VolumeBrightnessMode.SET and (
            params.value is None or params.value < 0 or params.value > 100
        ):
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mode='set' requires integer value in range 0..100",
            )
        if mode == VolumeBrightnessMode.DELTA and params.value is None:
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mode='delta' requires integer value in range -100..100",
            )
        if target == VolumeBrightnessTarget.BRIGHTNESS and mode in (
            VolumeBrightnessMode.MUTE,
            VolumeBrightnessMode.UNMUTE,
        ):
            raise MacosToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mute/unmute is only supported for audio volume",
            )

        vol_pct: int | None = None
        muted: bool | None = None
        bright_pct: int | None = None

        if target in (VolumeBrightnessTarget.VOLUME, VolumeBrightnessTarget.BOTH):
            if self._volume_getter is not None:
                cur_vol, cur_muted = await asyncio.to_thread(self._volume_getter)
            else:
                cur_vol, cur_muted = await self._native_volume_get()

            async def _set_vol(p: int | None, m: bool | None) -> tuple[int, bool]:
                if self._volume_setter is not None:
                    return await asyncio.to_thread(self._volume_setter, p, m)
                return await self._native_volume_set(p, m)

            if mode == VolumeBrightnessMode.GET:
                vol_pct, muted = cur_vol, cur_muted
            elif mode == VolumeBrightnessMode.SET and params.value is not None:
                vol_pct, muted = await _set_vol(params.value, None)
            elif mode == VolumeBrightnessMode.DELTA and params.value is not None:
                vol_pct, muted = await _set_vol(max(0, min(100, cur_vol + params.value)), None)
            elif mode == VolumeBrightnessMode.MUTE:
                vol_pct, muted = await _set_vol(None, True)
            elif mode == VolumeBrightnessMode.UNMUTE:
                vol_pct, muted = await _set_vol(None, False)

        if target in (VolumeBrightnessTarget.BRIGHTNESS, VolumeBrightnessTarget.BOTH):
            if self._brightness_getter is not None:
                cur_bright = await asyncio.to_thread(self._brightness_getter, params.display_index)
            else:
                cur_bright = await self._native_brightness_get(params.display_index)

            async def _set_bright(p: int) -> int | None:
                if self._brightness_setter is not None:
                    return await asyncio.to_thread(self._brightness_setter, p, params.display_index)
                return await self._native_brightness_set(p, params.display_index)

            if mode in (
                VolumeBrightnessMode.GET,
                VolumeBrightnessMode.MUTE,
                VolumeBrightnessMode.UNMUTE,
            ):
                bright_pct = cur_bright
            elif mode == VolumeBrightnessMode.SET and params.value is not None:
                bright_pct = await _set_bright(params.value)
            elif mode == VolumeBrightnessMode.DELTA and params.value is not None:
                base = cur_bright if cur_bright is not None else 50
                bright_pct = await _set_bright(max(0, min(100, base + params.value)))

            if (
                target == VolumeBrightnessTarget.BRIGHTNESS
                and bright_pct is None
                and mode
                in (
                    VolumeBrightnessMode.GET,
                    VolumeBrightnessMode.SET,
                    VolumeBrightnessMode.DELTA,
                )
            ):
                raise MacosToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    "macOS display brightness control unavailable (no CoreDisplay/brightness CLI)",
                )

        return SystemVolumeBrightnessOutput(
            volume_percent=vol_pct,
            muted=muted,
            brightness_percent=bright_pct,
        )

    async def clipboard_manage(self, params: ClipboardManageInput) -> ClipboardManageOutput:
        """Read secret-redacted quarantined clipboard text, or write/clear with Tier-2 nonce."""
        if params.action == ClipboardAction.READ:
            if self._clipboard_reader is not None:
                raw_text = await asyncio.to_thread(self._clipboard_reader)
            else:
                self._require_darwin("macOS pbcopy/pbpaste clipboard")
                pbpaste = shutil.which("pbpaste") or "/usr/bin/pbpaste"
                _, raw_text = await _exec_cmd([pbpaste])
            redacted = redact_secrets(raw_text)
            truncated = len(redacted) > _MAX_OUTPUT_CHARS
            quarantined = quarantine_untrusted_text(
                "clipboard", redacted, max_chars=_MAX_OUTPUT_CHARS
            )
            return ClipboardManageOutput(
                action=params.action.value,
                quarantined_content=quarantined,
                truncated=truncated,
            )

        if not params.confirmation_nonce:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Clipboard '{params.action.value}' requires Tier-2 voice confirmation",
                retryable=True,
            )

        if params.action == ClipboardAction.WRITE:
            if params.text is None:
                raise MacosToolError(
                    ToolErrorCode.VALIDATION_ERROR,
                    "clipboard.manage action='write' requires non-null 'text'",
                )
            clean_text = unwrap_untrusted_clipboard_text(params.text)
            if self._clipboard_writer is not None:
                await asyncio.to_thread(self._clipboard_writer, clean_text)
            else:
                self._require_darwin("macOS pbcopy/pbpaste clipboard")
                pbcopy = shutil.which("pbcopy") or "/usr/bin/pbcopy"
                await _exec_cmd([pbcopy], stdin_bytes=clean_text.encode("utf-8"))
            redacted = redact_secrets(clean_text)
            truncated = len(redacted) > _MAX_OUTPUT_CHARS
            return ClipboardManageOutput(
                action=params.action.value,
                quarantined_content=quarantine_untrusted_text(
                    "clipboard", redacted, max_chars=_MAX_OUTPUT_CHARS
                ),
                truncated=truncated,
            )

        if self._clipboard_writer is not None:
            await asyncio.to_thread(self._clipboard_writer, None)
        else:
            self._require_darwin("macOS pbcopy/pbpaste clipboard")
            pbcopy = shutil.which("pbcopy") or "/usr/bin/pbcopy"
            await _exec_cmd([pbcopy], stdin_bytes=b"")
        return ClipboardManageOutput(
            action=params.action.value,
            quarantined_content=None,
            truncated=False,
        )

    async def file_search(self, params: FileSearchInput) -> FileSearchOutput:
        """Search filenames strictly inside PathGuard-validated user scope roots."""
        try:
            self._path_guard.resolve_in_scope(params.scope, params.query)
        except PathSecurityError as exc:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Blocked unsafe file.search query: {exc}",
            ) from exc

        scope_root = self._path_guard.get_root(params.scope)

        def _scan() -> list[FileMatch]:
            if not scope_root.exists() or not scope_root.is_dir():
                return []
            needle = params.query.strip().lower()
            matches: list[FileMatch] = []
            stack: list[Path] = [scope_root]
            deadline = time.monotonic() + 3.5
            while stack and len(matches) < params.max_results and time.monotonic() < deadline:
                current_dir = stack.pop()
                try:
                    entries = sorted(current_dir.iterdir(), key=lambda p: p.name.lower())
                except OSError:
                    continue
                for entry in entries:
                    if len(matches) >= params.max_results or time.monotonic() >= deadline:
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir():
                            if entry.name.lower() in _SKIP_SEARCH_DIRS:
                                continue
                            if self._path_guard.is_safe_match(params.scope, entry):
                                stack.append(entry)
                            continue
                        if not entry.is_file() or not self._path_guard.is_safe_match(
                            params.scope, entry
                        ):
                            continue
                        rel_str = entry.relative_to(scope_root).as_posix()
                        if needle in entry.name.lower() or needle in rel_str.lower():
                            stat = entry.stat()
                            mod_iso = (
                                datetime.fromtimestamp(stat.st_mtime, tz=UTC)
                                .isoformat()
                                .replace("+00:00", "Z")
                            )
                            matches.append(
                                FileMatch(
                                    relative_path=rel_str,
                                    size_bytes=max(0, int(stat.st_size)),
                                    modified_utc=mod_iso,
                                )
                            )
                    except OSError:
                        continue
            return matches

        matches = await asyncio.to_thread(_scan)
        return FileSearchOutput(scope_root=str(scope_root), matches=matches)

    async def shell_safe_run(self, params: ShellSafeRunInput) -> ShellSafeRunOutput:
        """Execute strictly allowlisted enum-dispatched read-only diagnostics."""
        cmd = params.command_id
        exit_code = 0
        stdout_text = ""

        if cmd == AllowedShellCommandId.SYSTEM_UPTIME:
            boot_ts = await asyncio.to_thread(psutil.boot_time)
            boot_iso = datetime.fromtimestamp(boot_ts, tz=UTC).isoformat().replace("+00:00", "Z")
            uptime_s = max(0, int(datetime.now(UTC).timestamp() - boot_ts))
            stdout_text = f"bootUtc={boot_iso} uptimeSeconds={uptime_s}"
        elif cmd == AllowedShellCommandId.DISK_FREE_SUMMARY:
            def _disk_summary() -> str:
                lines: list[str] = []
                for part in psutil.disk_partitions(all=False):
                    try:
                        usage = psutil.disk_usage(part.mountpoint)
                    except OSError:
                        continue
                    free_gb = usage.free / (1024**3)
                    total_gb = usage.total / (1024**3)
                    lines.append(f"{part.mountpoint} free={free_gb:.1f}GB/{total_gb:.1f}GB")
                return "; ".join(lines) if lines else "no mounted partitions"

            stdout_text = await asyncio.to_thread(_disk_summary)
        elif cmd == AllowedShellCommandId.ACTIVE_PROCESSES_SUMMARY:
            def _proc_summary() -> str:
                items: list[str] = []
                for proc in psutil.process_iter(["pid", "name"]):
                    try:
                        name = str(proc.info.get("name") or "")
                        pid = int(proc.info.get("pid") or 0)
                        if name:
                            items.append(f"{name}({pid})")
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                    if len(items) >= 20:
                        break
                return ", ".join(items)

            stdout_text = await asyncio.to_thread(_proc_summary)
        elif cmd == AllowedShellCommandId.AUDIO_DEVICES_LIST:
            if self._platform_name != "darwin":
                stdout_text = "audio enumeration unavailable on non-macOS host"
            else:
                sp_bin = shutil.which("system_profiler") or "/usr/sbin/system_profiler"
                rc, raw_json = await _exec_cmd(
                    [sp_bin, "SPAudioDataType", "-json"], timeout_s=3.5
                )
                exit_code = rc
                try:
                    parsed: dict[str, Any] = json.loads(raw_json)
                    items_raw = parsed.get("SPAudioDataType", [{}])[0].get("_items", [])
                    names = [str(it.get("_name", "")) for it in items_raw if it.get("_name")]
                    stdout_text = "; ".join(names[:15]) if names else "default CoreAudio device"
                except ValueError:
                    stdout_text = raw_json[:512] or "default CoreAudio device"
        elif cmd == AllowedShellCommandId.NETWORK_PING_GATEWAY:
            target_ip = await _extract_gateway_ip()
            if not re.fullmatch(r"[0-9.]+", target_ip):
                raise MacosToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Gateway address failed strict IPv4 allowlist check",
                )
            ping_args = (
                ["-n", "1", "-w", "1000"] if sys.platform == "win32" else ["-c", "1", "-W", "1000"]
            )
            ping_bin = shutil.which("ping") or "ping"
            proc = await asyncio.create_subprocess_exec(
                ping_bin,
                *ping_args,
                target_ip,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                raw_out, _ = await asyncio.wait_for(proc.communicate(), timeout=3.0)
            except TimeoutError as exc:
                proc.kill()
                await proc.wait()
                raise MacosToolError(
                    ToolErrorCode.TIMEOUT,
                    "Gateway ping timed out",
                    retryable=True,
                ) from exc
            exit_code = int(proc.returncode or 0)
            stdout_text = raw_out.decode("utf-8", errors="replace").strip()
        else:
            raise MacosToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                f"Command '{cmd}' is not on the strict allowlist",
            )

        truncated = len(stdout_text) > _MAX_OUTPUT_CHARS
        quarantined = quarantine_untrusted_text(
            f"shell:{cmd.value}", stdout_text, max_chars=_MAX_OUTPUT_CHARS
        )
        return ShellSafeRunOutput(
            command_id=cmd.value,
            exit_code=exit_code,
            quarantined_stdout=quarantined,
            truncated=truncated,
        )

    async def _run_control_cmd(self, cmd: list[str]) -> tuple[int, str]:
        if self._control_cmd_runner is not None:
            return await self._control_cmd_runner(cmd)
        self._require_darwin("macOS Control Center")
        return await _exec_cmd(cmd, timeout_s=3.5)

    async def system_control_center(
        self, params: SystemControlCenterInput
    ) -> SystemControlCenterOutput:
        """Inspect or safely adjust macOS Control Center / System Settings state."""
        target = params.target
        action = params.action

        if action == ControlCenterAction.OPEN_SETTINGS:
            url = _MACOS_SETTINGS_URLS[target]
            if self._uri_opener is not None:
                await asyncio.to_thread(self._uri_opener, url)
            else:
                self._require_darwin("macOS System Settings")
                open_bin = shutil.which("open") or "/usr/bin/open"
                await _exec_cmd([open_bin, url])
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=ControlToggleState.UNKNOWN,
                method_used="macos_system_preferences",
                detail=f"Opened macOS System Settings ({url}).",
                toggles=[],
                settings_uri_opened=url,
            )

        if target in {
            ControlCenterTarget.MOBILE_DATA,
            ControlCenterTarget.FLASHLIGHT,
            ControlCenterTarget.ROTATION_LOCK,
        }:
            raise MacosToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                (
                    f"HARDWARE_UNAVAILABLE: {target.value} control is not supported on "
                    "macOS desktops."
                ),
            )

        if target == ControlCenterTarget.ALL_STATUS:
            wifi_rc, wifi_out = await self._run_control_cmd(
                ["networksetup", "-getairportpower", "en0"]
            )
            wifi_state = (
                ControlToggleState.ON
                if wifi_rc == 0 and ": on" in wifi_out.lower()
                else ControlToggleState.OFF
                if wifi_rc == 0 and ": off" in wifi_out.lower()
                else ControlToggleState.UNKNOWN
            )
            dark_rc, dark_out = await self._run_control_cmd(
                ["defaults", "read", "-g", "AppleInterfaceStyle"]
            )
            dark_state = (
                ControlToggleState.ON
                if dark_rc == 0 and "dark" in dark_out.lower()
                else ControlToggleState.OFF
            )
            toggles = [
                ControlToggleSnapshot(
                    target=ControlCenterTarget.WIFI,
                    state=wifi_state,
                    supported=True,
                    method_used="macos_networksetup",
                    detail=f"Wi-Fi is {wifi_state.value}.",
                ),
                ControlToggleSnapshot(
                    target=ControlCenterTarget.DARK_THEME,
                    state=dark_state,
                    supported=True,
                    method_used="macos_defaults",
                    detail=f"Dark appearance is {dark_state.value}.",
                ),
                ControlToggleSnapshot(
                    target=ControlCenterTarget.FLASHLIGHT,
                    state=ControlToggleState.UNAVAILABLE,
                    supported=False,
                    method_used="none",
                    detail="HARDWARE_UNAVAILABLE: No torch hardware on macOS.",
                ),
            ]
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=ControlToggleState.ON,
                method_used="macos_system_status",
                detail=f"Wi-Fi {wifi_state.value}, Dark theme {dark_state.value}.",
                toggles=toggles,
                settings_uri_opened=None,
            )

        if target == ControlCenterTarget.WIFI:
            rc, out = await self._run_control_cmd(["networksetup", "-getairportpower", "en0"])
            cur = (
                ControlToggleState.ON
                if rc == 0 and ": on" in out.lower()
                else ControlToggleState.OFF
                if rc == 0 and ": off" in out.lower()
                else ControlToggleState.UNKNOWN
            )
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="macos_networksetup",
                    detail=f"Wi-Fi is {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            want_on = (
                True
                if action == ControlCenterAction.ON
                else False
                if action == ControlCenterAction.OFF
                else (cur != ControlToggleState.ON)
            )
            desired = ControlToggleState.ON if want_on else ControlToggleState.OFF
            if action in {ControlCenterAction.ON, ControlCenterAction.OFF} and cur == desired:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=True,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="macos_networksetup",
                    detail=f"Wi-Fi is already {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            set_rc, set_err = await self._run_control_cmd(
                ["networksetup", "-setairportpower", "en0", "on" if want_on else "off"]
            )
            if set_rc != 0:
                raise MacosToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    f"networksetup failed to set Wi-Fi: {set_err}",
                )
            return SystemControlCenterOutput(
                executed=True,
                changed=True,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=desired,
                method_used="macos_networksetup",
                detail=f"Wi-Fi turned {desired.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        if target == ControlCenterTarget.DARK_THEME:
            rc, out = await self._run_control_cmd(
                ["defaults", "read", "-g", "AppleInterfaceStyle"]
            )
            cur = (
                ControlToggleState.ON
                if rc == 0 and "dark" in out.lower()
                else ControlToggleState.OFF
            )
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="macos_defaults",
                    detail=f"Dark theme is {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            want_on = (
                True
                if action == ControlCenterAction.ON
                else False
                if action == ControlCenterAction.OFF
                else (cur != ControlToggleState.ON)
            )
            desired = ControlToggleState.ON if want_on else ControlToggleState.OFF
            if action in {ControlCenterAction.ON, ControlCenterAction.OFF} and cur == desired:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=True,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="macos_defaults",
                    detail=f"Dark theme is already {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            mode_bool = "true" if want_on else "false"
            apple_script = (
                'tell application "System Events" to tell appearance preferences '
                f"to set dark mode to {mode_bool}"
            )
            if self._control_cmd_runner is not None:
                await self._control_cmd_runner(["osascript", "-e", apple_script])
            else:
                self._require_darwin("macOS Dark Mode")
                await run_osascript(apple_script)
            return SystemControlCenterOutput(
                executed=True,
                changed=True,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=desired,
                method_used="macos_osascript",
                detail=f"Dark theme turned {desired.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        if target == ControlCenterTarget.BLUETOOTH:
            blueutil = shutil.which("blueutil")
            if self._control_cmd_runner is None and not blueutil:
                raise MacosToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    (
                        "blueutil CLI not installed for macOS Bluetooth toggle; "
                        "use action='open_settings'."
                    ),
                )
            bin_name = blueutil or "blueutil"
            rc, out = await self._run_control_cmd([bin_name, "-p"])
            cur = (
                ControlToggleState.ON
                if rc == 0 and out.strip() == "1"
                else ControlToggleState.OFF
            )
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="macos_blueutil",
                    detail=f"Bluetooth is {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            want_on = (
                True
                if action == ControlCenterAction.ON
                else False
                if action == ControlCenterAction.OFF
                else (cur != ControlToggleState.ON)
            )
            desired = ControlToggleState.ON if want_on else ControlToggleState.OFF
            if action in {ControlCenterAction.ON, ControlCenterAction.OFF} and cur == desired:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=True,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="macos_blueutil",
                    detail=f"Bluetooth is already {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            await self._run_control_cmd([bin_name, "-p", "1" if want_on else "0"])
            return SystemControlCenterOutput(
                executed=True,
                changed=True,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=desired,
                method_used="macos_blueutil",
                detail=f"Bluetooth turned {desired.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        raise MacosToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            (
                f"macOS does not expose an automated non-GUI toggle for '{target.value}'; "
                "use action='open_settings'."
            ),
        )
