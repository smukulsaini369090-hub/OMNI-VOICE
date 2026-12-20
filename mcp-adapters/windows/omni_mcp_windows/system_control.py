"""Windows native system controls: media, power, audio/brightness, clipboard, file search, shell."""

from __future__ import annotations

import asyncio
import ctypes
import gc
import re
import shutil
import subprocess  # noqa: S404
import sys
import time
import warnings
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
    FileMatch,
    FileSearchInput,
    FileSearchOutput,
    MediaCommand,
    PowerAction,
    ShellSafeRunInput,
    ShellSafeRunOutput,
    SystemMediaInput,
    SystemMediaOutput,
    SystemPowerInput,
    SystemPowerOutput,
    SystemVolumeBrightnessInput,
    SystemVolumeBrightnessOutput,
    VolumeBrightnessMode,
    VolumeBrightnessTarget,
)

from omni_mcp_windows.uia_control import WindowsToolError, com_thread_scope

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


def _default_media_handler(command: str, _target_player: str | None) -> tuple[bool, str | None]:
    if sys.platform != "win32":
        return False, None
    import win32api
    import win32con

    vk_map = {
        MediaCommand.PLAY.value: 0xB3,
        MediaCommand.PAUSE.value: 0xB3,
        MediaCommand.TOGGLE.value: 0xB3,
        MediaCommand.NEXT.value: 0xB0,
        MediaCommand.PREVIOUS.value: 0xB1,
        MediaCommand.STOP.value: 0xB2,
    }
    vk_code = vk_map[command]
    win32api.keybd_event(vk_code, 0, 0, 0)
    win32api.keybd_event(vk_code, 0, win32con.KEYEVENTF_KEYUP, 0)
    return True, None


def _default_power_executor(action: str) -> bool:
    if sys.platform != "win32":
        return False
    windll = getattr(ctypes, "windll", None)
    if action == PowerAction.LOCK.value:
        if windll is None:
            return False
        return bool(windll.user32.LockWorkStation())
    if action == PowerAction.SLEEP.value:
        if windll is None:
            return False
        return bool(windll.powrprof.SetSuspendState(0, 0, 0))
    if action == PowerAction.DISPLAY_OFF.value:
        import win32con
        import win32gui

        win32gui.SendMessageTimeout(
            win32con.HWND_BROADCAST,
            win32con.WM_SYSCOMMAND,
            win32con.SC_MONITORPOWER,
            2,
            win32con.SMTO_ABORTIFHUNG,
            500,
        )
        return True
    return False


def _get_endpoint_volume() -> Any:
    import comtypes
    from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume

    speakers = AudioUtilities.GetSpeakers()
    if hasattr(speakers, "EndpointVolume"):
        return speakers.EndpointVolume
    interface = speakers.Activate(IAudioEndpointVolume._iid_, comtypes.CLSCTX_ALL, None)
    return comtypes.cast(interface, comtypes.POINTER(IAudioEndpointVolume))


def _default_volume_getter() -> tuple[int, bool]:
    if sys.platform != "win32":
        raise WindowsToolError(ToolErrorCode.UNSUPPORTED_ON_PLATFORM, "WASAPI requires Windows")
    with com_thread_scope():
        endpoint = _get_endpoint_volume()
        try:
            scalar = float(endpoint.GetMasterVolumeLevelScalar())
            muted = bool(endpoint.GetMute())
            return max(0, min(100, round(scalar * 100))), muted
        finally:
            del endpoint
            gc.collect(0)


def _default_volume_setter(percent: int | None, muted: bool | None) -> tuple[int, bool]:
    if sys.platform != "win32":
        raise WindowsToolError(ToolErrorCode.UNSUPPORTED_ON_PLATFORM, "WASAPI requires Windows")
    with com_thread_scope():
        endpoint = _get_endpoint_volume()
        try:
            if percent is not None:
                clamped = max(0, min(100, int(percent)))
                endpoint.SetMasterVolumeLevelScalar(clamped / 100.0, None)
            if muted is not None:
                endpoint.SetMute(1 if muted else 0, None)
            scalar = float(endpoint.GetMasterVolumeLevelScalar())
            current_muted = bool(endpoint.GetMute())
            return max(0, min(100, round(scalar * 100))), current_muted
        finally:
            del endpoint
            gc.collect(0)


def _import_sbc() -> Any:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        import screen_brightness_control as sbc

        return sbc


def _default_brightness_getter(display_index: int) -> int | None:
    if sys.platform != "win32":
        return None
    try:
        sbc = _import_sbc()
        list_fn = getattr(sbc, "list_monitors", None)
        if callable(list_fn) and display_index > 0:
            monitors = list_fn()
            if isinstance(monitors, list) and display_index >= len(monitors):
                return None
        values = sbc.get_brightness(display=display_index)
        if isinstance(values, list) and values and values[0] is not None:
            return max(0, min(100, int(values[0])))
        return None
    except Exception as exc:
        _LOGGER.debug("brightness_get_unavailable", display=display_index, error=str(exc))
        return None


def _default_brightness_setter(percent: int, display_index: int) -> int | None:
    if sys.platform != "win32":
        return None
    try:
        sbc = _import_sbc()
        list_fn = getattr(sbc, "list_monitors", None)
        if callable(list_fn) and display_index > 0:
            monitors = list_fn()
            if isinstance(monitors, list) and display_index >= len(monitors):
                return None
        clamped = max(0, min(100, int(percent)))
        result = sbc.set_brightness(clamped, display=display_index)
        if isinstance(result, list) and (not result or result[0] is None):
            return None
        return clamped
    except Exception as exc:
        _LOGGER.warning("brightness_set_unavailable", display=display_index, error=str(exc))
        return None


def _get_win32clipboard() -> Any:
    import win32clipboard  # type: ignore[import-untyped]

    return win32clipboard


def _open_clipboard_with_retry(wb: Any, attempts: int = 5) -> None:
    for idx in range(attempts):
        try:
            wb.OpenClipboard(None)
            return
        except Exception as exc:
            is_busy = getattr(exc, "winerror", None) == 5 or "access is denied" in str(exc).lower()
            if not is_busy or idx + 1 >= attempts:
                raise WindowsToolError(
                    ToolErrorCode.TIMEOUT if is_busy else ToolErrorCode.INTERNAL_ERROR,
                    f"Clipboard busy or inaccessible: {exc}",
                    retryable=is_busy,
                    remediation_hint="Close clipboard manager or retry shortly.",
                ) from exc
            time.sleep(0.02 * (idx + 1))


def _default_clipboard_reader() -> str:
    if sys.platform != "win32":
        return ""
    wb = _get_win32clipboard()
    _open_clipboard_with_retry(wb)
    try:
        if wb.IsClipboardFormatAvailable(wb.CF_UNICODETEXT):
            data = wb.GetClipboardData(wb.CF_UNICODETEXT)
            return str(data) if data is not None else ""
        return ""
    finally:
        wb.CloseClipboard()


def _default_clipboard_writer(text: str | None) -> None:
    if sys.platform != "win32":
        return
    wb = _get_win32clipboard()
    _open_clipboard_with_retry(wb)
    try:
        wb.EmptyClipboard()
        if text is not None:
            wb.SetClipboardData(wb.CF_UNICODETEXT, text)
    finally:
        wb.CloseClipboard()


def _extract_gateway_ip() -> str:
    if sys.platform == "win32":
        route_exe = shutil.which("route")
        default_route_dest = ".".join(["0", "0", "0", "0"])
        if route_exe:
            try:
                res = subprocess.run(  # noqa: S603
                    [route_exe, "print", "-4", default_route_dest],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        cols = line.split()
                        if (
                            len(cols) >= 4
                            and cols[0] == default_route_dest
                            and cols[1] == default_route_dest
                            and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", cols[2])
                        ):
                            return cols[2]
            except Exception as exc:
                _LOGGER.debug("gateway_route_probe_failed", error=str(exc))
    return "127.0.0.1"


class WindowsSystemController:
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
    ) -> None:
        self._path_guard = path_guard or PathGuard()
        self._media_handler = media_handler or _default_media_handler
        self._power_executor = power_executor or _default_power_executor
        self._volume_getter = volume_getter or _default_volume_getter
        self._volume_setter = volume_setter or _default_volume_setter
        self._brightness_getter = brightness_getter or _default_brightness_getter
        self._brightness_setter = brightness_setter or _default_brightness_setter
        self._clipboard_reader = clipboard_reader or _default_clipboard_reader
        self._clipboard_writer = clipboard_writer or _default_clipboard_writer

    async def system_media(self, params: SystemMediaInput) -> SystemMediaOutput:
        """Send Win32 media transport key events without blocking the event loop."""
        executed, active_track = await asyncio.to_thread(
            self._media_handler, params.command.value, params.target_player
        )
        return SystemMediaOutput(
            executed=bool(executed),
            command=params.command.value,
            active_track=active_track,
        )

    async def system_power(self, params: SystemPowerInput) -> SystemPowerOutput:
        """Query battery/AC status or execute Tier-1/Tier-2 OS power actions."""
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

        if params.action in (PowerAction.RESTART, PowerAction.SHUTDOWN):
            if not params.confirmation_nonce:
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_2_REQUIRED,
                    f"Power action '{params.action.value}' requires Tier-2 voice confirmation",
                    retryable=True,
                    remediation_hint="Confirm shutdown/restart via voice within 15 seconds.",
                )
            if self._power_executor is not _default_power_executor:
                executed = await asyncio.to_thread(self._power_executor, params.action.value)
            else:
                flag = "/r" if params.action == PowerAction.RESTART else "/s"
                proc = await asyncio.create_subprocess_exec(
                    "shutdown.exe",
                    flag,
                    "/t",
                    "5",
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                rc = await proc.wait()
                executed = rc == 0
            return SystemPowerOutput(
                executed=bool(executed),
                action=params.action.value,
                battery_percent=battery_pct,
                on_ac_power=on_ac,
            )

        executed = await asyncio.to_thread(self._power_executor, params.action.value)
        return SystemPowerOutput(
            executed=bool(executed),
            action=params.action.value,
            battery_percent=battery_pct,
            on_ac_power=on_ac,
        )

    async def system_volume_brightness(
        self, params: SystemVolumeBrightnessInput
    ) -> SystemVolumeBrightnessOutput:
        """Read or update WASAPI master audio volume/mute and display brightness."""
        mode = params.mode
        target = params.target
        if mode == VolumeBrightnessMode.SET and (
            params.value is None or params.value < 0 or params.value > 100
        ):
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mode='set' requires integer value in range 0..100",
            )
        if mode == VolumeBrightnessMode.DELTA and params.value is None:
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mode='delta' requires integer value in range -100..100",
            )
        if target == VolumeBrightnessTarget.BRIGHTNESS and mode in (
            VolumeBrightnessMode.MUTE,
            VolumeBrightnessMode.UNMUTE,
        ):
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mute/unmute is only supported for audio volume",
            )

        vol_pct: int | None = None
        muted: bool | None = None
        bright_pct: int | None = None

        if target in (VolumeBrightnessTarget.VOLUME, VolumeBrightnessTarget.BOTH):
            cur_vol, cur_muted = await asyncio.to_thread(self._volume_getter)
            if mode == VolumeBrightnessMode.GET:
                vol_pct, muted = cur_vol, cur_muted
            elif mode == VolumeBrightnessMode.SET and params.value is not None:
                vol_pct, muted = await asyncio.to_thread(self._volume_setter, params.value, None)
            elif mode == VolumeBrightnessMode.DELTA and params.value is not None:
                new_vol = max(0, min(100, cur_vol + params.value))
                vol_pct, muted = await asyncio.to_thread(self._volume_setter, new_vol, None)
            elif mode == VolumeBrightnessMode.MUTE:
                vol_pct, muted = await asyncio.to_thread(self._volume_setter, None, True)
            elif mode == VolumeBrightnessMode.UNMUTE:
                vol_pct, muted = await asyncio.to_thread(self._volume_setter, None, False)

        if target in (VolumeBrightnessTarget.BRIGHTNESS, VolumeBrightnessTarget.BOTH):
            cur_bright = await asyncio.to_thread(self._brightness_getter, params.display_index)
            if mode in (
                VolumeBrightnessMode.GET,
                VolumeBrightnessMode.MUTE,
                VolumeBrightnessMode.UNMUTE,
            ):
                bright_pct = cur_bright
            elif mode == VolumeBrightnessMode.SET and params.value is not None:
                bright_pct = await asyncio.to_thread(
                    self._brightness_setter, params.value, params.display_index
                )
            elif mode == VolumeBrightnessMode.DELTA and params.value is not None:
                base = cur_bright if cur_bright is not None else 50
                new_bright = max(0, min(100, base + params.value))
                bright_pct = await asyncio.to_thread(
                    self._brightness_setter, new_bright, params.display_index
                )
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
                raise WindowsToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    "Display brightness control unavailable (DDC-CI/WMI unsupported)",
                    retryable=False,
                )

        return SystemVolumeBrightnessOutput(
            volume_percent=vol_pct,
            muted=muted,
            brightness_percent=bright_pct,
        )

    async def clipboard_manage(self, params: ClipboardManageInput) -> ClipboardManageOutput:
        """Read secret-redacted quarantined clipboard text, or write/clear with Tier-2 nonce."""
        if params.action == ClipboardAction.READ:
            raw_text = await asyncio.to_thread(self._clipboard_reader)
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
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Clipboard '{params.action.value}' requires Tier-2 voice confirmation",
                retryable=True,
            )

        if params.action == ClipboardAction.WRITE:
            if params.text is None:
                raise WindowsToolError(
                    ToolErrorCode.VALIDATION_ERROR,
                    "clipboard.manage action='write' requires non-null 'text'",
                )
            clean_text = unwrap_untrusted_clipboard_text(params.text)
            await asyncio.to_thread(self._clipboard_writer, clean_text)
            redacted = redact_secrets(clean_text)
            truncated = len(redacted) > _MAX_OUTPUT_CHARS
            return ClipboardManageOutput(
                action=params.action.value,
                quarantined_content=quarantine_untrusted_text(
                    "clipboard", redacted, max_chars=_MAX_OUTPUT_CHARS
                ),
                truncated=truncated,
            )

        await asyncio.to_thread(self._clipboard_writer, None)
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
            raise WindowsToolError(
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
                        if not entry.is_file():
                            continue
                        if not self._path_guard.is_safe_match(params.scope, entry):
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
            def _audio_list() -> str:
                if sys.platform != "win32":
                    return "audio enumeration unavailable on non-Windows host"
                with com_thread_scope():
                    try:
                        from pycaw.pycaw import AudioUtilities

                        devices = AudioUtilities.GetAllDevices()
                        names = [
                            str(getattr(d, "FriendlyName", "") or "")
                            for d in devices
                            if getattr(d, "FriendlyName", None)
                        ]
                        del devices
                        gc.collect(0)
                        return "; ".join(names[:15]) if names else "default audio device active"
                    except Exception as exc:
                        gc.collect(0)
                        return f"audio probe error: {exc}"

            stdout_text = await asyncio.to_thread(_audio_list)
        elif cmd == AllowedShellCommandId.NETWORK_PING_GATEWAY:
            target_ip = _extract_gateway_ip()
            if not re.fullmatch(r"[0-9.]+", target_ip):
                raise WindowsToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Gateway address failed strict IPv4 allowlist check",
                )
            ping_args = (
                ["-n", "1", "-w", "1000"] if sys.platform == "win32" else ["-c", "1", "-W", "1"]
            )
            proc = await asyncio.create_subprocess_exec(
                "ping",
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
                raise WindowsToolError(
                    ToolErrorCode.TIMEOUT,
                    "Gateway ping timed out",
                    retryable=True,
                ) from exc
            exit_code = int(proc.returncode or 0)
            stdout_text = raw_out.decode("utf-8", errors="replace").strip()
        else:
            raise WindowsToolError(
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
