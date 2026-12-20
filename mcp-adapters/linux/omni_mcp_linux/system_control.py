"""Linux system controls: wpctl/pactl, brightnessctl/sysfs, clipboard, PathGuard, safe shell."""

from __future__ import annotations

import asyncio
import re
import shutil
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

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

from omni_mcp_linux.dbus_bridge import LinuxDbusBridge, LinuxToolError
from omni_mcp_linux.input_control import DisplaySessionType, SessionDetector, detect_display_server

_LOGGER = structlog.get_logger(__name__)

_MAX_OUTPUT_CHARS = 2048
_SKIP_SEARCH_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "node_modules", "__pycache__", ".ssh", ".aws", ".gnupg"}
)

VolumeGetter = Callable[[], tuple[int, bool]]
VolumeSetter = Callable[[int | None, bool | None], tuple[int, bool]]
BrightnessGetter = Callable[[int], int | None]
BrightnessSetter = Callable[[int, int], int | None]
ClipboardReader = Callable[[], str]
ClipboardWriter = Callable[[str | None], None]
ControlCmdRunner = Callable[[list[str]], Awaitable[tuple[int, str]]]
UriOpener = Callable[[str], None]

_LINUX_SETTINGS_PANELS: Final[dict[ControlCenterTarget, str]] = {
    ControlCenterTarget.ALL_STATUS: "overview",
    ControlCenterTarget.WIFI: "wifi",
    ControlCenterTarget.BLUETOOTH: "bluetooth",
    ControlCenterTarget.AIRPLANE_MODE: "network",
    ControlCenterTarget.HOTSPOT: "wifi",
    ControlCenterTarget.MOBILE_DATA: "wwan",
    ControlCenterTarget.NIGHT_LIGHT: "display",
    ControlCenterTarget.BATTERY_SAVER: "power",
    ControlCenterTarget.DND: "notifications",
    ControlCenterTarget.LOCATION: "privacy",
    ControlCenterTarget.ROTATION_LOCK: "display",
    ControlCenterTarget.CAST: "display",
    ControlCenterTarget.DARK_THEME: "appearance",
    ControlCenterTarget.FLASHLIGHT: "overview",
}


async def _exec_cmd(
    cmd: list[str],
    *,
    stdin_bytes: bytes | None = None,
    timeout_s: float = 3.0,
    discard_output: bool = False,
) -> tuple[int, str]:
    out_target = asyncio.subprocess.DEVNULL if discard_output else asyncio.subprocess.PIPE
    err_target = asyncio.subprocess.DEVNULL if discard_output else asyncio.subprocess.PIPE
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=out_target,
        stderr=err_target,
    )
    try:
        out_b, _ = await asyncio.wait_for(proc.communicate(input=stdin_bytes), timeout=timeout_s)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise LinuxToolError(
            ToolErrorCode.TIMEOUT,
            f"Linux command timed out: {cmd[0]}",
            retryable=True,
        ) from exc
    return int(proc.returncode or 0), (out_b or b"").decode("utf-8", errors="replace").strip()


def _read_sysfs_backlight(display_index: int) -> int | None:
    backlight_root = Path("/sys/class/backlight")
    if not backlight_root.is_dir():
        return None
    dirs = sorted(p for p in backlight_root.iterdir() if p.is_dir())
    if display_index >= len(dirs):
        return None
    target_dir = dirs[display_index]
    try:
        cur = int((target_dir / "brightness").read_text(encoding="utf-8").strip())
        maximum = int((target_dir / "max_brightness").read_text(encoding="utf-8").strip())
        if maximum <= 0:
            return None
        return max(0, min(100, round((cur * 100.0) / maximum)))
    except (OSError, ValueError):
        return None


def _extract_gateway_ip() -> str:
    route_file = Path("/proc/net/route")
    if sys.platform == "linux" and route_file.is_file():
        try:
            for line in route_file.read_text(encoding="utf-8").splitlines()[1:]:
                cols = line.split("\t")
                if len(cols) >= 3 and cols[1] == "00000000" and len(cols[2]) == 8:
                    raw = bytes.fromhex(cols[2])
                    ip_str = ".".join(str(b) for b in reversed(raw))
                    if re.fullmatch(r"[0-9.]+", ip_str):
                        return ip_str
        except (OSError, ValueError):
            return "127.0.0.1"
    return "127.0.0.1"


class LinuxSystemController:
    """Implements media, power, volume/brightness, clipboard, file search, and safe shell."""

    def __init__(
        self,
        *,
        path_guard: PathGuard | None = None,
        dbus_bridge: LinuxDbusBridge | None = None,
        session_detector: SessionDetector | None = None,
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
        self._dbus = dbus_bridge or LinuxDbusBridge()
        self._session_detector = session_detector or detect_display_server
        self._volume_getter = volume_getter
        self._volume_setter = volume_setter
        self._brightness_getter = brightness_getter
        self._brightness_setter = brightness_setter
        self._clipboard_reader = clipboard_reader
        self._clipboard_writer = clipboard_writer
        self._platform_name = platform_name or sys.platform
        self._control_cmd_runner = control_cmd_runner
        self._uri_opener = uri_opener

    def _require_linux(self, feature: str) -> None:
        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                f"{feature} is only supported on Linux",
            )

    async def system_media(self, params: SystemMediaInput) -> SystemMediaOutput:
        """Control Linux MPRIS2 media playback via D-Bus / playerctl."""
        executed, active_track = await self._dbus.control_mpris_media(
            params.command.value, params.target_player
        )
        return SystemMediaOutput(
            executed=bool(executed),
            command=params.command.value,
            active_track=active_track,
        )

    async def system_power(self, params: SystemPowerInput) -> SystemPowerOutput:
        """Query battery/AC status or execute Tier-1/Tier-2 Linux logind power actions."""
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
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Power action '{params.action.value}' requires Tier-2 voice confirmation",
                retryable=True,
                remediation_hint="Confirm shutdown/restart via voice within 15 seconds.",
            )

        executed = await self._dbus.execute_logind_power(params.action.value)
        return SystemPowerOutput(
            executed=bool(executed),
            action=params.action.value,
            battery_percent=battery_pct,
            on_ac_power=on_ac,
        )

    async def _native_volume_get(self) -> tuple[int, bool]:
        self._require_linux("PipeWire/PulseAudio volume")
        wpctl = shutil.which("wpctl")
        if wpctl:
            rc, out = await _exec_cmd([wpctl, "get-volume", "@DEFAULT_AUDIO_SINK@"])
            if rc == 0:
                m = re.search(r"Volume:\s*([0-9]*\.?[0-9]+)", out)
                vol = max(0, min(100, round(float(m.group(1)) * 100))) if m else 0
                muted = "[MUTED]" in out.upper()
                return vol, muted
        pactl = shutil.which("pactl")
        if pactl:
            rc, out = await _exec_cmd([pactl, "get-sink-volume", "@DEFAULT_SINK@"])
            rc_m, out_m = await _exec_cmd([pactl, "get-sink-mute", "@DEFAULT_SINK@"])
            if rc == 0:
                m = re.search(r"(\d+)%", out)
                vol = max(0, min(100, int(m.group(1)))) if m else 0
                muted = rc_m == 0 and "yes" in out_m.lower()
                return vol, muted
        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Neither wpctl (PipeWire) nor pactl (PulseAudio) is installed",
        )

    async def _native_volume_set(
        self, percent: int | None, muted: bool | None
    ) -> tuple[int, bool]:
        self._require_linux("PipeWire/PulseAudio volume")
        wpctl = shutil.which("wpctl")
        if wpctl:
            if percent is not None:
                clamped = max(0, min(100, int(percent)))
                await _exec_cmd([wpctl, "set-volume", "@DEFAULT_AUDIO_SINK@", f"{clamped}%"])
            if muted is not None:
                await _exec_cmd([wpctl, "set-mute", "@DEFAULT_AUDIO_SINK@", "1" if muted else "0"])
            return await self._native_volume_get()

        pactl = shutil.which("pactl")
        if pactl:
            if percent is not None:
                clamped = max(0, min(100, int(percent)))
                await _exec_cmd([pactl, "set-sink-volume", "@DEFAULT_SINK@", f"{clamped}%"])
            if muted is not None:
                await _exec_cmd([pactl, "set-sink-mute", "@DEFAULT_SINK@", "1" if muted else "0"])
            return await self._native_volume_get()

        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Neither wpctl nor pactl is installed",
        )

    async def _native_brightness_get(self, display_index: int) -> int | None:
        self._require_linux("Linux display brightness")
        brightnessctl = shutil.which("brightnessctl")
        if brightnessctl:
            rc, out = await _exec_cmd([brightnessctl, "-m"])
            if rc == 0:
                m = re.search(r"(\d+)%", out)
                if m:
                    return max(0, min(100, int(m.group(1))))
        return await asyncio.to_thread(_read_sysfs_backlight, display_index)

    async def _native_brightness_set(self, percent: int, _display_index: int) -> int | None:
        self._require_linux("Linux display brightness")
        brightnessctl = shutil.which("brightnessctl")
        if brightnessctl:
            clamped = max(0, min(100, int(percent)))
            rc, _ = await _exec_cmd([brightnessctl, "set", f"{clamped}%"])
            if rc == 0:
                return clamped
        return None

    async def system_volume_brightness(
        self, params: SystemVolumeBrightnessInput
    ) -> SystemVolumeBrightnessOutput:
        """Read or update Linux wpctl/pactl audio volume/mute and brightnessctl backlight."""
        mode = params.mode
        target = params.target
        if mode == VolumeBrightnessMode.SET and (
            params.value is None or params.value < 0 or params.value > 100
        ):
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mode='set' requires integer value in range 0..100",
            )
        if mode == VolumeBrightnessMode.DELTA and params.value is None:
            raise LinuxToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "mode='delta' requires integer value in range -100..100",
            )
        if target == VolumeBrightnessTarget.BRIGHTNESS and mode in (
            VolumeBrightnessMode.MUTE,
            VolumeBrightnessMode.UNMUTE,
        ):
            raise LinuxToolError(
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
                raise LinuxToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    "Linux display brightness control unavailable "
                    "(no brightnessctl/sysfs backlight)",
                )

        return SystemVolumeBrightnessOutput(
            volume_percent=vol_pct,
            muted=muted,
            brightness_percent=bright_pct,
        )

    async def _native_clipboard_read(self) -> str:
        self._require_linux("Linux clipboard access")
        session = self._session_detector()
        if session == DisplaySessionType.WAYLAND:
            wl_paste = shutil.which("wl-paste")
            if wl_paste:
                _, text = await _exec_cmd([wl_paste, "--no-newline"])
                return text
        xclip = shutil.which("xclip")
        if xclip:
            _, text = await _exec_cmd([xclip, "-o", "-selection", "clipboard"])
            return text
        xsel = shutil.which("xsel")
        if xsel:
            _, text = await _exec_cmd([xsel, "--clipboard", "--output"])
            return text
        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "No Linux clipboard utility found (wl-paste, xclip, or xsel)",
        )

    async def _native_clipboard_write(self, text: str | None) -> None:
        self._require_linux("Linux clipboard access")
        payload = b"" if text is None else text.encode("utf-8")
        session = self._session_detector()
        if session == DisplaySessionType.WAYLAND:
            wl_copy = shutil.which("wl-copy")
            if wl_copy:
                await _exec_cmd([wl_copy], stdin_bytes=payload, discard_output=True)
                return
        xclip = shutil.which("xclip")
        if xclip:
            await _exec_cmd(
                [xclip, "-i", "-selection", "clipboard"],
                stdin_bytes=payload,
                discard_output=True,
            )
            return
        xsel = shutil.which("xsel")
        if xsel:
            await _exec_cmd(
                [xsel, "--clipboard", "--input"],
                stdin_bytes=payload,
                discard_output=True,
            )
            return
        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "No Linux clipboard utility found (wl-copy, xclip, or xsel)",
        )

    async def clipboard_manage(self, params: ClipboardManageInput) -> ClipboardManageOutput:
        """Read secret-redacted quarantined clipboard text, or write/clear with Tier-2 nonce."""
        if params.action == ClipboardAction.READ:
            if self._clipboard_reader is not None:
                raw_text = await asyncio.to_thread(self._clipboard_reader)
            else:
                raw_text = await self._native_clipboard_read()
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
            raise LinuxToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Clipboard '{params.action.value}' requires Tier-2 voice confirmation",
                retryable=True,
            )

        if params.action == ClipboardAction.WRITE:
            if params.text is None:
                raise LinuxToolError(
                    ToolErrorCode.VALIDATION_ERROR,
                    "clipboard.manage action='write' requires non-null 'text'",
                )
            clean_text = unwrap_untrusted_clipboard_text(params.text)
            if self._clipboard_writer is not None:
                await asyncio.to_thread(self._clipboard_writer, clean_text)
            else:
                await self._native_clipboard_write(clean_text)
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
            await self._native_clipboard_write(None)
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
            raise LinuxToolError(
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
            if self._platform_name != "linux":
                stdout_text = "audio enumeration unavailable on non-Linux host"
            else:
                pactl = shutil.which("pactl")
                wpctl = shutil.which("wpctl")
                if pactl:
                    exit_code, stdout_text = await _exec_cmd([pactl, "list", "short", "sinks"])
                elif wpctl:
                    exit_code, stdout_text = await _exec_cmd([wpctl, "status"])
                else:
                    stdout_text = "no PipeWire/PulseAudio CLI tools installed"
        elif cmd == AllowedShellCommandId.NETWORK_PING_GATEWAY:
            target_ip = _extract_gateway_ip()
            if not re.fullmatch(r"[0-9.]+", target_ip):
                raise LinuxToolError(
                    ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    "Gateway address failed strict IPv4 allowlist check",
                )
            ping_args = (
                ["-n", "1", "-w", "1000"] if sys.platform == "win32" else ["-c", "1", "-W", "1"]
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
                raise LinuxToolError(
                    ToolErrorCode.TIMEOUT,
                    "Gateway ping timed out",
                    retryable=True,
                ) from exc
            exit_code = int(proc.returncode or 0)
            stdout_text = raw_out.decode("utf-8", errors="replace").strip()
        else:
            raise LinuxToolError(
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
        self._require_linux("Linux Control Center")
        exe = shutil.which(cmd[0])
        if not exe:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                f"Required Linux utility '{cmd[0]}' is not installed.",
            )
        return await _exec_cmd([exe, *cmd[1:]], timeout_s=3.5)

    async def system_control_center(
        self, params: SystemControlCenterInput
    ) -> SystemControlCenterOutput:
        """Inspect or safely adjust Linux NetworkManager/GNOME/BlueZ Quick Settings."""
        target = params.target
        action = params.action

        if action == ControlCenterAction.OPEN_SETTINGS:
            panel = _LINUX_SETTINGS_PANELS[target]
            if self._uri_opener is not None:
                await asyncio.to_thread(self._uri_opener, panel)
            else:
                self._require_linux("Linux GNOME Settings")
                cc_bin = shutil.which("gnome-control-center")
                if not cc_bin:
                    raise LinuxToolError(
                        ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                        "gnome-control-center not available on this desktop environment.",
                    )
                await asyncio.create_subprocess_exec(
                    cc_bin,
                    panel,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=ControlToggleState.UNKNOWN,
                method_used="linux_gnome_control_center",
                detail=f"Opened Linux Settings panel '{panel}'.",
                toggles=[],
                settings_uri_opened=f"gnome-control-center:{panel}",
            )

        if target in {
            ControlCenterTarget.MOBILE_DATA,
            ControlCenterTarget.FLASHLIGHT,
            ControlCenterTarget.ROTATION_LOCK,
        }:
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                f"HARDWARE_UNAVAILABLE: {target.value} control requires dedicated hardware.",
            )

        if target == ControlCenterTarget.ALL_STATUS:
            wifi_rc, wifi_out = await self._run_control_cmd(["nmcli", "radio", "wifi"])
            wifi_state = (
                ControlToggleState.ON
                if wifi_rc == 0 and "enabled" in wifi_out.lower()
                else ControlToggleState.OFF
                if wifi_rc == 0 and "disabled" in wifi_out.lower()
                else ControlToggleState.UNKNOWN
            )
            dark_rc, dark_out = await self._run_control_cmd(
                ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"]
            )
            dark_state = (
                ControlToggleState.ON
                if dark_rc == 0 and "prefer-dark" in dark_out.lower()
                else ControlToggleState.OFF
            )
            toggles = [
                ControlToggleSnapshot(
                    target=ControlCenterTarget.WIFI,
                    state=wifi_state,
                    supported=True,
                    method_used="linux_nmcli",
                    detail=f"Wi-Fi is {wifi_state.value}.",
                ),
                ControlToggleSnapshot(
                    target=ControlCenterTarget.DARK_THEME,
                    state=dark_state,
                    supported=True,
                    method_used="linux_gsettings",
                    detail=f"Dark theme is {dark_state.value}.",
                ),
                ControlToggleSnapshot(
                    target=ControlCenterTarget.FLASHLIGHT,
                    state=ControlToggleState.UNAVAILABLE,
                    supported=False,
                    method_used="none",
                    detail="HARDWARE_UNAVAILABLE: No torch hardware on desktop Linux.",
                ),
            ]
            return SystemControlCenterOutput(
                executed=True,
                changed=False,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=ControlToggleState.ON,
                method_used="linux_system_status",
                detail=f"Wi-Fi {wifi_state.value}, Dark theme {dark_state.value}.",
                toggles=toggles,
                settings_uri_opened=None,
            )

        if target in {ControlCenterTarget.WIFI, ControlCenterTarget.AIRPLANE_MODE}:
            sub = "wifi" if target == ControlCenterTarget.WIFI else "all"
            rc, out = await self._run_control_cmd(["nmcli", "radio", sub])
            raw_on = rc == 0 and "enabled" in out.lower()
            cur = (
                (ControlToggleState.OFF if raw_on else ControlToggleState.ON)
                if target == ControlCenterTarget.AIRPLANE_MODE
                else (ControlToggleState.ON if raw_on else ControlToggleState.OFF)
            )
            if action == ControlCenterAction.STATUS:
                return SystemControlCenterOutput(
                    executed=True,
                    changed=False,
                    already_in_state=False,
                    target=target.value,
                    action=action.value,
                    state=cur,
                    method_used="linux_nmcli",
                    detail=f"{target.value} is {cur.value}.",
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
                    method_used="linux_nmcli",
                    detail=f"{target.value} is already {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            radio_arg = (
                ("off" if want_on else "on")
                if target == ControlCenterTarget.AIRPLANE_MODE
                else ("on" if want_on else "off")
            )
            await self._run_control_cmd(["nmcli", "radio", sub, radio_arg])
            return SystemControlCenterOutput(
                executed=True,
                changed=True,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=desired,
                method_used="linux_nmcli",
                detail=f"{target.value} turned {desired.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        if target == ControlCenterTarget.BLUETOOTH:
            rc, out = await self._run_control_cmd(["bluetoothctl", "show"])
            cur = (
                ControlToggleState.ON
                if rc == 0 and "powered: yes" in out.lower()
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
                    method_used="linux_bluetoothctl",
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
                    method_used="linux_bluetoothctl",
                    detail=f"Bluetooth is already {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            await self._run_control_cmd(["bluetoothctl", "power", "on" if want_on else "off"])
            return SystemControlCenterOutput(
                executed=True,
                changed=True,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=desired,
                method_used="linux_bluetoothctl",
                detail=f"Bluetooth turned {desired.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        gsettings_map = {
            ControlCenterTarget.DARK_THEME: (
                "org.gnome.desktop.interface",
                "color-scheme",
                "'prefer-dark'",
                "'default'",
            ),
            ControlCenterTarget.NIGHT_LIGHT: (
                "org.gnome.settings-daemon.plugins.color",
                "night-light-enabled",
                "true",
                "false",
            ),
            ControlCenterTarget.DND: (
                "org.gnome.desktop.notifications",
                "show-banners",
                "false",
                "true",
            ),
            ControlCenterTarget.LOCATION: (
                "org.gnome.system.location",
                "enabled",
                "true",
                "false",
            ),
        }
        if target in gsettings_map:
            schema, key, on_val, off_val = gsettings_map[target]
            rc, out = await self._run_control_cmd(["gsettings", "get", schema, key])
            cur = (
                ControlToggleState.ON
                if rc == 0 and on_val.strip("'").lower() in out.lower()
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
                    method_used="linux_gsettings",
                    detail=f"{target.value} is {cur.value}.",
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
                    method_used="linux_gsettings",
                    detail=f"{target.value} is already {cur.value}.",
                    toggles=[],
                    settings_uri_opened=None,
                )
            await self._run_control_cmd(
                ["gsettings", "set", schema, key, on_val if want_on else off_val]
            )
            return SystemControlCenterOutput(
                executed=True,
                changed=True,
                already_in_state=False,
                target=target.value,
                action=action.value,
                state=desired,
                method_used="linux_gsettings",
                detail=f"{target.value} turned {desired.value}.",
                toggles=[],
                settings_uri_opened=None,
            )

        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            (
                f"Linux spoke does not support direct CLI toggle for '{target.value}'; "
                "use action='open_settings'."
            ),
        )
