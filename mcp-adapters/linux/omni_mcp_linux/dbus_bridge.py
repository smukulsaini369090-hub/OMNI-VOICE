"""Linux D-Bus bridge (org.freedesktop.Notifications, MPRIS2, logind) via dbus-next."""

from __future__ import annotations

import asyncio
import importlib
import os
import shutil
import subprocess  # noqa: S404
import sys
from collections.abc import Callable
from typing import Any

import structlog
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    ListenerState,
    MediaCommand,
    NotificationsReadInput,
    NotificationsReadOutput,
    NotificationsTriageInput,
    NotificationsTriageOutput,
    PowerAction,
)
from workers.focus_guard import FocusGuard
from workers.notification_triage import NotificationTriageWorker, RawNotification

_LOGGER = structlog.get_logger(__name__)

MediaHandler = Callable[[str, str | None], tuple[bool, str | None]]
PowerExecutor = Callable[[str], bool]
DbusNotificationProbe = Callable[[], tuple[ListenerState, list[RawNotification], str | None]]


class LinuxToolError(RuntimeError):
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


def _import_dbus_next() -> tuple[Any | None, Any | None]:
    if sys.platform != "linux":
        return None, None
    try:
        dbus_next = importlib.import_module("dbus_next")
        dbus_aio = importlib.import_module("dbus_next.aio")
        return dbus_next, dbus_aio
    except ImportError as exc:
        _LOGGER.debug("dbus_next_unavailable", error=str(exc))
        return None, None


def probe_linux_dnd() -> bool:
    """Safely check Linux desktop Do Not Disturb status (GNOME/swaync/dunst) without raising."""
    if sys.platform != "linux":
        return False
    checks: tuple[tuple[str, list[str], str], ...] = (
        ("dunstctl", ["is-paused"], "true"),
        ("swaync-client", ["-D"], "true"),
        ("gsettings", ["get", "org.gnome.desktop.notifications", "show-banners"], "false"),
    )
    for binary, args, expected in checks:
        exe = shutil.which(binary)
        if not exe:
            continue
        try:
            res = subprocess.run(  # noqa: S603
                [exe, *args],
                check=False,
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if res.returncode == 0 and res.stdout.strip().lower() == expected:
                return True
        except Exception as exc:
            _LOGGER.debug("linux_dnd_probe_failed", binary=binary, error=str(exc))
    return False


async def _exec_linux_cmd(
    cmd: list[str], *, timeout_s: float = 3.0
) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise LinuxToolError(
            ToolErrorCode.TIMEOUT,
            f"Linux command timed out: {cmd[0]}",
            retryable=True,
        ) from exc
    return (
        int(proc.returncode or 0),
        out_b.decode("utf-8", errors="replace").strip(),
        err_b.decode("utf-8", errors="replace").strip(),
    )


class LinuxDbusBridge:
    """Manages session & system D-Bus interactions for MPRIS2 and systemd-logind."""

    def __init__(
        self,
        *,
        media_handler: MediaHandler | None = None,
        power_executor: PowerExecutor | None = None,
        platform_name: str | None = None,
    ) -> None:
        self._media_handler = media_handler
        self._power_executor = power_executor
        self._platform_name = platform_name or sys.platform

    def is_session_bus_available(self) -> bool:
        """Return True iff running on Linux with an active session D-Bus address."""
        if self._platform_name != "linux":
            return False
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return False
        dbus_next, dbus_aio = _import_dbus_next()
        return dbus_next is not None and dbus_aio is not None

    async def control_mpris_media(
        self, command: str, target_player: str | None = None
    ) -> tuple[bool, str | None]:
        """Dispatch playback control to org.mpris.MediaPlayer2.Player via dbus-next or playerctl."""
        if self._media_handler is not None:
            return await asyncio.to_thread(self._media_handler, command, target_player)

        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux MPRIS2 media control requires a Linux host with D-Bus",
            )

        dbus_next, dbus_aio = _import_dbus_next()
        if dbus_next is not None and dbus_aio is not None and self.is_session_bus_available():
            try:
                bus = await dbus_aio.MessageBus(bus_type=dbus_next.BusType.SESSION).connect()
                try:
                    intro = await bus.introspect("org.freedesktop.DBus", "/org/freedesktop/DBus")
                    dbus_obj = bus.get_proxy_object(
                        "org.freedesktop.DBus", "/org/freedesktop/DBus", intro
                    )
                    dbus_iface = dbus_obj.get_interface("org.freedesktop.DBus")
                    names: list[str] = await dbus_iface.call_list_names()
                    players = [n for n in names if n.startswith("org.mpris.MediaPlayer2.")]
                    if target_player:
                        needle = target_player.strip().lower()
                        players = [p for p in players if needle in p.lower()] or players
                    if not players:
                        raise LinuxToolError(
                            ToolErrorCode.TARGET_NOT_FOUND,
                            "No active MPRIS2 media player found on session D-Bus",
                        )
                    bus_name = players[0]
                    p_intro = await bus.introspect(bus_name, "/org/mpris/MediaPlayer2")
                    p_obj = bus.get_proxy_object(bus_name, "/org/mpris/MediaPlayer2", p_intro)
                    player_iface = p_obj.get_interface("org.mpris.MediaPlayer2.Player")

                    method_map = {
                        MediaCommand.PLAY.value: "call_play",
                        MediaCommand.PAUSE.value: "call_pause",
                        MediaCommand.TOGGLE.value: "call_play_pause",
                        MediaCommand.NEXT.value: "call_next",
                        MediaCommand.PREVIOUS.value: "call_previous",
                        MediaCommand.STOP.value: "call_stop",
                    }
                    method_fn = getattr(player_iface, method_map[command])
                    await method_fn()

                    active_track: str | None = None
                    try:
                        metadata = await player_iface.get_metadata()
                        title_var = metadata.get("xesam:title")
                        title = str(getattr(title_var, "value", title_var) or "").strip()
                        artist_var = metadata.get("xesam:artist")
                        artists = getattr(artist_var, "value", artist_var)
                        artist = (
                            str(artists[0]).strip()
                            if isinstance(artists, list) and artists
                            else ""
                        )
                        if title and artist:
                            active_track = f"{title} - {artist}"
                        elif title:
                            active_track = title
                    except Exception as meta_exc:
                        _LOGGER.debug("mpris_metadata_read_skipped", error=str(meta_exc))
                    return True, active_track
                finally:
                    bus.disconnect()
            except LinuxToolError:
                raise
            except Exception as exc:
                _LOGGER.info("mpris_dbus_fallback_to_playerctl", error=str(exc))

        playerctl = shutil.which("playerctl")
        if playerctl:
            p_cmd_map = {
                MediaCommand.PLAY.value: "play",
                MediaCommand.PAUSE.value: "pause",
                MediaCommand.TOGGLE.value: "play-pause",
                MediaCommand.NEXT.value: "next",
                MediaCommand.PREVIOUS.value: "previous",
                MediaCommand.STOP.value: "stop",
            }
            args = [playerctl]
            if target_player:
                args.extend(["--player", target_player])
            args.append(p_cmd_map[command])
            rc, _, err = await _exec_linux_cmd(args)
            if rc != 0:
                raise LinuxToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"MPRIS/playerctl failed: {err or 'no active player'}",
                )
            _, track_out, _ = await _exec_linux_cmd(
                [playerctl, "metadata", "--format", "{{ title }} - {{ artist }}"]
            )
            return True, track_out.strip(" -") or None

        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Session D-Bus unavailable and playerctl not installed for MPRIS2 media control",
            remediation_hint="Ensure DBUS_SESSION_BUS_ADDRESS is set or install playerctl.",
        )

    async def execute_logind_power(self, action: str) -> bool:
        """Execute Lock/Suspend/Reboot/PowerOff via org.freedesktop.login1 or loginctl."""
        if self._power_executor is not None:
            return await asyncio.to_thread(self._power_executor, action)

        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux logind power transition requires a Linux host",
            )

        if action == PowerAction.DISPLAY_OFF.value:
            xset = shutil.which("xset")
            if xset and os.environ.get("DISPLAY"):
                rc, _, _ = await _exec_linux_cmd([xset, "dpms", "force", "off"])
                if rc == 0:
                    return True

        dbus_next, dbus_aio = _import_dbus_next()
        if dbus_next is not None and dbus_aio is not None:
            try:
                bus = await dbus_aio.MessageBus(bus_type=dbus_next.BusType.SYSTEM).connect()
                try:
                    intro = await bus.introspect(
                        "org.freedesktop.login1", "/org/freedesktop/login1"
                    )
                    obj = bus.get_proxy_object(
                        "org.freedesktop.login1", "/org/freedesktop/login1", intro
                    )
                    mgr = obj.get_interface("org.freedesktop.login1.Manager")
                    if action in (PowerAction.LOCK.value, PowerAction.DISPLAY_OFF.value):
                        await mgr.call_lock_sessions()
                        return True
                    if action == PowerAction.SLEEP.value:
                        await mgr.call_suspend(True)
                        return True
                    if action == PowerAction.RESTART.value:
                        await mgr.call_reboot(True)
                        return True
                    if action == PowerAction.SHUTDOWN.value:
                        await mgr.call_power_off(True)
                        return True
                finally:
                    bus.disconnect()
            except Exception as exc:
                _LOGGER.info("logind_dbus_fallback_to_loginctl", error=str(exc))

        loginctl = shutil.which("loginctl")
        if loginctl:
            flag_map = {
                PowerAction.LOCK.value: "lock-session",
                PowerAction.DISPLAY_OFF.value: "lock-session",
                PowerAction.SLEEP.value: "suspend",
                PowerAction.RESTART.value: "reboot",
                PowerAction.SHUTDOWN.value: "poweroff",
            }
            subcmd = flag_map.get(action)
            if subcmd:
                rc, _, _ = await _exec_linux_cmd([loginctl, subcmd])
                return rc == 0

        raise LinuxToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "org.freedesktop.login1 D-Bus service and loginctl unavailable",
        )


def _default_linux_dbus_probe() -> tuple[ListenerState, list[RawNotification], str | None]:
    if sys.platform != "linux":
        return (
            ListenerState.DEGRADED,
            [],
            "Linux org.freedesktop.Notifications listener requires a Linux host.",
        )
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return (
            ListenerState.DEGRADED,
            [],
            "Session D-Bus unavailable (DBUS_SESSION_BUS_ADDRESS not set).",
        )
    dunstctl = shutil.which("dunstctl")
    if dunstctl:
        try:
            res = subprocess.run(  # noqa: S603
                [dunstctl, "history"],
                check=False,
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            if res.returncode == 0 and res.stdout.strip():
                import json

                payload = json.loads(res.stdout)
                entries = payload.get("data", [[]])
                notifs: list[RawNotification] = []
                for group in entries:
                    if not isinstance(group, list):
                        continue
                    for entry in group[:20]:
                        if not isinstance(entry, dict):
                            continue
                        app = str((entry.get("appname") or {}).get("data") or "LinuxNotification")
                        summary = str((entry.get("summary") or {}).get("data") or "")
                        body = str((entry.get("body") or {}).get("data") or "")
                        raw_id = entry.get("id", {}).get("data")
                        notifs.append(
                            RawNotification(
                                app_name=app,
                                title=summary,
                                body=body,
                                notification_id=str(raw_id) if raw_id is not None else None,
                            )
                        )
                return ListenerState.ACTIVE_NATIVE, notifs, None
        except Exception as exc:
            _LOGGER.debug("linux_dunstctl_history_failed", error=str(exc))

    dbus_next, dbus_aio = _import_dbus_next()
    if dbus_next is None or dbus_aio is None:
        return (
            ListenerState.DEGRADED,
            [],
            "dbus-next package and dunstctl history unavailable on this Linux host.",
        )
    return (
        ListenerState.DEGRADED,
        [],
        "No live notification history cache available (use dbus monitor or dunstctl).",
    )


class LinuxNotificationObserver:
    """Observes org.freedesktop.Notifications via D-Bus and feeds NotificationTriageWorker."""

    def __init__(
        self,
        *,
        triage_worker: NotificationTriageWorker | None = None,
        dbus_probe: DbusNotificationProbe | None = None,
        dbus_bridge: LinuxDbusBridge | None = None,
    ) -> None:
        if triage_worker is None:
            focus_guard = FocusGuard(dnd_probe=probe_linux_dnd)
            self._triage_worker = NotificationTriageWorker(focus_guard=focus_guard)
        else:
            self._triage_worker = triage_worker
        self._dbus_probe = dbus_probe or _default_linux_dbus_probe
        self._dbus_bridge = dbus_bridge or LinuxDbusBridge()
        self._listener_state: ListenerState = ListenerState.ACTIVE_NATIVE
        self._fallback_reason: str | None = None

    @property
    def listener_state(self) -> ListenerState:
        """Return current notification listener health state."""
        return self._listener_state

    @property
    def fallback_reason(self) -> str | None:
        """Return diagnostic reason when session D-Bus is unavailable/degraded."""
        return self._fallback_reason

    @property
    def triage_worker(self) -> NotificationTriageWorker:
        """Return underlying NotificationTriageWorker."""
        return self._triage_worker

    def _poll_sync(self) -> tuple[ListenerState, list[RawNotification]]:
        try:
            state, items, reason = self._dbus_probe()
            self._listener_state = state
            self._fallback_reason = reason
            return state, items
        except Exception as exc:
            self._listener_state = ListenerState.DEGRADED
            self._fallback_reason = f"D-Bus notification observer degraded: {exc}"
            _LOGGER.warning("linux_dbus_notification_degraded", error=str(exc))
            return ListenerState.DEGRADED, []

    async def poll(self) -> ListenerState:
        """Poll D-Bus notification monitor and ingest events into triage worker."""
        state, raw_items = await asyncio.to_thread(self._poll_sync)
        if raw_items:
            self._triage_worker.ingest_many(raw_items)
        return state

    async def read_notifications(self, params: NotificationsReadInput) -> NotificationsReadOutput:
        """Poll OS notifications, quarantine/triage them, and return NotificationsReadOutput."""
        state = await self.poll()
        items = self._triage_worker.read_notifications(
            limit=params.limit,
            app_filter=params.app_filter,
            include_silent=params.include_silent,
        )
        return NotificationsReadOutput(listener_state=state, notifications=items)

    async def triage_notifications(
        self, params: NotificationsTriageInput
    ) -> NotificationsTriageOutput:
        """Execute notifications.triage ('get_digest', 'ack_digest', 'set_focus_override')."""
        return self._triage_worker.triage(
            params.mode,
            focus_override=params.focus_override,
            ack_ids=params.ack_ids,
        )
