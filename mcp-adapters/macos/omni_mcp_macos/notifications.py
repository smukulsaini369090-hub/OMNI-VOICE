"""macOS Notification Center observer + NotificationTriageWorker integration."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import sqlite3
import sys
from collections.abc import Callable
from pathlib import Path

import structlog
from shared_contracts.tool_schemas import (
    ListenerState,
    NotificationsReadInput,
    NotificationsReadOutput,
    NotificationsTriageInput,
    NotificationsTriageOutput,
)
from workers.focus_guard import FocusGuard
from workers.notification_triage import NotificationTriageWorker, RawNotification

_LOGGER = structlog.get_logger(__name__)

NotificationProbe = Callable[[], tuple[ListenerState, list[RawNotification], str | None]]


def probe_macos_focus_dnd() -> bool:
    """Check macOS Focus / Do Not Disturb assertion store safely without raising."""
    if sys.platform != "darwin":
        return False
    assertions = Path.home() / "Library" / "DoNotDisturb" / "DB" / "Assertions.json"
    if not assertions.is_file():
        return False
    try:
        data = json.loads(assertions.read_text(encoding="utf-8"))
        records = data.get("data", [])
        return any(bool(rec.get("storeAssertionRecords")) for rec in records)
    except (OSError, ValueError):
        return False


def _locate_nc_db() -> Path | None:
    candidates = [
        Path.home()
        / "Library"
        / "Group Containers"
        / "group.com.apple.notificationcenterui"
        / "db2"
        / "db",
    ]
    darwin_user_dir = os.environ.get("DARWIN_USER_DIR", "")
    if darwin_user_dir:
        candidates.append(Path(darwin_user_dir) / "com.apple.notificationcenter" / "db2" / "db")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _probe_nc_banners_ax() -> list[RawNotification]:
    if sys.platform != "darwin":
        return []
    try:
        appkit = importlib.import_module("AppKit")
        app_services = importlib.import_module("ApplicationServices")
    except ImportError:
        return []

    discovered: list[RawNotification] = []
    for app in appkit.NSWorkspace.sharedWorkspace().runningApplications():
        bundle_id = str(app.bundleIdentifier() or "")
        if "notificationcenterui" not in bundle_id.lower():
            continue
        pid = int(app.processIdentifier())
        app_ref = app_services.AXUIElementCreateApplication(pid)
        err, windows = app_services.AXUIElementCopyAttributeValue(app_ref, "AXWindows", None)
        if err != 0 or not windows:
            continue
        for win in windows:
            err_t, title = app_services.AXUIElementCopyAttributeValue(win, "AXTitle", None)
            text = str(title or "").strip() if err_t == 0 else ""
            if text:
                discovered.append(
                    RawNotification(app_name="NotificationCenter", title=text, body="")
                )
    return discovered


def _default_macos_notification_probe() -> tuple[ListenerState, list[RawNotification], str | None]:
    if sys.platform != "darwin":
        return (
            ListenerState.DEGRADED,
            [],
            "macOS Notification Center listener requires a darwin host.",
        )

    db_path = _locate_nc_db()
    if db_path is not None:
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
            try:
                cur = conn.execute(
                    "SELECT app.identifier, rec.data FROM record rec "
                    "LEFT JOIN app ON rec.app_id = app.app_id "
                    "ORDER BY rec.delivered_date DESC LIMIT 20"
                )
                items: list[RawNotification] = []
                for app_id, raw_blob in cur.fetchall():
                    app_name = str(app_id or "macOS")
                    body_txt = (
                        raw_blob.decode("utf-8", errors="ignore")[:256]
                        if isinstance(raw_blob, bytes)
                        else str(raw_blob or "")
                    )
                    if body_txt.strip():
                        items.append(
                            RawNotification(app_name=app_name, title=app_name, body=body_txt)
                        )
                return ListenerState.ACTIVE_NATIVE, items, None
            finally:
                conn.close()
        except (OSError, sqlite3.Error) as exc:
            _LOGGER.info("macos_nc_db_unavailable_trying_ax", error=str(exc))

    try:
        app_services = importlib.import_module("ApplicationServices")
        if bool(app_services.AXIsProcessTrusted()):
            return ListenerState.ACTIVE_NATIVE, _probe_nc_banners_ax(), None
    except ImportError as exc:
        return ListenerState.DEGRADED, [], f"Notification Center probe unavailable: {exc}"

    return (
        ListenerState.DEGRADED,
        [],
        "Grant Full Disk Access or Accessibility permission to read macOS notifications.",
    )


class MacosNotificationObserver:
    """Observes macOS Notification Center and routes events through NotificationTriageWorker."""

    def __init__(
        self,
        *,
        triage_worker: NotificationTriageWorker | None = None,
        notification_probe: NotificationProbe | None = None,
    ) -> None:
        if triage_worker is None:
            focus_guard = FocusGuard(dnd_probe=probe_macos_focus_dnd)
            self._triage_worker = NotificationTriageWorker(focus_guard=focus_guard)
        else:
            self._triage_worker = triage_worker
        self._notification_probe = notification_probe or _default_macos_notification_probe
        self._listener_state: ListenerState = ListenerState.ACTIVE_NATIVE
        self._fallback_reason: str | None = None

    @property
    def listener_state(self) -> ListenerState:
        """Return current notification listener health state."""
        return self._listener_state

    @property
    def fallback_reason(self) -> str | None:
        """Return diagnostic reason when operating in degraded state."""
        return self._fallback_reason

    @property
    def triage_worker(self) -> NotificationTriageWorker:
        """Return underlying NotificationTriageWorker."""
        return self._triage_worker

    def _poll_sync(self) -> tuple[ListenerState, list[RawNotification]]:
        try:
            state, items, reason = self._notification_probe()
            self._listener_state = state
            self._fallback_reason = reason
            return state, items
        except Exception as exc:
            self._listener_state = ListenerState.DEGRADED
            self._fallback_reason = str(exc)
            _LOGGER.warning("macos_notification_probe_degraded", error=str(exc))
            return ListenerState.DEGRADED, []

    async def poll(self) -> ListenerState:
        """Poll macOS Notification Center and ingest sanitized items into triage worker."""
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
