"""Windows dual-path notifications: WinRT UserNotificationListener + UIA Action Center fallback."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import sys
from collections.abc import Callable
from typing import Any

import structlog
from shared_contracts.tool_schemas import (
    ListenerState,
    NotificationsReadInput,
    NotificationsReadOutput,
    NotificationsTriageInput,
    NotificationsTriageOutput,
)
from workers.notification_triage import NotificationTriageWorker, RawNotification

from omni_mcp_windows.uia_control import com_thread_scope

_LOGGER = structlog.get_logger(__name__)

WinRtProbe = Callable[[], list[RawNotification]]
UiaToastProbe = Callable[[], list[RawNotification]]


def _resolve_winrt_async(operation: Any) -> Any:
    """Await a WinRT IAsyncOperation cleanly inside a worker thread."""
    if inspect.isawaitable(operation):

        async def _await_op() -> Any:
            return await operation

        return asyncio.run(_await_op())
    get_fn = getattr(operation, "get", None)
    if callable(get_fn):
        return get_fn()
    return operation


def _extract_winrt_notification(user_notif: Any) -> RawNotification:
    app_info = getattr(user_notif, "app_info", None)
    display_info = getattr(app_info, "display_info", None)
    app_name = str(getattr(display_info, "display_name", "") or "WindowsNotification")
    raw_id = getattr(user_notif, "id", None)
    notif_id = str(raw_id) if raw_id is not None else None

    lines: list[str] = []
    inner_notif = getattr(user_notif, "notification", None)
    visual = getattr(inner_notif, "visual", None)
    for binding in getattr(visual, "bindings", ()) or ():
        get_text = getattr(binding, "get_text_elements", None)
        if callable(get_text):
            for el in get_text():
                txt = str(getattr(el, "text", "") or "").strip()
                if txt:
                    lines.append(txt)

    title = lines[0] if lines else ""
    body = " ".join(lines[1:]) if len(lines) > 1 else ""
    return RawNotification(
        app_name=app_name,
        title=title,
        body=body,
        notification_id=notif_id,
    )


def _default_winrt_probe() -> list[RawNotification]:
    """Attempt WinRT UserNotificationListener access; raises on unpackaged Win32."""
    if sys.platform != "win32":
        raise ImportError("WinRT UserNotificationListener is only available on Windows")

    for prefix in ("winsdk", "winrt"):
        try:
            mgmt = importlib.import_module(f"{prefix}.windows.ui.notifications.management")
            notif_ns = importlib.import_module(f"{prefix}.windows.ui.notifications")
        except ImportError:
            continue

        listener_cls = mgmt.UserNotificationListener
        listener = listener_cls.current
        status = _resolve_winrt_async(listener.request_access_async())
        status_name = str(getattr(status, "name", status)).strip().upper()
        if status_name.rsplit(".", 1)[-1] != "ALLOWED":
            raise PermissionError(
                f"WinRT UserNotificationListener access denied: {status_name}"
            )

        kinds = getattr(getattr(notif_ns, "NotificationKinds", None), "TOAST", 1)
        winrt_items = _resolve_winrt_async(listener.get_notifications_async(kinds)) or ()
        return [_extract_winrt_notification(item) for item in winrt_items]

    raise ImportError("WinRT winsdk/winrt notification listener package is not installed")


def _default_uia_toast_probe() -> list[RawNotification]:
    """Observe visible Windows Toast / Action Center UIA elements safely in a worker thread."""
    if sys.platform != "win32":
        return []
    with com_thread_scope():
        import uiautomation as auto

        root = auto.GetRootControl()
        if root is None:
            return []

        discovered: list[RawNotification] = []
        get_children = getattr(root, "GetChildren", None)
        if not callable(get_children):
            return []
        for win in get_children():
            cls_name = str(getattr(win, "ClassName", "") or "")
            win_name = str(getattr(win, "Name", "") or "")
            if (
                "CoreWindow" not in cls_name
                and "Toast" not in win_name
                and "Notification" not in win_name
            ):
                continue
            texts: list[str] = []
            sub_fn = getattr(win, "GetChildren", None)
            if callable(sub_fn):
                for child in sub_fn():
                    txt = str(getattr(child, "Name", "") or "").strip()
                    if txt:
                        texts.append(txt)
            if texts:
                discovered.append(
                    RawNotification(
                        app_name=win_name or "WindowsToast",
                        title=texts[0],
                        body=" ".join(texts[1:]),
                    )
                )
        return discovered


class WindowsNotificationObserver:
    """Probes WinRT UserNotificationListener and gracefully falls back to UIA toast observer."""

    def __init__(
        self,
        *,
        triage_worker: NotificationTriageWorker | None = None,
        winrt_probe: WinRtProbe | None = None,
        uia_toast_probe: UiaToastProbe | None = None,
    ) -> None:
        self._triage_worker = triage_worker or NotificationTriageWorker()
        self._winrt_probe = winrt_probe or _default_winrt_probe
        self._uia_toast_probe = uia_toast_probe or _default_uia_toast_probe
        self._listener_state: ListenerState = ListenerState.ACTIVE_WINRT
        self._fallback_reason: str | None = None

    @property
    def listener_state(self) -> ListenerState:
        """Return the current notification listener acquisition state."""
        return self._listener_state

    @property
    def fallback_reason(self) -> str | None:
        """Return reason string when degraded or running in UIA fallback mode."""
        return self._fallback_reason

    @property
    def triage_worker(self) -> NotificationTriageWorker:
        """Return the underlying NotificationTriageWorker."""
        return self._triage_worker

    def _poll_sync(self) -> tuple[ListenerState, list[RawNotification]]:
        try:
            items = self._winrt_probe()
            self._listener_state = ListenerState.ACTIVE_WINRT
            self._fallback_reason = None
            return self._listener_state, items
        except (ImportError, PermissionError, OSError) as exc:
            self._fallback_reason = str(exc)
            _LOGGER.info("winrt_notification_fallback_to_uia", reason=self._fallback_reason)
            try:
                uia_items = self._uia_toast_probe()
                self._listener_state = ListenerState.ACTIVE_UIA_FALLBACK
                return self._listener_state, uia_items
            except Exception as uia_exc:
                self._fallback_reason = f"{exc}; uia_error={uia_exc}"
                self._listener_state = ListenerState.DEGRADED
                _LOGGER.warning("uia_notification_observer_degraded", error=str(uia_exc))
                return self._listener_state, []
        except Exception as exc:
            self._fallback_reason = str(exc)
            _LOGGER.info("winrt_probe_error_fallback", reason=self._fallback_reason)
            try:
                uia_items = self._uia_toast_probe()
                self._listener_state = ListenerState.ACTIVE_UIA_FALLBACK
                return self._listener_state, uia_items
            except Exception as uia_exc:
                self._fallback_reason = f"{exc}; uia_error={uia_exc}"
                self._listener_state = ListenerState.DEGRADED
                return self._listener_state, []

    async def poll(self) -> ListenerState:
        """Poll the active OS listener (WinRT -> UIA fallback) and ingest into triage worker."""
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
