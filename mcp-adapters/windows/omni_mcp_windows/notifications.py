"""Windows dual-path notifications: WinRT UserNotificationListener + UIA Action Center fallback."""

from __future__ import annotations

import asyncio
import inspect
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

import psutil  # type: ignore[import-untyped]
import structlog
from security_policy import PrivacyFilter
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

_PUA_GLYPH_RE: Final[re.Pattern[str]] = re.compile(
    r"[\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd]"
)
_HORIZONTAL_SPACE_RE: Final[re.Pattern[str]] = re.compile(r"[ \t]{2,}")
_WHITESPACE_COMMA_RE: Final[re.Pattern[str]] = re.compile(r"[\s,]+")

_NEW_NOTIF_FROM_RE: Final[re.Pattern[str]] = re.compile(
    r"(?is)^new\s+notification\s+from\s+([^,\n]+?)(?:\s*,\s*(.*))?$"
)
_INDEX_WITH_APP_RE: Final[re.Pattern[str]] = re.compile(
    r"^\d+\s+of\s+\d+\s*[—–-]\s*(.+?)$"
)
_INDEX_ONLY_RE: Final[re.Pattern[str]] = re.compile(r"^\d+\s+of\s+\d+$")
_TRAILING_SUMMARY_INDEX_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\.{2,}|…)?\s*\d+\s+of\s+\d+\s*$"
)
_TRAILING_TRUNCATION_RE: Final[re.Pattern[str]] = re.compile(r"(?:\.{2,}|…)+\s*$")
_INLINE_TOAST_CHROME_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:"
    r"settings for this notification|"
    r"move this notification to notification center|"
    r"move to notification center|"
    r"turn off all notifications for this app|"
    r"turn off notifications for this app|"
    r"go to notification settings|"
    r"notification settings|"
    r"dismiss notification"
    r")\b"
)
_INLINE_INDEX_WITH_APP_RE: Final[re.Pattern[str]] = re.compile(
    r"(?m)(?:^|\.\.)\s*\d+\s+of\s+\d+\s*[—–-]\s*([^\n]+?)(?=\s|$)"
)
_INLINE_DASH_EDGE_RE: Final[re.Pattern[str]] = re.compile(r"(?:^\s*[—–-]+\s*|\s*[—–-]+\s*$)")

_EXCLUDED_SHELL_PROCESS_STEMS: Final[frozenset[str]] = frozenset(
    {
        "searchhost",
        "searchapp",
        "searchui",
        "startmenuexperiencehost",
        "lockapp",
        "widgets",
        "widgetservice",
        "textinputhost",
        "applicationframehost",
    }
)

_NON_TOAST_WINDOW_TITLES: Final[frozenset[str]] = frozenset(
    {
        "search",
        "search box",
        "start",
        "quick settings",
        "control center",
        "windows input experience",
        "widgets",
        "widgets board",
        "news and interests",
        "task view",
        "lock screen",
        "windows default lock screen",
        "cortana",
        "copilot",
        "jump list",
        "network connections",
        "volume control",
        "program manager",
    }
)

_GENERIC_TOAST_HOST_TITLES: Final[frozenset[str]] = frozenset(
    {
        "new notification",
        "notification",
        "notifications",
        "notification center",
        "action center",
        "toast",
        "windowstoast",
        "windowsnotification",
    }
)

_CONTAINER_ONLY_LABELS: Final[frozenset[str]] = frozenset({"toasthost"})

_TOAST_CHROME_EXACT: Final[frozenset[str]] = frozenset(
    {
        "settings for this notification",
        "move this notification to notification center",
        "move to notification center",
        "dismiss",
        "dismiss notification",
        "close",
        "expand",
        "collapse",
        "turn off all notifications for this app",
        "turn off notifications for this app",
        "go to notification settings",
        "notification settings",
        "see more",
        "less",
    }
)

_APP_AUTOMATION_IDS: Final[frozenset[str]] = frozenset(
    {
        "appname",
        "appnametext",
        "headertitle",
        "apptitle",
        "attribution",
        "attributiontext",
    }
)

_CHROME_AUTOMATION_IDS: Final[frozenset[str]] = frozenset(
    {
        "dismissbutton",
        "settingsbutton",
        "moreoptionsbutton",
        "expandcollapsebutton",
        "chevronbutton",
        "actioncenterbutton",
        "movebutton",
    }
)


@dataclass(frozen=True, slots=True)
class _ToastNode:
    text: str
    depth: int
    class_name: str
    automation_id: str


def _strip_pua_and_normalize(text: str) -> str:
    """Strip Private-Use-Area glyphs and collapse horizontal runs while preserving newlines."""
    if not text:
        return ""
    without_pua = _PUA_GLYPH_RE.sub("", text)
    lines = [
        _HORIZONTAL_SPACE_RE.sub(" ", line).strip()
        for line in without_pua.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    ]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def _normalize_process_stem(proc_name: str) -> str:
    stem = proc_name.strip().lower()
    if stem.endswith(".exe"):
        stem = stem[:-4]
    return stem


def _is_toast_host_window(proc_name: str, cls_name: str, win_name: str) -> bool:
    """Allow Windows toast/notification windows while excluding shell Search/Start/Widgets."""
    proc_stem = _normalize_process_stem(proc_name)
    if proc_stem in _EXCLUDED_SHELL_PROCESS_STEMS:
        return False

    win_lower = _strip_pua_and_normalize(win_name).lower()
    if (
        win_lower in _NON_TOAST_WINDOW_TITLES
        or "coreinput" in win_lower
        or "search - web content" in win_lower
    ):
        return False

    if proc_stem == "shellexperiencehost":
        return True

    cls_lower = cls_name.strip().lower()
    if "toast" in cls_lower:
        return True

    if cls_name.strip() == "Windows.UI.Core.CoreWindow":
        if not proc_stem:
            return True
        return "notification" in win_lower or "toast" in win_lower

    return False


def _looks_like_shell_search_chrome(win_name: str, nodes: list[_ToastNode]) -> bool:
    """Defense-in-depth shell search chrome check when process name is unavailable."""
    win_lower = _strip_pua_and_normalize(win_name).lower()
    if win_lower in _NON_TOAST_WINDOW_TITLES:
        return True
    lowered = [node.text.strip().lower() for node in nodes if node.text.strip()]
    if any("search - web content" in txt for txt in lowered):
        return True
    return win_lower in {"", "search", "search box"} and any(
        txt in {"coreinput", "search box"} or txt.startswith('search "') for txt in lowered
    )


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
    raw_app_name = str(getattr(display_info, "display_name", "") or "WindowsNotification")
    app_name = _strip_pua_and_normalize(raw_app_name) or "WindowsNotification"
    raw_id = getattr(user_notif, "id", None)
    notif_id = str(raw_id) if raw_id is not None else None

    lines: list[str] = []
    inner_notif = getattr(user_notif, "notification", None)
    visual = getattr(inner_notif, "visual", None)
    for binding in getattr(visual, "bindings", ()) or ():
        get_text = getattr(binding, "get_text_elements", None)
        if callable(get_text):
            for el in get_text():
                txt = _strip_pua_and_normalize(str(getattr(el, "text", "") or ""))
                if txt:
                    lines.append(txt)

    title = lines[0] if lines else ""
    body = "\n".join(lines[1:]) if len(lines) > 1 else ""
    return RawNotification(
        app_name=app_name,
        title=title,
        body=body,
        notification_id=notif_id,
    )


def _is_win32_host() -> bool:
    """Return True when executing on a Windows host."""
    return sys.platform == "win32"


def _default_winrt_probe() -> list[RawNotification]:
    """Attempt WinRT UserNotificationListener access; raises on unpackaged Win32."""
    if not _is_win32_host():
        raise ImportError("WinRT UserNotificationListener is only available on Windows")

    mgmt: Any
    notif_ns: Any
    try:
        import winsdk.windows.ui.notifications as winsdk_notif
        import winsdk.windows.ui.notifications.management as winsdk_mgmt

        notif_ns = winsdk_notif
        mgmt = winsdk_mgmt
    except ImportError:
        try:
            import winrt.windows.ui.notifications as winrt_notif
            import winrt.windows.ui.notifications.management as winrt_mgmt

            notif_ns = winrt_notif
            mgmt = winrt_mgmt
        except ImportError as exc:
            raise ImportError(
                "WinRT winsdk/winrt notification listener package is not installed"
            ) from exc

    with com_thread_scope():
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


def _walk_toast_nodes(node: Any, depth: int = 0, *, max_depth: int = 5) -> list[_ToastNode]:
    nodes: list[_ToastNode] = []
    get_children = getattr(node, "GetChildren", None)
    if not callable(get_children) or depth >= max_depth:
        return nodes
    children = list(get_children() or ())
    for child in children:
        txt = _strip_pua_and_normalize(str(getattr(child, "Name", "") or ""))
        cls_name = str(getattr(child, "ClassName", "") or "").strip()
        auto_id = str(getattr(child, "AutomationId", "") or "").strip()
        if txt:
            nodes.append(
                _ToastNode(
                    text=txt,
                    depth=depth + 1,
                    class_name=cls_name,
                    automation_id=auto_id,
                )
            )
        if depth + 1 < max_depth:
            nodes.extend(_walk_toast_nodes(child, depth + 1, max_depth=max_depth))
        del child
    del children
    return nodes


def _walk_toast_texts(node: Any, depth: int = 0, *, max_depth: int = 5) -> list[str]:
    return [toast_node.text for toast_node in _walk_toast_nodes(node, depth, max_depth=max_depth)]


def _split_toast_node_groups(nodes: list[_ToastNode]) -> list[list[_ToastNode]]:
    if not nodes:
        return []
    summary_indices = [idx for idx, node in enumerate(nodes) if _NEW_NOTIF_FROM_RE.match(node.text)]
    if len(summary_indices) >= 2:
        min_depth = min(nodes[idx].depth for idx in summary_indices)
        split_points = [idx for idx in summary_indices if nodes[idx].depth == min_depth]
        if len(split_points) >= 2:
            groups: list[list[_ToastNode]] = []
            for pos, start in enumerate(split_points):
                end = split_points[pos + 1] if pos + 1 < len(split_points) else len(nodes)
                groups.append(nodes[start:end])
            return groups
    return [nodes]


def _deduplicate_content_lines(lines: list[str]) -> list[str]:
    unique: list[str] = []
    seen_lower: set[str] = set()
    for line in lines:
        norm = line.lower()
        if norm not in seen_lower:
            seen_lower.add(norm)
            unique.append(line)

    result: list[str] = []
    for idx, line in enumerate(unique):
        if _TRAILING_TRUNCATION_RE.search(line):
            core = _TRAILING_TRUNCATION_RE.sub("", line).strip().lower()
            if core and any(
                other_idx != idx
                and len(other) > len(core)
                and other.lower().startswith(core)
                for other_idx, other in enumerate(unique)
            ):
                continue
        result.append(line)
    return result


def _clean_summary_rest(rest: str, app_name: str) -> tuple[str, bool]:
    if not rest:
        return "", False
    cleaned = _TRAILING_SUMMARY_INDEX_RE.sub("", rest).strip()
    had_index_or_trunc = cleaned != rest.strip() or bool(_TRAILING_TRUNCATION_RE.search(cleaned))
    if app_name and app_name != "WindowsToast":
        prefix = f"{app_name},"
        if cleaned.lower().startswith(prefix.lower()):
            cleaned = cleaned[len(prefix) :].lstrip(" ,")
        elif cleaned.lower() == app_name.lower():
            cleaned = ""
    core = _TRAILING_TRUNCATION_RE.sub("", cleaned).strip()
    return core, had_index_or_trunc


def _is_summary_redundant(summary_core: str, content_texts: list[str]) -> bool:
    if not summary_core or not content_texts:
        return False
    norm_summary = _WHITESPACE_COMMA_RE.sub(" ", summary_core).strip().lower()
    if not norm_summary:
        return True
    for item in content_texts:
        norm_item = _WHITESPACE_COMMA_RE.sub(" ", item).strip().lower()
        if norm_item == norm_summary or norm_item.startswith(norm_summary):
            return True
    norm_joined = _WHITESPACE_COMMA_RE.sub(" ", " ".join(content_texts)).strip().lower()
    return norm_joined == norm_summary or norm_joined.startswith(norm_summary)


def _extract_clean_toast(win_name: str, nodes: list[_ToastNode]) -> RawNotification | None:
    win_name_clean = _strip_pua_and_normalize(win_name)
    summary_apps: list[str] = []
    summary_rests: list[str] = []
    index_apps: list[str] = []
    attr_apps: list[str] = []
    content_nodes: list[_ToastNode] = []

    win_summary_match = _NEW_NOTIF_FROM_RE.match(win_name_clean)
    if win_summary_match:
        win_app = win_summary_match.group(1).strip()
        win_rest = (win_summary_match.group(2) or "").strip()
        if win_app:
            summary_apps.append(win_app)
        if win_rest:
            summary_rests.append(win_rest)

    for node in nodes:
        txt = node.text
        if not txt:
            continue
        txt_lower = txt.lower()
        cls_lower = node.class_name.lower()
        auto_lower = node.automation_id.lower()

        if txt_lower in _CONTAINER_ONLY_LABELS and (cls_lower == "container" or not cls_lower):
            continue
        if txt_lower in _CONTAINER_ONLY_LABELS:
            continue
        if auto_lower in _CHROME_AUTOMATION_IDS:
            continue
        if txt_lower in _TOAST_CHROME_EXACT or _INDEX_ONLY_RE.match(txt):
            continue

        if summary_match := _NEW_NOTIF_FROM_RE.match(txt):
            app_candidate = summary_match.group(1).strip()
            rest_candidate = (summary_match.group(2) or "").strip()
            if app_candidate:
                summary_apps.append(app_candidate)
            if rest_candidate:
                summary_rests.append(rest_candidate)
            continue

        if "\n" not in txt and len(txt) <= 80 and (idx_match := _INDEX_WITH_APP_RE.match(txt)):
            app_candidate = idx_match.group(1).strip()
            if app_candidate:
                index_apps.append(app_candidate)
            continue

        if auto_lower in _APP_AUTOMATION_IDS and "\n" not in txt:
            attr_apps.append(txt)
        content_nodes.append(node)

    app_name = ""
    if summary_apps:
        app_name = summary_apps[0]
    elif index_apps:
        app_name = index_apps[0]
    elif attr_apps:
        app_name = attr_apps[0]
    elif (
        win_name_clean
        and not win_summary_match
        and win_name_clean.lower() not in _GENERIC_TOAST_HOST_TITLES
        and win_name_clean.lower() not in _NON_TOAST_WINDOW_TITLES
    ):
        app_name = win_name_clean

    raw_texts = [node.text for node in content_nodes]
    content_texts = _deduplicate_content_lines(raw_texts)

    if (
        not app_name
        and len(content_texts) >= 3
        and "\n" not in content_texts[0]
        and len(content_texts[0]) <= 48
        and not content_texts[0].endswith((":", ".", "?", "!"))
    ):
        app_name = content_texts[0]

    if not app_name:
        app_name = "WindowsToast"

    if app_name != "WindowsToast":
        app_lower = app_name.lower()
        non_app = [txt for txt in content_texts if txt.lower() != app_lower]
        if non_app:
            content_texts = non_app

    for raw_rest in summary_rests:
        summary_core, _ = _clean_summary_rest(raw_rest, app_name)
        if not summary_core:
            continue
        if content_texts:
            if not _is_summary_redundant(summary_core, content_texts):
                content_texts.insert(0, summary_core)
        else:
            if ", " in summary_core:
                first_part, second_part = summary_core.split(", ", 1)
                if first_part.strip():
                    content_texts.append(first_part.strip())
                if second_part.strip():
                    content_texts.append(second_part.strip())
            else:
                content_texts.append(summary_core)

    content_texts = _deduplicate_content_lines(content_texts)
    if not content_texts:
        return None

    return RawNotification(
        app_name=app_name,
        title=content_texts[0],
        body="\n".join(content_texts[1:]) if len(content_texts) > 1 else "",
    )


def _clean_inline_chrome_segments(text: str, app_name: str) -> list[str]:
    if not text:
        return []
    has_chrome = bool(
        _NEW_NOTIF_FROM_RE.match(text)
        or _INLINE_TOAST_CHROME_RE.search(text)
        or _INDEX_ONLY_RE.match(text)
        or _INDEX_WITH_APP_RE.match(text)
        or "1 of 1" in text
    )
    chunks = text.split(" — ") if has_chrome and " — " in text else [text]
    cleaned_parts: list[str] = []
    for chunk in chunks:
        part = _strip_pua_and_normalize(chunk)
        if not part:
            continue
        if summary_match := _NEW_NOTIF_FROM_RE.match(part):
            part = (summary_match.group(2) or "").strip()
            part, _ = _clean_summary_rest(part, app_name)
        elif "\n" not in part and len(part) <= 80 and _INDEX_WITH_APP_RE.match(part):
            part = ""
        if not part:
            continue
        part = _INLINE_TOAST_CHROME_RE.sub(" ", part)
        part = _TRAILING_SUMMARY_INDEX_RE.sub("", part)
        part = _INLINE_DASH_EDGE_RE.sub("", part)
        part = _strip_pua_and_normalize(part)
        if not part or part.lower() in _TOAST_CHROME_EXACT or _INDEX_ONLY_RE.match(part):
            continue
        if app_name and app_name != "WindowsToast":
            app_lower = app_name.lower()
            if part.lower() == app_lower:
                continue
            if part.lower().startswith(f"{app_lower} ") and len(part) > len(app_name) + 1:
                remainder = part[len(app_name) :].strip(" ,—–-")
                if remainder:
                    part = remainder
        if part:
            cleaned_parts.append(part)
    return cleaned_parts


def _sanitize_raw_notification(
    raw: RawNotification,
    privacy_filter: PrivacyFilter,
) -> RawNotification | None:
    app_clean = _strip_pua_and_normalize(raw.app_name)
    sender_clean = _strip_pua_and_normalize(raw.sender)
    title_clean = _strip_pua_and_normalize(raw.title)
    body_clean = _strip_pua_and_normalize(raw.body)

    app_stem = _normalize_process_stem(app_clean)
    if (
        app_stem in _EXCLUDED_SHELL_PROCESS_STEMS
        or app_clean.lower() in _NON_TOAST_WINDOW_TITLES
        or "coreinput" in app_clean.lower()
        or "search - web content" in app_clean.lower()
    ):
        return None

    probe_nodes = [
        _ToastNode(text=t, depth=1, class_name="", automation_id="")
        for t in (title_clean, body_clean)
        if t
    ]
    if _looks_like_shell_search_chrome(app_clean, probe_nodes):
        return None

    if app_clean.lower() in _GENERIC_TOAST_HOST_TITLES or not app_clean:
        recovered_app = ""
        for candidate in (title_clean, body_clean):
            if m := _NEW_NOTIF_FROM_RE.match(candidate):
                recovered_app = m.group(1).strip()
                break
            if idx_m := _INDEX_WITH_APP_RE.match(candidate):
                recovered_app = idx_m.group(1).strip()
                break
        if recovered_app:
            app_clean = recovered_app
        elif not app_clean:
            app_clean = "WindowsToast"

    segments: list[str] = []
    for text_field in (title_clean, body_clean):
        if not text_field:
            continue
        segments.extend(_clean_inline_chrome_segments(text_field, app_clean))

    deduped = _deduplicate_content_lines(segments)
    final_title = deduped[0] if deduped else title_clean
    final_body = "\n".join(deduped[1:]) if len(deduped) > 1 else ""

    if not final_title and not final_body:
        return None

    if not privacy_filter.check_partial_metadata(app_clean, final_title).allowed:
        return None

    return RawNotification(
        app_name=app_clean,
        sender=sender_clean,
        title=final_title,
        body=final_body,
        timestamp_utc=raw.timestamp_utc,
        notification_id=raw.notification_id,
        is_vip_override=raw.is_vip_override,
    )


def _default_uia_toast_probe() -> list[RawNotification]:
    """Observe visible Windows Toast / Action Center UIA elements safely in a worker thread."""
    if sys.platform != "win32":
        return []
    privacy_filter = PrivacyFilter()
    with com_thread_scope():
        import uiautomation as auto

        root = auto.GetRootControl()
        if root is None:
            return []

        discovered: list[RawNotification] = []
        get_children = getattr(root, "GetChildren", None)
        if not callable(get_children):
            del root
            return []
        top_windows = list(get_children() or ())
        for win in top_windows:
            cls_name = str(getattr(win, "ClassName", "") or "")
            win_name = str(getattr(win, "Name", "") or "")
            pid = int(getattr(win, "ProcessId", 0) or 0)
            proc_name = ""
            if pid > 0:
                try:
                    proc_name = str(psutil.Process(pid).name())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = ""

            if not _is_toast_host_window(proc_name, cls_name, win_name):
                del win
                continue
            if proc_name and not privacy_filter.check_partial_metadata(proc_name, win_name).allowed:
                del win
                continue

            nodes = _walk_toast_nodes(win, depth=0, max_depth=5)
            if _looks_like_shell_search_chrome(win_name, nodes):
                del win
                continue

            for group in _split_toast_node_groups(nodes):
                cleaned = _extract_clean_toast(win_name, group)
                if cleaned is not None and privacy_filter.check_partial_metadata(
                    cleaned.app_name, cleaned.title
                ).allowed:
                    discovered.append(cleaned)
            del win
        del top_windows
        del root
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
        self._listener_state: ListenerState = ListenerState.DEGRADED
        self._fallback_reason: str | None = None
        self._logged_fallback_reason: str | None = None
        self._logged_degraded_error: str | None = None
        self._privacy_filter = PrivacyFilter()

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

    def _sanitize_batch(self, items: list[RawNotification]) -> list[RawNotification]:
        cleaned: list[RawNotification] = []
        for item in items:
            sanitized = _sanitize_raw_notification(item, self._privacy_filter)
            if sanitized is not None:
                cleaned.append(sanitized)
        return cleaned

    def _poll_sync(self) -> tuple[ListenerState, list[RawNotification]]:
        try:
            items = self._sanitize_batch(self._winrt_probe())
            self._listener_state = ListenerState.ACTIVE_WINRT
            self._fallback_reason = None
            self._logged_fallback_reason = None
            self._logged_degraded_error = None
            return self._listener_state, items
        except Exception as exc:
            reason = str(exc)
            self._fallback_reason = reason
            if self._logged_fallback_reason != reason:
                _LOGGER.info("winrt_notification_fallback_to_uia", reason=reason)
                self._logged_fallback_reason = reason
            try:
                uia_items = self._sanitize_batch(self._uia_toast_probe())
                self._listener_state = ListenerState.ACTIVE_UIA_FALLBACK
                self._logged_degraded_error = None
                return self._listener_state, uia_items
            except Exception as uia_exc:
                uia_err = str(uia_exc)
                self._fallback_reason = f"{exc}; uia_error={uia_err}"
                self._listener_state = ListenerState.DEGRADED
                if self._logged_degraded_error != uia_err:
                    _LOGGER.warning("uia_notification_observer_degraded", error=uia_err)
                    self._logged_degraded_error = uia_err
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
