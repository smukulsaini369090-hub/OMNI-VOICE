"""Windows screen word grounding (UIA + WinRT OCR) and intelligent in-app search."""

from __future__ import annotations

import asyncio
import re
import sys
from collections.abc import Awaitable, Callable
from typing import Final

from PIL import Image
from security_policy import (
    TIER_2_UI_CLICK_RE,
    TIER_3_UI_CLICK_RE,
    PrivacyFilter,
    check_dictation_target_safety,
    check_scroll_target_safety,
    quarantine_untrusted_text,
    sanitize_dictation_text,
    sanitize_plain_text,
)
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import (
    ClickType,
    ScreenFindTextInput,
    ScreenFindTextOutput,
    ScreenTextMatch,
    ScreenTextSource,
    ShortcutAction,
    UiSearchInput,
    UiSearchMode,
    UiSearchOutput,
)

from omni_mcp_windows.browser_control import (
    VK_CONTROL,
    build_key_chord,
    send_key_chord_win32,
    send_unicode_text_win32,
)
from omni_mcp_windows.dictation import (
    FocusedNodeProvider,
    UnicodeSender,
    _default_focused_node_provider,
    focus_safe_window_hint,
)
from omni_mcp_windows.navigation import build_shortcut_steps, send_shortcut_steps_win32
from omni_mcp_windows.screen_capture import (
    GrabRegionFn,
    _default_mss_grab,
    _has_overlapping_private_window,
)
from omni_mcp_windows.uia_control import (
    CoordClicker,
    ForegroundBboxProvider,
    UiNodeSnapshot,
    WindowActor,
    WindowLister,
    WindowsToolError,
    click_screen_coordinates_win32,
    get_foreground_window_bbox,
    inspect_window_at_point,
    scan_deep_uia_nodes,
)
from omni_mcp_windows.win_ocr import (
    OcrDocument,
    RawScreenTextMatch,
    find_text_matches_in_ocr,
    normalize_screen_search_text,
    run_winrt_ocr_on_image,
)

OcrRecognizer = Callable[[Image.Image], Awaitable[OcrDocument]]
DeepUiaScanner = Callable[[], list[UiNodeSnapshot]]
CoordTargetInspector = Callable[[int, int], tuple[str | None, str | None]]
ClearAndSendKeyFn = Callable[[], None]
FindShortcutSender = Callable[[], None]

_SEARCH_KEYWORDS_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:search|find|filter|lookup|type\s+here\s+to\s+search|ask\s+anything|"
    r"search\s+settings|search\s+in|search\s+or\s+enter)\b"
)
_BROWSER_OMNIBOX_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:address\s+and\s+search\s+bar|search\s+with|search\s+or\s+enter\s+address)\b"
)
_SEARCH_INPUT_ROLES: Final[frozenset[str]] = frozenset(
    {"editcontrol", "comboboxcontrol", "searchbox", "documentcontrol"}
)
_SEARCH_BUTTON_ROLES: Final[frozenset[str]] = frozenset(
    {"buttoncontrol", "menuitemcontrol", "hyperlinkcontrol", "tabitemcontrol"}
)


def _clear_focused_input_win32() -> None:
    _, select_steps = build_shortcut_steps(ShortcutAction.SELECT_ALL)
    _, delete_steps = build_shortcut_steps(ShortcutAction.DELETE_SELECTION)
    send_shortcut_steps_win32([*select_steps, *delete_steps])


def _send_find_shortcut_win32() -> None:
    send_key_chord_win32(build_key_chord((VK_CONTROL,), ord("F")))


def _valid_bounds(bounds: list[int]) -> bool:
    return (
        len(bounds) == 4
        and bounds[2] > bounds[0]
        and bounds[3] > bounds[1]
        and bounds[0] > -30000
        and bounds[1] > -30000
    )


def find_text_in_uia_nodes(
    nodes: list[UiNodeSnapshot],
    query: str,
    *,
    match_case: bool = False,
    max_results: int = 10,
) -> list[RawScreenTextMatch]:
    """Match visible UIA nodes against query, ranking exact/clickable hits first."""
    q_clean = " ".join(query.strip().split())
    if not q_clean:
        return []
    q_cmp = q_clean if match_case else q_clean.lower()
    q_conn = normalize_screen_search_text(q_clean, match_case=match_case)

    candidates: list[RawScreenTextMatch] = []
    for node in nodes:
        if node.is_password or not node.enabled or not _valid_bounds(node.bounds):
            continue
        raw_label = " ".join(node.label.strip().split())
        if not raw_label:
            continue
        lbl_cmp = raw_label if match_case else raw_label.lower()
        lbl_conn = normalize_screen_search_text(raw_label, match_case=match_case)
        if q_cmp not in lbl_cmp and q_conn not in lbl_conn:
            continue

        if lbl_cmp == q_cmp or lbl_conn == q_conn:
            rank = 0
        elif lbl_cmp.startswith(q_cmp) or lbl_conn.startswith(q_conn):
            rank = 1
        else:
            rank = 2

        clickable = node.role.strip().lower() in _SEARCH_BUTTON_ROLES
        left, top, right, bottom = node.bounds
        candidates.append(
            RawScreenTextMatch(
                matched_text=raw_label,
                bounds=(left, top, right, bottom),
                center=((left + right) // 2, (top + bottom) // 2),
                source=ScreenTextSource.ACCESSIBILITY_TREE,
                rank=rank,
                is_clickable=clickable,
            )
        )

    candidates.sort(
        key=lambda item: (0 if item.is_clickable else 1, item.rank, item.bounds[1], item.bounds[0])
    )
    return candidates[:max_results]


def merge_screen_text_matches(
    uia_hits: list[RawScreenTextMatch],
    ocr_hits: list[RawScreenTextMatch],
    *,
    max_results: int = 10,
    prefer_clickable: bool = False,
) -> list[RawScreenTextMatch]:
    """Merge UIA and WinRT OCR hits cleanly while deduplicating overlapping coordinates."""
    combined = [*uia_hits, *ocr_hits] if prefer_clickable else [*ocr_hits, *uia_hits]
    combined.sort(
        key=(
            (
                lambda item: (
                    0 if item.is_clickable else 1,
                    item.rank,
                    0 if item.source == ScreenTextSource.ACCESSIBILITY_TREE else 1,
                    item.bounds[1],
                    item.bounds[0],
                )
            )
            if prefer_clickable
            else (lambda item: (item.rank, item.bounds[1], item.bounds[0]))
        )
    )
    merged: list[RawScreenTextMatch] = []
    for item in combined:
        cx, cy = item.center
        if any(
            abs(cx - prev.center[0]) <= 18 and abs(cy - prev.center[1]) <= 18
            for prev in merged
        ):
            continue
        merged.append(item)
        if len(merged) >= max_results:
            break
    return merged


class WindowsScreenIntelligenceController:
    """Provides OCR + UIA text grounding (screen.find_text) and in-app search (ui.search)."""

    def __init__(
        self,
        *,
        platform_name: str = sys.platform,
        privacy_filter: PrivacyFilter | None = None,
        foreground_bbox_provider: ForegroundBboxProvider | None = None,
        focused_node_provider: FocusedNodeProvider | None = None,
        window_lister: WindowLister | None = None,
        window_actor: WindowActor | None = None,
        deep_uia_scanner: DeepUiaScanner | None = None,
        grab_region: GrabRegionFn | None = None,
        ocr_recognizer: OcrRecognizer | None = None,
        coord_clicker: CoordClicker | None = None,
        coord_inspector: CoordTargetInspector | None = None,
        unicode_sender: UnicodeSender | None = None,
        clear_focused_input: ClearAndSendKeyFn | None = None,
        find_shortcut_sender: FindShortcutSender | None = None,
    ) -> None:
        self._platform_name = platform_name
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_bbox_provider = foreground_bbox_provider or get_foreground_window_bbox
        self._focused_node_provider = focused_node_provider or _default_focused_node_provider
        self._window_lister = window_lister
        self._window_actor = window_actor
        self._deep_uia_scanner = deep_uia_scanner
        self._grab_region = grab_region
        self._ocr_recognizer = ocr_recognizer
        self._coord_clicker = coord_clicker or click_screen_coordinates_win32
        self._coord_inspector = coord_inspector or inspect_window_at_point
        self._unicode_sender = unicode_sender
        self._clear_focused_input = clear_focused_input or _clear_focused_input_win32
        self._find_shortcut_sender = find_shortcut_sender or _send_find_shortcut_win32

    def _fg_meta(self) -> tuple[str | None, str | None]:
        proc_name, window_title, _ = self._foreground_bbox_provider()
        return proc_name, window_title

    async def _maybe_focus_safe_hint(
        self,
        hint: str | None,
        *,
        for_typing: bool,
    ) -> None:
        if not hint or not hint.strip():
            return
        checker = (
            (
                lambda proc, title, app_hint: check_dictation_target_safety(
                    self._privacy_filter, proc, title, target_app_hint=app_hint
                )
            )
            if for_typing
            else (
                lambda proc, title, app_hint: check_scroll_target_safety(
                    self._privacy_filter, proc, title, target_app_hint=app_hint
                )
            )
        )
        await focus_safe_window_hint(
            hint,
            platform_name=self._platform_name,
            safety_checker=checker,
            foreground_provider=self._fg_meta,
            window_lister=self._window_lister,
            window_actor=self._window_actor,
        )

    async def _collect_uia_and_ocr_matches(
        self,
        query: str,
        *,
        bbox: tuple[int, int, int, int] | None,
        match_case: bool = False,
        uia_nodes: list[UiNodeSnapshot] | None = None,
        prefer_clickable: bool = False,
    ) -> list[RawScreenTextMatch]:
        nodes = uia_nodes
        if nodes is None:
            scanner = self._deep_uia_scanner or (
                lambda: scan_deep_uia_nodes(max_depth=12, max_nodes=450, include_extra_text=True)
            )
            nodes = await asyncio.to_thread(scanner)

        uia_hits = find_text_in_uia_nodes(nodes, query, match_case=match_case, max_results=10)

        ocr_hits: list[RawScreenTextMatch] = []
        can_run_ocr = (
            self._ocr_recognizer is not None or self._platform_name == "win32"
        ) and (
            bbox is not None
            and bbox[2] > bbox[0]
            and bbox[3] > bbox[1]
            and bbox[0] > -30000
            and bbox[1] > -30000
        )
        if can_run_ocr and bbox is not None:
            grabber = self._grab_region or _default_mss_grab
            recognizer = self._ocr_recognizer or run_winrt_ocr_on_image
            try:
                image = await asyncio.to_thread(grabber, bbox)
                if image.width > 0 and image.height > 0:
                    doc = await recognizer(image)
                    bbox_w = max(1, bbox[2] - bbox[0])
                    bbox_h = max(1, bbox[3] - bbox[1])
                    ocr_hits = find_text_matches_in_ocr(
                        doc,
                        query,
                        offset_x=bbox[0],
                        offset_y=bbox[1],
                        scale_x=float(bbox_w) / float(image.width),
                        scale_y=float(bbox_h) / float(image.height),
                        match_case=match_case,
                        max_results=10,
                    )
            except WindowsToolError:
                if not uia_hits:
                    raise
            except Exception as exc:
                if not uia_hits and self._deep_uia_scanner is None:
                    raise WindowsToolError(
                        ToolErrorCode.INTERNAL_ERROR,
                        f"Screen text OCR lookup failed: {exc}",
                    ) from exc

        return merge_screen_text_matches(
            uia_hits,
            ocr_hits,
            max_results=10,
            prefer_clickable=prefer_clickable,
        )

    def _assert_click_target_policy(
        self,
        raw_label: str,
        *,
        confirmation_nonce: str | None,
    ) -> None:
        if raw_label and TIER_3_UI_CLICK_RE.search(raw_label):
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_3_BLOCKED,
                "Blocked Tier-3 financial transfer, crypto signing, or UAC click target",
            )
        if raw_label and TIER_2_UI_CLICK_RE.search(raw_label) and not confirmation_nonce:
            raise WindowsToolError(
                ToolErrorCode.POLICY_TIER_2_REQUIRED,
                f"Clicking matched screen text '{raw_label[:60]}' requires voice confirmation",
                retryable=True,
            )

    async def _safe_click_point(
        self,
        x: int,
        y: int,
        *,
        click_type: str,
        proc_name: str | None,
        window_title: str | None,
    ) -> bool:
        if self._coord_clicker is click_screen_coordinates_win32 or (
            self._coord_inspector is not inspect_window_at_point
        ):
            pt_proc, pt_title = await asyncio.to_thread(self._coord_inspector, x, y)
            if pt_proc is not None or pt_title is not None:
                pt_priv = self._privacy_filter.check_window(
                    pt_proc or proc_name,
                    pt_title or window_title,
                )
                if not pt_priv.allowed:
                    raise WindowsToolError(
                        ToolErrorCode.PRIVACY_REDACTED,
                        f"Coordinate click blocked inside sensitive window: {pt_priv.reason}",
                    )
        return await asyncio.to_thread(self._coord_clicker, x, y, click_type)

    async def click_unresolved_label_via_ocr(
        self,
        label_query: str,
        click_type: str,
        confirmation_nonce: str | None,
    ) -> tuple[bool, str | None]:
        """Fallback helper invoked by ui.click(labelQuery=...) when UIA misses visible text."""
        proc_name, window_title, bbox = await asyncio.to_thread(self._foreground_bbox_provider)
        if not self._privacy_filter.check_window(proc_name, window_title).allowed:
            return False, None
        matches = await self._collect_uia_and_ocr_matches(
            label_query,
            bbox=bbox,
            match_case=False,
            prefer_clickable=True,
        )
        if not matches:
            return False, None
        hit = matches[0]
        self._assert_click_target_policy(
            hit.matched_text,
            confirmation_nonce=confirmation_nonce,
        )
        ok = await self._safe_click_point(
            hit.center[0],
            hit.center[1],
            click_type=click_type,
            proc_name=proc_name,
            window_title=window_title,
        )
        return ok, hit.matched_text

    async def screen_find_text(self, params: ScreenFindTextInput) -> ScreenFindTextOutput:
        """Locate visible words on screen via UIA + WinRT OCR and optionally click them."""
        has_custom = (
            self._ocr_recognizer is not None
            or self._deep_uia_scanner is not None
            or self._grab_region is not None
        )
        if not has_custom and self._platform_name != "win32":
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Windows screen text recognition requires a Windows 10/11 host",
            )

        await self._maybe_focus_safe_hint(params.target_app_hint, for_typing=False)

        proc_name, window_title, bbox = await asyncio.to_thread(self._foreground_bbox_provider)
        privacy_reason = check_scroll_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if privacy_reason is not None:
            raise WindowsToolError(ToolErrorCode.PRIVACY_REDACTED, privacy_reason)

        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise WindowsToolError(ToolErrorCode.PRIVACY_REDACTED, privacy.reason)

        if (
            self._foreground_bbox_provider is get_foreground_window_bbox
            and bbox is not None
            and _has_overlapping_private_window(bbox, self._privacy_filter) is not None
        ):
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Sensitive occluding window overlaps the target capture region",
            )

        raw_matches = await self._collect_uia_and_ocr_matches(
            params.query,
            bbox=bbox,
            match_case=params.match_case,
            prefer_clickable=params.click,
        )

        quarantined_matches = [
            ScreenTextMatch(
                matched_text=quarantine_untrusted_text(
                    "screen:match",
                    self._privacy_filter.mask_ui_label("Text", item.matched_text),
                ),
                bounds=list(item.bounds),
                center=list(item.center),
                source=item.source,
            )
            for item in raw_matches
        ]

        if not raw_matches:
            if params.click:
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Could not find text '{params.query}' anywhere on the active screen",
                )
            return ScreenFindTextOutput(
                found=False,
                clicked=False,
                match_count=0,
                selected_match=None,
                matches=[],
                foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
                window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
            )

        target_idx = params.occurrence - 1
        if target_idx >= len(raw_matches):
            if params.click:
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    (
                        f"Requested occurrence #{params.occurrence} of '{params.query}', "
                        f"but only {len(raw_matches)} match(es) appeared on screen"
                    ),
                )
            target_idx = len(raw_matches) - 1

        raw_selected = raw_matches[target_idx]
        selected_quarantined = quarantined_matches[target_idx]
        did_click = False

        if params.click:
            self._assert_click_target_policy(
                params.query, confirmation_nonce=params.confirmation_nonce
            )
            self._assert_click_target_policy(
                raw_selected.matched_text,
                confirmation_nonce=params.confirmation_nonce,
            )
            did_click = await self._safe_click_point(
                raw_selected.center[0],
                raw_selected.center[1],
                click_type=params.click_type.value,
                proc_name=proc_name,
                window_title=window_title,
            )
            if not did_click:
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    f"Screen click failed at coordinates {raw_selected.center}",
                )

        return ScreenFindTextOutput(
            found=True,
            clicked=did_click,
            match_count=len(quarantined_matches),
            selected_match=selected_quarantined,
            matches=quarantined_matches,
            foreground_process=sanitize_plain_text(proc_name or "unknown", max_chars=128),
            window_title=sanitize_plain_text(window_title or "Active Window", max_chars=200),
        )

    @staticmethod
    def _rank_search_input_candidate(
        node: UiNodeSnapshot, window_top: int
    ) -> tuple[int, int] | None:
        if node.is_password or not node.enabled or not _valid_bounds(node.bounds):
            return None
        role_low = node.role.strip().lower()
        if role_low not in _SEARCH_INPUT_ROLES:
            return None
        label_clean = " ".join(node.label.strip().split())
        if not label_clean or not _SEARCH_KEYWORDS_RE.search(label_clean):
            return None

        # Prefer in-content search boxes over the browser top omnibox/URL bar.
        is_omnibox = bool(_BROWSER_OMNIBOX_RE.search(label_clean))
        rel_y = node.bounds[1] - window_top
        priority = 2 if (is_omnibox or rel_y < 110) else 0
        return (priority, node.bounds[1])

    @staticmethod
    def _pick_best_search_button(nodes: list[UiNodeSnapshot]) -> UiNodeSnapshot | None:
        best: tuple[int, UiNodeSnapshot] | None = None
        for node in nodes:
            if node.is_password or not node.enabled or not _valid_bounds(node.bounds):
                continue
            role_low = node.role.strip().lower()
            if role_low not in _SEARCH_BUTTON_ROLES:
                continue
            label_clean = " ".join(node.label.strip().split())
            if not label_clean or not _SEARCH_KEYWORDS_RE.search(label_clean):
                continue
            exact_bonus = 0 if label_clean.lower() in {"search", "find", "search settings"} else 1
            if best is None or exact_bonus < best[0]:
                best = (exact_bonus, node)
        return best[1] if best else None

    async def ui_search(self, params: UiSearchInput) -> UiSearchOutput:
        """Locate the Search option/input in the active window, enter query safely, and submit."""
        has_custom = self._unicode_sender is not None or self._deep_uia_scanner is not None
        if not has_custom and self._platform_name != "win32":
            raise WindowsToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Windows in-screen search requires a Windows 10/11 host",
            )

        clean_query = sanitize_dictation_text(params.query, max_chars=256)
        if not clean_query:
            raise WindowsToolError(
                ToolErrorCode.VALIDATION_ERROR,
                "Search query became empty after control sequence sanitization",
            )

        await self._maybe_focus_safe_hint(params.target_app_hint, for_typing=True)

        proc_name, window_title, bbox = await asyncio.to_thread(self._foreground_bbox_provider)
        block_reason = check_dictation_target_safety(
            self._privacy_filter,
            proc_name or "",
            window_title or "",
            target_app_hint=params.target_app_hint,
        )
        if block_reason is not None:
            code = (
                ToolErrorCode.PRIVACY_REDACTED
                if ("sensitive window" in block_reason.lower() or "privacy" in block_reason.lower())
                else ToolErrorCode.POLICY_TIER_3_BLOCKED
            )
            raise WindowsToolError(code, block_reason)

        strategy_used: str | None = None
        resolved_control: str | None = None
        window_top = bbox[1] if bbox is not None else 0

        if params.mode != UiSearchMode.FIND_IN_PAGE:
            scanner = self._deep_uia_scanner or (
                lambda: scan_deep_uia_nodes(max_depth=12, max_nodes=450, include_extra_text=True)
            )
            nodes = await asyncio.to_thread(scanner)

            # Strategy 1: Direct UIA Search input box (in-page search prioritized over URL omnibox)
            ranked_inputs: list[tuple[tuple[int, int], UiNodeSnapshot]] = []
            for node in nodes:
                score = self._rank_search_input_candidate(node, window_top)
                if score is not None:
                    ranked_inputs.append((score, node))
            ranked_inputs.sort(key=lambda item: item[0])

            if ranked_inputs:
                chosen = ranked_inputs[0][1]
                cx = (chosen.bounds[0] + chosen.bounds[2]) // 2
                cy = (chosen.bounds[1] + chosen.bounds[3]) // 2
                await self._safe_click_point(
                    cx,
                    cy,
                    click_type=ClickType.SINGLE.value,
                    proc_name=proc_name,
                    window_title=window_title,
                )
                strategy_used = "uia_search_input"
                resolved_control = quarantine_untrusted_text("ui:search", chosen.label)
            else:
                # Strategy 2: Clickable Search button / icon revealing an input field
                btn = self._pick_best_search_button(nodes)
                if btn is not None:
                    cx = (btn.bounds[0] + btn.bounds[2]) // 2
                    cy = (btn.bounds[1] + btn.bounds[3]) // 2
                    await self._safe_click_point(
                        cx,
                        cy,
                        click_type=ClickType.SINGLE.value,
                        proc_name=proc_name,
                        window_title=window_title,
                    )
                    if self._unicode_sender is None:
                        await asyncio.sleep(0.12)
                    strategy_used = "uia_search_button"
                    resolved_control = quarantine_untrusted_text("ui:search", btn.label)
                else:
                    # Strategy 3: OCR label match for visible "Search" / "Find" label on pixels
                    ocr_hits = await self._collect_uia_and_ocr_matches(
                        "Search",
                        bbox=bbox,
                        match_case=False,
                        uia_nodes=[],
                    )
                    if ocr_hits:
                        best_ocr = ocr_hits[0]
                        await self._safe_click_point(
                            best_ocr.center[0],
                            best_ocr.center[1],
                            click_type=ClickType.SINGLE.value,
                            proc_name=proc_name,
                            window_title=window_title,
                        )
                        if self._unicode_sender is None:
                            await asyncio.sleep(0.12)
                        strategy_used = "ocr_search_label"
                        resolved_control = quarantine_untrusted_text(
                            "screen:match", best_ocr.matched_text
                        )

        if strategy_used is None:
            if params.mode == UiSearchMode.SEARCH_BOX:
                raise WindowsToolError(
                    ToolErrorCode.TARGET_NOT_FOUND,
                    "No Search input box or Search button was found in the active window",
                )
            await asyncio.to_thread(self._find_shortcut_sender)
            if self._unicode_sender is None:
                await asyncio.sleep(0.08)
            strategy_used = "find_in_page_shortcut"
            resolved_control = "Find Bar (Ctrl+F)"

        # Post-focus TOCTOU safety check BEFORE injecting query keystrokes
        post_proc, post_title, _ = await asyncio.to_thread(self._foreground_bbox_provider)
        focused_node = await asyncio.to_thread(self._focused_node_provider)
        post_block = check_dictation_target_safety(
            self._privacy_filter,
            post_proc or proc_name or "",
            post_title or window_title or "",
            target_app_hint=params.target_app_hint,
            focused_node_is_password=bool(focused_node.is_password if focused_node else False),
            focused_node_role=focused_node.role if focused_node else None,
            focused_node_label=focused_node.label if focused_node else None,
        )
        if post_block is not None:
            raise WindowsToolError(ToolErrorCode.POLICY_TIER_3_BLOCKED, post_block)

        await asyncio.to_thread(self._clear_focused_input)
        typer = self._unicode_sender or (
            lambda txt, enter: send_unicode_text_win32(txt, press_enter=enter)
        )
        await asyncio.to_thread(typer, clean_query, params.submit)

        return UiSearchOutput(
            searched=True,
            submitted=params.submit,
            strategy_used=strategy_used,
            resolved_control=resolved_control,
            foreground_process=sanitize_plain_text(
                post_proc or proc_name or "unknown", max_chars=128
            ),
            window_title=sanitize_plain_text(
                post_title or window_title or "Active Window", max_chars=200
            ),
        )
