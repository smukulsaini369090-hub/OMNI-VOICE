"""Fail-closed privacy-guarded active-window screen capture for Windows."""

from __future__ import annotations

import asyncio
import base64
import io
import sys
import time
from collections.abc import Callable

import mss
import psutil  # type: ignore[import-untyped]
from PIL import Image
from security_policy import PrivacyFilter
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import ScreenCaptureSafeInput, ScreenCaptureSafeOutput

from omni_mcp_windows.uia_control import (
    ForegroundBboxProvider,
    WindowsToolError,
    get_foreground_window_bbox,
)

GrabRegionFn = Callable[[tuple[int, int, int, int]], Image.Image]


def _rects_intersect(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    return a[0] < b[2] and a[2] > b[0] and a[1] < b[3] and a[3] > b[1]


def _has_overlapping_private_window(
    target_bbox: tuple[int, int, int, int], privacy_filter: PrivacyFilter
) -> str | None:
    """Walk Windows z-order from foreground upward to block occluding private popups."""
    if sys.platform != "win32":
        return None
    try:
        import win32con
        import win32gui
        import win32process

        fg_hwnd = int(win32gui.GetForegroundWindow())
        if fg_hwnd and win32gui.IsIconic(fg_hwnd):
            return "Foreground window is minimized"
        cur_hwnd = fg_hwnd
        seen = 0
        while cur_hwnd and seen < 64:
            cur_hwnd = int(win32gui.GetWindow(cur_hwnd, win32con.GW_HWNDPREV))
            seen += 1
            if not cur_hwnd or not win32gui.IsWindowVisible(cur_hwnd):
                continue
            rect = win32gui.GetWindowRect(cur_hwnd)
            ov_bbox = (int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3]))
            if ov_bbox[2] <= ov_bbox[0] or ov_bbox[3] <= ov_bbox[1]:
                continue
            if not _rects_intersect(target_bbox, ov_bbox):
                continue
            title = str(win32gui.GetWindowText(cur_hwnd) or "")
            _, pid = win32process.GetWindowThreadProcessId(cur_hwnd)
            proc_name: str | None = None
            if pid > 0:
                try:
                    proc_name = str(psutil.Process(pid).name())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = None
            if (proc_name or title) and not privacy_filter.check_partial_metadata(
                proc_name, title
            ).allowed:
                return f"Occluding sensitive window '{title or proc_name}' overlaps region"
    except Exception:
        return None
    return None


def _default_mss_grab(bbox: tuple[int, int, int, int]) -> Image.Image:
    left, top, right, bottom = bbox
    width = max(1, right - left)
    height = max(1, bottom - top)
    region = {"left": left, "top": top, "width": width, "height": height}
    with mss.mss() as sct:
        shot = sct.grab(region)
        return Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")


def _encode_scaled_jpeg(
    image: Image.Image, *, max_dimension_px: int, jpeg_quality: int
) -> tuple[int, int, str]:
    rgb = image.convert("RGB")
    orig_w, orig_h = rgb.size
    longest = max(orig_w, orig_h)
    if longest > max_dimension_px:
        scale = float(max_dimension_px) / float(longest)
        new_w = max(1, int(round(orig_w * scale)))
        new_h = max(1, int(round(orig_h * scale)))
        rgb = rgb.resize((new_w, new_h), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=jpeg_quality, subsampling=0, optimize=True)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return rgb.width, rgb.height, b64


class ScreenCaptureService:
    """Active-window <=1024px JPEG <=1 FPS capture gated fail-closed by PrivacyFilter."""

    def __init__(
        self,
        *,
        privacy_filter: PrivacyFilter | None = None,
        foreground_provider: ForegroundBboxProvider | None = None,
        grab_region: GrabRegionFn | None = None,
        min_interval_seconds: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_provider = foreground_provider or get_foreground_window_bbox
        self._grab_region = grab_region or _default_mss_grab
        self._min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._clock = clock
        self._last_capture_mono: float | None = None

    async def capture_safe(self, params: ScreenCaptureSafeInput) -> ScreenCaptureSafeOutput:
        """Check PrivacyFilter first (fail closed), enforce <=1 FPS, then capture & resize."""
        proc_name, window_title, bbox = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                privacy.reason,
                retryable=False,
                remediation_hint="Close or switch away from sensitive windows before capture.",
            )

        if (
            bbox is None
            or bbox[2] <= bbox[0]
            or bbox[3] <= bbox[1]
            or bbox[0] <= -30000
            or bbox[1] <= -30000
        ):
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Active window bounding box unavailable or minimized; fail-closed block applied",
                retryable=False,
            )

        if self._foreground_provider is get_foreground_window_bbox:
            occlusion_reason = await asyncio.to_thread(
                _has_overlapping_private_window, bbox, self._privacy_filter
            )
            if occlusion_reason is not None:
                raise WindowsToolError(
                    ToolErrorCode.PRIVACY_REDACTED,
                    occlusion_reason,
                    retryable=False,
                )

        now = self._clock()
        if (
            self._last_capture_mono is not None
            and (now - self._last_capture_mono) < self._min_interval_seconds
        ):
            raise WindowsToolError(
                ToolErrorCode.TIMEOUT,
                "Screen capture rate-limited to <= 1 FPS",
                retryable=True,
                remediation_hint="Wait at least 1 second between screen capture calls.",
            )

        try:
            image = await asyncio.to_thread(self._grab_region, bbox)
        except Exception as exc:
            raise WindowsToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                f"Screen capture failed: {exc}",
                retryable=False,
                remediation_hint="Verify desktop session is unlocked and not on Secure Desktop.",
            ) from exc

        # Post-capture TOCTOU guard: re-verify foreground window did not switch to a private window
        post_proc, post_title, _ = await asyncio.to_thread(self._foreground_provider)
        post_privacy = self._privacy_filter.check_window(post_proc, post_title)
        if not post_privacy.allowed or (
            (post_proc or "").strip().lower() != (proc_name or "").strip().lower()
            and not post_privacy.allowed
        ):
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                (
                    "Foreground window switched to sensitive context during capture: "
                    f"{post_privacy.reason}"
                ),
                retryable=False,
            )

        width, height, image_b64 = await asyncio.to_thread(
            _encode_scaled_jpeg,
            image,
            max_dimension_px=params.max_dimension_px,
            jpeg_quality=params.jpeg_quality,
        )
        self._last_capture_mono = now

        return ScreenCaptureSafeOutput(
            captured=True,
            mime_type="image/jpeg",
            width=width,
            height=height,
            window_title=window_title or "",
            image_base64=image_b64,
        )
