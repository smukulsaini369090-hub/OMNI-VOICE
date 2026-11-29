"""Fail-closed privacy-guarded active-window screen capture for Windows."""

from __future__ import annotations

import asyncio
import base64
import io
import time
from collections.abc import Callable

import mss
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
    rgb.save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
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

        if bbox is None or bbox[2] <= bbox[0] or bbox[3] <= bbox[1]:
            raise WindowsToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Active window bounding box unavailable; fail-closed privacy block applied",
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
