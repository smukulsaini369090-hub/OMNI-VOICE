"""Fail-closed privacy-guarded active-window screen capture for macOS."""

from __future__ import annotations

import asyncio
import base64
import importlib
import io
import shutil
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from PIL import Image
from security_policy import PrivacyFilter
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import ScreenCaptureSafeInput, ScreenCaptureSafeOutput

from omni_mcp_macos.ax_bridge import (
    ForegroundBboxProvider,
    MacosToolError,
    PermissionProbe,
    get_foreground_window_bbox,
)

GrabRegionFn = Callable[[tuple[int, int, int, int]], Image.Image]


def probe_screen_recording_permission() -> tuple[bool, str | None]:
    """Probe macOS Screen Recording TCC consent without triggering capture."""
    if sys.platform != "darwin":
        return False, "macOS Screen Recording requires a darwin host."
    try:
        quartz = importlib.import_module("Quartz")
    except ImportError:
        return False, "Install pyobjc-framework-Quartz for native macOS Screen Recording checks."
    preflight = getattr(quartz, "CGPreflightScreenCaptureAccess", None)
    if callable(preflight):
        try:
            if not bool(preflight()):
                return (
                    False,
                    "Enable Screen Recording in System Settings -> Privacy & Security -> "
                    "Screen Recording.",
                )
        except Exception as exc:
            return False, f"Screen Recording preflight failed: {exc}"
    return True, None


def _cg_capture_region(bbox: tuple[int, int, int, int]) -> Image.Image:
    if sys.platform != "darwin":
        raise MacosToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "macOS CGWindowListCreateImage requires a darwin host",
        )
    left, top, right, bottom = bbox
    width = max(1, right - left)
    height = max(1, bottom - top)
    try:
        quartz = importlib.import_module("Quartz")
        rect = quartz.CGRectMake(left, top, width, height)
        cg_image = quartz.CGWindowListCreateImage(
            rect,
            quartz.kCGWindowListOptionOnScreenOnly,
            quartz.kCGNullWindowID,
            quartz.kCGWindowImageDefault,
        )
        if cg_image is not None:
            img_w = int(quartz.CGImageGetWidth(cg_image))
            img_h = int(quartz.CGImageGetHeight(cg_image))
            bpr = int(quartz.CGImageGetBytesPerRow(cg_image))
            provider = quartz.CGImageGetDataProvider(cg_image)
            raw_data = bytes(quartz.CGDataProviderCopyData(provider))
            return Image.frombuffer(
                "RGBA", (img_w, img_h), raw_data, "raw", "BGRA", bpr, 1
            ).convert("RGB")
    except ImportError:
        pass

    screencapture_bin = shutil.which("screencapture") or "/usr/sbin/screencapture"
    with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        import subprocess  # noqa: S404

        region_arg = f"{left},{top},{width},{height}"
        proc = subprocess.run(  # noqa: S603
            [screencapture_bin, "-x", "-R", region_arg, "-t", "jpg", str(tmp_path)],
            check=False,
            capture_output=True,
            timeout=2.5,
        )
        if proc.returncode != 0 or not tmp_path.is_file():
            raise RuntimeError("screencapture command failed")
        with Image.open(tmp_path) as im:
            return im.convert("RGB")
    finally:
        tmp_path.unlink(missing_ok=True)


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


class MacosScreenCaptureService:
    """Active-window <=1024px JPEG <=1 FPS capture gated fail-closed by PrivacyFilter."""

    def __init__(
        self,
        *,
        privacy_filter: PrivacyFilter | None = None,
        foreground_provider: ForegroundBboxProvider | None = None,
        screen_recording_probe: PermissionProbe | None = None,
        grab_region: GrabRegionFn | None = None,
        min_interval_seconds: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        platform_name: str | None = None,
    ) -> None:
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._foreground_provider = foreground_provider or get_foreground_window_bbox
        self._screen_recording_probe = screen_recording_probe
        self._grab_region = grab_region
        self._min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._clock = clock
        self._platform_name = platform_name or sys.platform
        self._last_capture_mono: float | None = None

    async def capture_safe(self, params: ScreenCaptureSafeInput) -> ScreenCaptureSafeOutput:
        """Check PrivacyFilter first (fail closed), verify TCC consent, enforce <=1 FPS."""
        proc_name, window_title, bbox = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise MacosToolError(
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
            raise MacosToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Active window bounding box unavailable or minimized; fail-closed privacy block",
                retryable=False,
            )

        now = self._clock()
        if (
            self._last_capture_mono is not None
            and (now - self._last_capture_mono) < self._min_interval_seconds
        ):
            raise MacosToolError(
                ToolErrorCode.TIMEOUT,
                "Screen capture rate-limited to <= 1 FPS",
                retryable=True,
                remediation_hint="Wait at least 1 second between screen capture calls.",
            )

        if self._screen_recording_probe is not None:
            allowed, hint = await asyncio.to_thread(self._screen_recording_probe)
            if not allowed:
                raise MacosToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "macOS Screen Recording permission is required",
                    retryable=False,
                    remediation_hint=hint,
                )
        elif self._grab_region is None:
            if self._platform_name != "darwin":
                raise MacosToolError(
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                    "macOS CGWindowListCreateImage capture requires a darwin host",
                )
            allowed, hint = await asyncio.to_thread(probe_screen_recording_permission)
            if not allowed:
                raise MacosToolError(
                    ToolErrorCode.PERMISSION_REQUIRED,
                    "macOS Screen Recording permission is required",
                    retryable=False,
                    remediation_hint=hint,
                )

        grab_fn = self._grab_region or _cg_capture_region
        try:
            image = await asyncio.to_thread(grab_fn, bbox)
        except MacosToolError:
            raise
        except Exception as exc:
            raise MacosToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                f"Screen capture failed: {exc}",
                retryable=False,
                remediation_hint="Verify macOS Screen Recording consent in System Settings.",
            ) from exc

        # Post-capture TOCTOU guard: re-verify foreground app did not change to private context
        post_proc, post_title, _ = await asyncio.to_thread(self._foreground_provider)
        post_privacy = self._privacy_filter.check_window(post_proc, post_title)
        if not post_privacy.allowed:
            raise MacosToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                f"Foreground switched to sensitive window during capture: {post_privacy.reason}",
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


ScreenCaptureService = MacosScreenCaptureService
