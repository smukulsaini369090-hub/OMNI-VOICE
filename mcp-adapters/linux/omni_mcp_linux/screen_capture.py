"""Fail-closed privacy-guarded active-window screen capture for Linux (Wayland & X11)."""

from __future__ import annotations

import asyncio
import base64
import importlib
import io
import shutil
import subprocess  # noqa: S404
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from PIL import Image
from security_policy import PrivacyFilter
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import ScreenCaptureSafeInput, ScreenCaptureSafeOutput

from omni_mcp_linux.dbus_bridge import LinuxToolError
from omni_mcp_linux.input_control import (
    DisplaySessionType,
    ForegroundBboxProvider,
    SessionDetector,
    detect_display_server,
    get_foreground_window_bbox,
)

GrabRegionFn = Callable[[tuple[int, int, int, int]], Image.Image]


def _capture_wayland_grim(bbox: tuple[int, int, int, int]) -> Image.Image:
    grim = shutil.which("grim")
    if not grim:
        raise LinuxToolError(
            ToolErrorCode.PERMISSION_REQUIRED,
            "grim not found for Wayland screen capture",
            remediation_hint="Install grim (or enable XDG Desktop Portal ScreenCast).",
        )
    left, top, right, bottom = bbox
    width = max(1, right - left)
    height = max(1, bottom - top)
    geom = f"{left},{top} {width}x{height}"
    proc = subprocess.run(  # noqa: S603
        [grim, "-g", geom, "-t", "png", "-"],
        check=False,
        capture_output=True,
        timeout=2.0,
    )
    if proc.returncode != 0 or not proc.stdout:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace") or "grim capture failed")
    with Image.open(io.BytesIO(proc.stdout)) as im:
        return im.convert("RGB")


def _capture_x11_scrot_or_mss(bbox: tuple[int, int, int, int]) -> Image.Image:
    left, top, right, bottom = bbox
    width = max(1, right - left)
    height = max(1, bottom - top)
    try:
        mss_mod = importlib.import_module("mss")
        with mss_mod.mss() as sct:
            shot = sct.grab({"left": left, "top": top, "width": width, "height": height})
            return Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
    except Exception:
        scrot = shutil.which("scrot")
        if not scrot:
            raise
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            proc = subprocess.run(  # noqa: S603
                [scrot, "-a", f"{left},{top},{width},{height}", "-o", str(tmp_path)],
                check=False,
                capture_output=True,
                timeout=2.0,
            )
            if proc.returncode != 0 or not tmp_path.is_file():
                raise RuntimeError("scrot capture failed")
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


class LinuxScreenCaptureService:
    """Active-window <=1024px JPEG <=1 FPS capture gated fail-closed by PrivacyFilter."""

    def __init__(
        self,
        *,
        privacy_filter: PrivacyFilter | None = None,
        session_detector: SessionDetector | None = None,
        foreground_provider: ForegroundBboxProvider | None = None,
        grab_region: GrabRegionFn | None = None,
        min_interval_seconds: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        platform_name: str | None = None,
    ) -> None:
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._session_detector = session_detector or detect_display_server
        self._foreground_provider = foreground_provider or get_foreground_window_bbox
        self._grab_region = grab_region
        self._min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._clock = clock
        self._platform_name = platform_name or sys.platform
        self._last_capture_mono: float | None = None

    def _default_grab(self, bbox: tuple[int, int, int, int]) -> Image.Image:
        if self._platform_name != "linux":
            raise LinuxToolError(
                ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                "Linux Wayland/X11 screen capture requires a Linux host",
            )
        session = self._session_detector()
        if session == DisplaySessionType.WAYLAND:
            return _capture_wayland_grim(bbox)
        return _capture_x11_scrot_or_mss(bbox)

    async def capture_safe(self, params: ScreenCaptureSafeInput) -> ScreenCaptureSafeOutput:
        """Check PrivacyFilter first (fail closed), enforce <=1 FPS, then capture & resize."""
        proc_name, window_title, bbox = await asyncio.to_thread(self._foreground_provider)
        privacy = self._privacy_filter.check_window(proc_name, window_title)
        if not privacy.allowed:
            raise LinuxToolError(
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
            raise LinuxToolError(
                ToolErrorCode.PRIVACY_REDACTED,
                "Active window bounding box unavailable or minimized; fail-closed privacy block",
                retryable=False,
            )

        now = self._clock()
        if (
            self._last_capture_mono is not None
            and (now - self._last_capture_mono) < self._min_interval_seconds
        ):
            raise LinuxToolError(
                ToolErrorCode.TIMEOUT,
                "Screen capture rate-limited to <= 1 FPS",
                retryable=True,
                remediation_hint="Wait at least 1 second between screen capture calls.",
            )

        grab_fn = self._grab_region or self._default_grab
        try:
            image = await asyncio.to_thread(grab_fn, bbox)
        except LinuxToolError:
            raise
        except Exception as exc:
            raise LinuxToolError(
                ToolErrorCode.PERMISSION_REQUIRED,
                f"Screen capture failed: {exc}",
                retryable=False,
                remediation_hint="Verify Wayland grim/Portal or X11 display access.",
            ) from exc

        # Post-capture TOCTOU guard: re-verify foreground window did not become sensitive
        post_proc, post_title, _ = await asyncio.to_thread(self._foreground_provider)
        post_privacy = self._privacy_filter.check_window(post_proc, post_title)
        if not post_privacy.allowed:
            raise LinuxToolError(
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


ScreenCaptureService = LinuxScreenCaptureService
