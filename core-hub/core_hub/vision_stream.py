"""Opt-in ~1 FPS Live Screen & Camera Vision Streaming with fail-closed PrivacyFilter."""

from __future__ import annotations

import asyncio
import io
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, Protocol

import mss
import psutil  # type: ignore[import-untyped]
from PIL import Image
from security_policy import PrivacyFilter

VisionMode = Literal["off", "screen", "camera"]

ForegroundWindowProvider = Callable[
    [], tuple[str | None, str | None, tuple[int, int, int, int] | None]
]
ForegroundHwndProvider = Callable[[], int | None]
GrabRegionFn = Callable[[tuple[int, int, int, int]], Image.Image]
OverlapPrivacyChecker = Callable[[tuple[int, int, int, int], PrivacyFilter], str | None]

_START_SCREEN_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:start|enable|turn\s+on)\s+(?:live\s+)?screen\s*(?:share|sharing|vision|stream)\b"
    r"|share\s+(?:my\s+)?screen(?:\s+live)?\b"
    r"|(?:live\s+)?screen\s*(?:share|sharing|vision|stream)\s+(?:shuru|start|chalu|on)\s*(?:kar|karo|karde|kardo|kar\s+do)?\b"
    r"|live\s+screen\s+dikha\w*"
    r")"
)
_START_CAMERA_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:start|enable|turn\s+on)\s+(?:live\s+)?(?:phone\s+)?camera\s*(?:share|sharing|vision|stream)\b"
    r"|share\s+(?:my\s+|phone\s+)?camera(?:\s+live)?\b"
    r"|(?:phone\s+)?camera\s*(?:share|sharing|vision|stream)\s+(?:shuru|start|chalu|on)\s*(?:kar|karo|karde|kardo|kar\s+do)?\b"
    r")"
)
_STOP_VISION_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:stop|disable|turn\s+off|end|close)\s+(?:live\s+)?(?:screen|camera|vision)\s*(?:share|sharing|vision|stream)\b"
    r"|stop\s+sharing\s+(?:my\s+)?(?:screen|camera|phone\s+camera)\b"
    r"|(?:live\s+)?(?:screen|camera|vision)\s*(?:share|sharing|vision|stream)\s*(?:band|stop|off|roko)\s*(?:kar|karo|karde|kardo|kar\s+do)?\b"
    r")"
)


def parse_vision_voice_command(transcript: str) -> VisionMode | None:
    """Detect explicit Hinglish/English voice commands toggling live screen or camera share."""
    cleaned = transcript.strip()
    if not cleaned:
        return None
    if _STOP_VISION_RE.search(cleaned):
        return "off"
    if _START_CAMERA_RE.search(cleaned):
        return "camera"
    if _START_SCREEN_RE.search(cleaned):
        return "screen"
    return None


@dataclass(frozen=True, slots=True)
class VisionCaptureResult:
    """Outcome of a single fail-closed screen capture tick."""

    allowed: bool
    jpeg_bytes: bytes | None = None
    width: int = 0
    height: int = 0
    window_title: str = ""
    process_name: str = ""
    blocked_reason: str | None = None
    matched_rule: str | None = None
    error: str | None = None


class ScreenFrameProvider(Protocol):
    """Async provider returning one privacy-checked JPEG frame per tick."""

    async def capture_frame(
        self,
        privacy_filter: PrivacyFilter,
        *,
        max_dimension_px: int,
        jpeg_quality: int,
        max_payload_bytes: int,
    ) -> VisionCaptureResult: ...


def validate_jpeg_payload(
    data: bytes,
    *,
    max_payload_bytes: int = 524_288,
    verify_decode: bool = False,
) -> bytes:
    """Validate JPEG header, bounded size, and optional PIL integrity check."""
    if not data or len(data) < 64:
        raise ValueError("Vision frame payload is empty or too short to be a valid JPEG")
    if len(data) > max_payload_bytes:
        raise ValueError(
            f"Vision frame payload ({len(data)} bytes) exceeds max ({max_payload_bytes} bytes)"
        )
    if not data.startswith(b"\xff\xd8\xff"):
        raise ValueError("Vision frame payload missing JPEG SOI header")
    if verify_decode:
        with Image.open(io.BytesIO(data)) as img:
            if (img.format or "").upper() != "JPEG":
                raise ValueError(f"Unsupported image format: {img.format!r}")
            w, h = img.size
            if w <= 0 or h <= 0 or w > 4096 or h > 4096:
                raise ValueError(f"Vision frame dimensions out of range: {w}x{h}")
            img.verify()
    return data


def encode_rgb_jpeg(
    image: Image.Image,
    *,
    max_dimension_px: int = 1024,
    jpeg_quality: int = 75,
) -> tuple[int, int, bytes]:
    """Scale longest image dimension <= max_dimension_px and encode optimized JPEG bytes."""
    rgb = image.convert("RGB")
    orig_w, orig_h = rgb.size
    longest = max(orig_w, orig_h)
    if longest > max_dimension_px:
        scale = float(max_dimension_px) / float(longest)
        new_w = max(1, int(round(orig_w * scale)))
        new_h = max(1, int(round(orig_h * scale)))
        rgb = rgb.resize((new_w, new_h), Image.Resampling.LANCZOS)

    quality = max(40, min(90, int(jpeg_quality)))
    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=quality, subsampling=1, optimize=True)
    return rgb.width, rgb.height, buf.getvalue()


def _rects_intersect(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    return a[0] < b[2] and a[2] > b[0] and a[1] < b[3] and a[3] > b[1]


def default_foreground_window_bbox() -> tuple[
    str | None, str | None, tuple[int, int, int, int] | None
]:
    """Read active foreground window process name, title, and pixel bounding box."""
    if sys.platform == "win32":
        try:
            import win32gui
            import win32process

            hwnd = int(win32gui.GetForegroundWindow())
            if not hwnd or not win32gui.IsWindowVisible(hwnd) or win32gui.IsIconic(hwnd):
                return None, None, None
            title = str(win32gui.GetWindowText(hwnd) or "").strip()
            rect = win32gui.GetWindowRect(hwnd)
            bbox = (int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3]))
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            proc_name: str | None = None
            if pid > 0:
                try:
                    proc_name = str(psutil.Process(pid).name())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = None
            if not proc_name or not title:
                return proc_name, title or None, None
            return proc_name, title, bbox
        except Exception:
            return None, None, None
    return None, None, None


def default_foreground_window_hwnd() -> int | None:
    """Read active foreground window handle (HWND) on Windows, or None on other platforms."""
    if sys.platform != "win32":
        return None
    try:
        import win32gui

        hwnd = int(win32gui.GetForegroundWindow())
        return hwnd if hwnd else None
    except Exception:
        return None


def default_overlapping_private_window(
    target_bbox: tuple[int, int, int, int], privacy_filter: PrivacyFilter
) -> str | None:
    """Walk Windows z-order upward to pause live vision before occluding private popups appear."""
    if sys.platform != "win32":
        return None
    try:
        import win32con
        import win32gui
        import win32process

        cur_hwnd = int(win32gui.GetForegroundWindow())
        if not cur_hwnd:
            return "Foreground window handle unavailable; fail-closed privacy pause"
        seen = 0
        steps = 0
        while cur_hwnd and seen < 64 and steps < 256:
            cur_hwnd = int(win32gui.GetWindow(cur_hwnd, win32con.GW_HWNDPREV))
            steps += 1
            if not cur_hwnd:
                break
            if not win32gui.IsWindowVisible(cur_hwnd):
                continue
            seen += 1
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
                return f"Occluding sensitive window '{title or proc_name}' overlaps view"
        if cur_hwnd:
            return (
                "Top-level window enumeration reached 64-window safety limit without completing; "
                "fail-closed privacy pause"
            )
    except Exception as exc:
        return (
            f"Overlapping window inspection failed ({type(exc).__name__}); "
            "fail-closed privacy pause"
        )
    return None


def default_mss_grab(bbox: tuple[int, int, int, int]) -> Image.Image:
    """Capture desktop rectangle into an RGB PIL Image using mss."""
    left, top, right, bottom = bbox
    width = max(1, right - left)
    height = max(1, bottom - top)
    region = {"left": left, "top": top, "width": width, "height": height}
    with mss.mss() as sct:
        shot = sct.grab(region)
        return Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")


class DesktopScreenGrabber:
    """Fail-closed active-window JPEG frame grabber for continuous Live Vision."""

    def __init__(
        self,
        *,
        foreground_provider: ForegroundWindowProvider | None = None,
        grab_region: GrabRegionFn | None = None,
        overlap_checker: OverlapPrivacyChecker | None = None,
        foreground_hwnd_provider: ForegroundHwndProvider | None = None,
    ) -> None:
        self._foreground_provider = foreground_provider or default_foreground_window_bbox
        self._grab_region = grab_region or default_mss_grab
        self._overlap_checker = overlap_checker or (
            (lambda b, pf: default_overlapping_private_window(b, pf))
            if self._foreground_provider is default_foreground_window_bbox
            else (lambda _bbox, _pf: None)
        )
        self._foreground_hwnd_provider = foreground_hwnd_provider or (
            default_foreground_window_hwnd
            if self._foreground_provider is default_foreground_window_bbox
            else (lambda: None)
        )

    def _read_foreground_state(
        self,
    ) -> tuple[str | None, str | None, tuple[int, int, int, int] | None, int | None]:
        proc_name, window_title, bbox = self._foreground_provider()
        hwnd = self._foreground_hwnd_provider()
        return proc_name, window_title, bbox, hwnd

    async def capture_frame(
        self,
        privacy_filter: PrivacyFilter,
        *,
        max_dimension_px: int = 1024,
        jpeg_quality: int = 75,
        max_payload_bytes: int = 524_288,
    ) -> VisionCaptureResult:
        """Verify PrivacyFilter before & after grabbing pixels; return scaled JPEG bytes."""
        proc_name, window_title, bbox, pre_hwnd = await asyncio.to_thread(
            self._read_foreground_state
        )
        decision = privacy_filter.check_window(proc_name, window_title)
        if not decision.allowed:
            return VisionCaptureResult(
                allowed=False,
                window_title=window_title or "",
                process_name=proc_name or "",
                blocked_reason=decision.reason,
                matched_rule=decision.matched_rule,
            )

        if (
            bbox is None
            or bbox[2] <= bbox[0]
            or bbox[3] <= bbox[1]
            or bbox[0] <= -30000
            or bbox[1] <= -30000
        ):
            return VisionCaptureResult(
                allowed=False,
                window_title=window_title or "",
                process_name=proc_name or "",
                blocked_reason="Active window minimized or off-screen; fail-closed privacy pause",
                matched_rule="fail_closed_unavailable_bbox",
            )

        overlap_reason = await asyncio.to_thread(self._overlap_checker, bbox, privacy_filter)
        if overlap_reason is not None:
            return VisionCaptureResult(
                allowed=False,
                window_title=window_title or "",
                process_name=proc_name or "",
                blocked_reason=overlap_reason,
                matched_rule="occluding_sensitive_window",
            )

        try:
            image = await asyncio.to_thread(self._grab_region, bbox)
        except Exception as exc:  # noqa: BLE001
            return VisionCaptureResult(
                allowed=False,
                window_title=window_title or "",
                process_name=proc_name or "",
                blocked_reason="Screen capture unavailable on desktop session",
                error=f"{type(exc).__name__}: {exc}",
            )

        # Post-capture TOCTOU verification: discard pixels if focus/bounds/overlap shifted.
        post_proc, post_title, post_bbox, post_hwnd = await asyncio.to_thread(
            self._read_foreground_state
        )
        post_decision = privacy_filter.check_window(post_proc, post_title)
        if not post_decision.allowed:
            return VisionCaptureResult(
                allowed=False,
                window_title=post_title or window_title or "",
                process_name=post_proc or proc_name or "",
                blocked_reason=post_decision.reason,
                matched_rule=post_decision.matched_rule,
            )
        if pre_hwnd is not None and post_hwnd != pre_hwnd:
            return VisionCaptureResult(
                allowed=False,
                window_title=post_title or window_title or "",
                process_name=post_proc or proc_name or "",
                blocked_reason=(
                    "Foreground window handle changed during capture; fail-closed privacy pause"
                ),
                matched_rule="toctou_foreground_hwnd_changed",
            )
        if post_bbox != bbox:
            return VisionCaptureResult(
                allowed=False,
                window_title=post_title or window_title or "",
                process_name=post_proc or proc_name or "",
                blocked_reason=(
                    "Foreground window bounds changed during capture; fail-closed privacy pause"
                ),
                matched_rule="toctou_foreground_bbox_changed",
            )
        if (post_proc or "").strip().lower() != (proc_name or "").strip().lower():
            return VisionCaptureResult(
                allowed=False,
                window_title=post_title or window_title or "",
                process_name=post_proc or proc_name or "",
                blocked_reason=(
                    "Foreground process switched during capture; fail-closed privacy pause"
                ),
                matched_rule="toctou_foreground_process_changed",
            )
        post_overlap = await asyncio.to_thread(self._overlap_checker, post_bbox, privacy_filter)
        if post_overlap is not None:
            return VisionCaptureResult(
                allowed=False,
                window_title=post_title or window_title or "",
                process_name=post_proc or proc_name or "",
                blocked_reason=post_overlap,
                matched_rule="occluding_sensitive_window",
            )

        width, height, jpeg_bytes = await asyncio.to_thread(
            encode_rgb_jpeg,
            image,
            max_dimension_px=max_dimension_px,
            jpeg_quality=jpeg_quality,
        )
        validate_jpeg_payload(jpeg_bytes, max_payload_bytes=max_payload_bytes, verify_decode=False)
        return VisionCaptureResult(
            allowed=True,
            jpeg_bytes=jpeg_bytes,
            width=width,
            height=height,
            window_title=window_title or "",
            process_name=proc_name or "",
        )
