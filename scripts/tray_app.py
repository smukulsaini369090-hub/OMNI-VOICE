"""Native Windows System Tray controller for OMNI-VOICE Core Hub."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import io
import ipaddress
import logging
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import time
import tomllib
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal, TextIO
from urllib.parse import urlparse

import httpx
import pystray
import structlog
from dotenv import load_dotenv
from PIL import Image, ImageDraw

_LOGGER = structlog.get_logger(__name__)
_GUI_LOG_HANDLER: logging.FileHandler | None = None
_GUI_FALLBACK_STREAM: TextIO | None = None

DEFAULT_GITHUB_RELEASE_API = (
    "https://api.github.com/repos/smukulsaini369090-hub/OMNI-VOICE/releases/latest"
)
DEFAULT_GITHUB_RELEASES_PAGE = (
    "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases"
)
ALLOWED_UPDATE_HOSTS: frozenset[str] = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)


def resolve_local_tray_version(pyproject_path: Path | None = None) -> str:
    """Resolve current OMNI-VOICE Hub version from pyproject.toml without external imports."""
    target = pyproject_path or (Path(__file__).resolve().parents[1] / "pyproject.toml")
    if target.is_file():
        with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
            parsed = tomllib.loads(target.read_text(encoding="utf-8"))
            project_tbl = parsed.get("project")
            if isinstance(project_tbl, dict):
                ver = project_tbl.get("version")
                if isinstance(ver, str) and ver.strip():
                    return ver.strip().lstrip("vV")
    return "2.12.0"


def parse_semver_tuple(raw: str) -> tuple[int, int, int]:
    """Parse 'v2.7.0' or '2.7.0-rc1' into comparable (major, minor, patch) ints."""
    cleaned = raw.strip().lstrip("vV").split("-", 1)[0]
    parts: list[int] = []
    for seg in cleaned.split(".")[:3]:
        digits = "".join(ch for ch in seg if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def is_allowed_github_update_url(url: str) -> bool:
    """Validate that an update API or asset URL strictly targets trusted GitHub HTTPS hosts."""
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    return host in ALLOWED_UPDATE_HOSTS


@dataclass(frozen=True, slots=True)
class HubUpdateCheckResult:
    """Outcome of checking GitHub Releases for a newer OMNI-VOICE Hub build."""

    status: Literal["up_to_date", "update_available", "error"]
    installed_version: str
    latest_version: str
    tag_name: str
    release_url: str
    asset_name: str | None = None
    asset_download_url: str | None = None
    message: str = ""


def parse_github_release_update(
    payload: dict[str, Any],
    *,
    installed_version: str,
) -> HubUpdateCheckResult:
    """Evaluate a GitHub Releases API JSON object against installed_version."""
    tag_name = str(payload.get("tag_name") or "").strip()
    latest_ver = tag_name.lstrip("vV") or installed_version.lstrip("vV")
    html_raw = str(payload.get("html_url") or "").strip()
    release_url = (
        html_raw if is_allowed_github_update_url(html_raw) else DEFAULT_GITHUB_RELEASES_PAGE
    )
    exe_name: str | None = None
    exe_url: str | None = None
    zip_name: str | None = None
    zip_url: str | None = None
    raw_assets = payload.get("assets")
    if isinstance(raw_assets, list):
        for item in raw_assets:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            dl_url = str(item.get("browser_download_url") or "").strip()
            low = name.lower()
            if (
                not name
                or low.endswith(".apk")
                or "sha256" in low
                or not is_allowed_github_update_url(dl_url)
            ):
                continue
            if low.endswith(".exe") and ("windows" in low or "setup" in low or "omni-voice" in low):
                if exe_name is None:
                    exe_name = name
                    exe_url = dl_url
            elif ("windows" in low or low.endswith(".zip")) and zip_name is None:
                zip_name = name
                zip_url = dl_url
    asset_name = exe_name if exe_name is not None else zip_name
    asset_url = exe_url if exe_url is not None else zip_url

    if tag_name and parse_semver_tuple(latest_ver) > parse_semver_tuple(installed_version):
        return HubUpdateCheckResult(
            status="update_available",
            installed_version=installed_version,
            latest_version=latest_ver,
            tag_name=tag_name,
            release_url=release_url,
            asset_name=asset_name,
            asset_download_url=asset_url,
            message=f"OMNI-VOICE {tag_name} is available (installed v{installed_version}).",
        )
    return HubUpdateCheckResult(
        status="up_to_date",
        installed_version=installed_version,
        latest_version=latest_ver,
        tag_name=tag_name or f"v{installed_version}",
        release_url=release_url,
        asset_name=asset_name,
        asset_download_url=asset_url,
        message=f"You are on the latest OMNI-VOICE Hub build (v{installed_version}).",
    )


def check_for_hub_updates(
    installed_version: str | None = None,
    *,
    http_client: httpx.Client | None = None,
    api_url: str = DEFAULT_GITHUB_RELEASE_API,
) -> HubUpdateCheckResult:
    """Safely query GitHub Releases over HTTPS to check for a newer Hub release."""
    current = (installed_version or resolve_local_tray_version()).strip().lstrip("vV")
    if not is_allowed_github_update_url(api_url):
        return HubUpdateCheckResult(
            status="error",
            installed_version=current,
            latest_version=current,
            tag_name=f"v{current}",
            release_url=DEFAULT_GITHUB_RELEASES_PAGE,
            message="Blocked untrusted GitHub update host.",
        )

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=6.0, verify=True, follow_redirects=False)
    try:
        resp = client.get(
            api_url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"OMNI-VOICE-Tray/{current}",
            },
        )
        if resp.status_code == 404:
            return HubUpdateCheckResult(
                status="up_to_date",
                installed_version=current,
                latest_version=current,
                tag_name=f"v{current}",
                release_url=DEFAULT_GITHUB_RELEASES_PAGE,
                message=f"No newer GitHub Release published beyond v{current}.",
            )
        if resp.status_code != 200:
            return HubUpdateCheckResult(
                status="error",
                installed_version=current,
                latest_version=current,
                tag_name=f"v{current}",
                release_url=DEFAULT_GITHUB_RELEASES_PAGE,
                message=f"GitHub update check returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        if not isinstance(data, dict):
            return HubUpdateCheckResult(
                status="error",
                installed_version=current,
                latest_version=current,
                tag_name=f"v{current}",
                release_url=DEFAULT_GITHUB_RELEASES_PAGE,
                message="Unexpected GitHub Release JSON response.",
            )
        return parse_github_release_update(data, installed_version=current)
    except Exception as exc:  # noqa: BLE001
        return HubUpdateCheckResult(
            status="error",
            installed_version=current,
            latest_version=current,
            tag_name=f"v{current}",
            release_url=DEFAULT_GITHUB_RELEASES_PAGE,
            message=f"Could not reach GitHub Releases ({type(exc).__name__}).",
        )
    finally:
        if owns_client:
            with contextlib.suppress(Exception):
                client.close()


def _ensure_gui_safe_streams(repo_root: Path | None = None) -> Path | None:
    """Bind non-None stdout/stderr and structlog targets for windowless pythonw.exe runs."""
    global _GUI_LOG_HANDLER, _GUI_FALLBACK_STREAM
    log_path: Path | None = None
    needs_stream = sys.stdout is None or sys.stderr is None
    if not needs_stream and repo_root is None:
        return None

    stream: TextIO | None = None
    if repo_root is not None:
        log_dir = repo_root / "logs"
        with contextlib.suppress(OSError):
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / "tray_launcher.log"
            handler = logging.FileHandler(log_path, mode="a", encoding="utf-8")
            if _GUI_LOG_HANDLER is not None:
                with contextlib.suppress(Exception):
                    _GUI_LOG_HANDLER.close()
            _GUI_LOG_HANDLER = handler
            stream = handler.stream

    if stream is None and needs_stream:
        if _GUI_FALLBACK_STREAM is None:
            _GUI_FALLBACK_STREAM = io.StringIO()
        stream = _GUI_FALLBACK_STREAM

    if stream is not None:
        if sys.stdout is None:
            sys.stdout = stream
        if sys.stderr is None:
            sys.stderr = stream

    target_stream: TextIO | None = (
        sys.stderr if sys.stderr is not None else (sys.stdout if sys.stdout is not None else stream)
    )
    if target_stream is not None and (needs_stream or repo_root is not None):
        logging.basicConfig(
            format="%(message)s",
            stream=target_stream,
            level=logging.INFO,
            force=True,
        )
        structlog.configure(
            processors=[
                structlog.processors.add_log_level,
                structlog.processors.TimeStamper(fmt="iso", utc=True),
                structlog.processors.JSONRenderer(),
            ],
            logger_factory=structlog.PrintLoggerFactory(file=target_stream),
            cache_logger_on_first_use=False,
        )
    return log_path


if sys.stdout is None or sys.stderr is None:
    _ensure_gui_safe_streams(None)


class TrayVisualState(StrEnum):
    """High-contrast indicator states for the OMNI-VOICE Windows system tray icon."""

    IDLE = "IDLE"
    LISTENING = "LISTENING"
    SPEAKING = "SPEAKING"
    MUTED = "MUTED"
    OFFLINE = "OFFLINE"
    DISCONNECTED = "DISCONNECTED"


@dataclass(frozen=True, slots=True)
class WatchdogDecision:
    """Decision returned by HubWatchdogPolicy after a child Core Hub exit."""

    should_restart: bool
    delay_s: float
    reason: str
    crash_count_in_window: int


class HubWatchdogPolicy:
    """Bounded exponential-backoff crash supervisor with healthy-uptime reset and safety halt."""

    def __init__(
        self,
        *,
        backoff_schedule_s: tuple[float, ...] = (2.0, 5.0, 10.0, 30.0),
        healthy_uptime_reset_s: float = 60.0,
        max_crashes_in_window: int = 5,
        crash_window_s: float = 120.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._schedule = backoff_schedule_s or (2.0, 5.0, 10.0, 30.0)
        self._healthy_uptime_reset_s = max(1.0, float(healthy_uptime_reset_s))
        self._max_crashes = max(1, int(max_crashes_in_window))
        self._crash_window_s = max(1.0, float(crash_window_s))
        self._clock = clock
        self._step_index = 0
        self._recent_crashes: list[float] = []
        self._halted = False

    @property
    def halted(self) -> bool:
        """Return True if rapid crash loop triggered a safety halt."""
        return self._halted

    def reset(self) -> None:
        """Reset backoff progression and safety-halt state cleanly."""
        self._step_index = 0
        self._recent_crashes.clear()
        self._halted = False

    def record_exit(self, returncode: int | None, uptime_s: float) -> WatchdogDecision:
        """Classify a Hub process exit and determine restart eligibility & backoff delay."""
        if returncode == 0:
            self._step_index = 0
            return WatchdogDecision(
                should_restart=False,
                delay_s=0.0,
                reason="clean_exit",
                crash_count_in_window=len(self._recent_crashes),
            )

        now = self._clock()
        cutoff = now - self._crash_window_s
        self._recent_crashes = [ts for ts in self._recent_crashes if ts >= cutoff]
        self._recent_crashes.append(now)

        if uptime_s >= self._healthy_uptime_reset_s:
            self._step_index = 0

        if len(self._recent_crashes) >= self._max_crashes:
            self._halted = True
            return WatchdogDecision(
                should_restart=False,
                delay_s=0.0,
                reason="safety_halt",
                crash_count_in_window=len(self._recent_crashes),
            )

        delay = self._schedule[min(self._step_index, len(self._schedule) - 1)]
        if self._step_index < len(self._schedule) - 1:
            self._step_index += 1
        return WatchdogDecision(
            should_restart=True,
            delay_s=delay,
            reason="crash_restart",
            crash_count_in_window=len(self._recent_crashes),
        )
    MUTED = "MUTED"
    OFFLINE = "OFFLINE"


_STATE_COLORS: dict[TrayVisualState, tuple[int, int, int, int]] = {
    TrayVisualState.IDLE: (56, 189, 248, 255),
    TrayVisualState.LISTENING: (52, 211, 153, 255),
    TrayVisualState.SPEAKING: (125, 211, 252, 255),
    TrayVisualState.MUTED: (251, 191, 36, 255),
    TrayVisualState.OFFLINE: (248, 113, 113, 255),
}


@dataclass(frozen=True, slots=True)
class TraySnapshot:
    """Normalized Core Hub telemetry reflected by the Windows tray menu and icon."""

    visual_state: TrayVisualState
    tooltip: str
    muted: bool
    paused: bool
    local_only: bool
    audio_profile: str
    active_model: str
    hub_reachable: bool
    vision_mode: str = "off"
    vision_privacy_paused: bool = False


def determine_tray_visual_state(health: dict[str, Any] | None) -> TraySnapshot:
    """Map /health JSON telemetry to deterministic TrayVisualState and tooltip."""
    if not health or health.get("status") != "ok":
        return TraySnapshot(
            visual_state=TrayVisualState.OFFLINE,
            tooltip="OMNI-VOICE: Core Hub offline",
            muted=False,
            paused=True,
            local_only=False,
            audio_profile="laptop_echo_safe",
            active_model="-",
            hub_reachable=False,
        )

    muted = bool(health.get("muted", False))
    paused = bool(health.get("paused", False))
    circuit_open = str(health.get("circuitState", "CLOSED")) == "OPEN"
    fsm_state = str(health.get("fsmState", "IDLE_WAKEWORD"))
    active_model = str(health.get("activeModel") or health.get("primaryModel") or "-")
    audio_profile = str(health.get("audioProfile") or "laptop_echo_safe")

    if circuit_open:
        state = TrayVisualState.OFFLINE
    elif muted:
        state = TrayVisualState.MUTED
    elif fsm_state == "MODEL_SPEAKING":
        state = TrayVisualState.SPEAKING
    elif paused or fsm_state == "IDLE_WAKEWORD":
        state = TrayVisualState.IDLE
    else:
        state = TrayVisualState.LISTENING

    mode_tag = "Offline/Ollama" if circuit_open else active_model
    vision_mode = str(health.get("visionMode") or "off")
    vision_priv_paused = bool(health.get("visionPrivacyPaused", False))
    vision_tag = (
        " [Privacy Paused]"
        if vision_mode != "off" and vision_priv_paused
        else (" [Vision Live]" if vision_mode != "off" else "")
    )
    tooltip = f"OMNI-VOICE [{state.value}]{vision_tag} ({mode_tag})"
    return TraySnapshot(
        visual_state=state,
        tooltip=tooltip[:120],
        muted=muted,
        paused=paused,
        local_only=circuit_open,
        audio_profile=audio_profile,
        active_model=active_model,
        hub_reachable=True,
        vision_mode=vision_mode,
        vision_privacy_paused=vision_priv_paused,
    )


def render_tray_icon(state: TrayVisualState, *, size: int = 64) -> Image.Image:
    """Render a clean geometric waveform tray icon color-coded by visual state."""
    dim = max(16, size)
    img = Image.new("RGBA", (dim, dim), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    margin = max(2, dim // 16)
    draw.rounded_rectangle(
        [margin, margin, dim - margin, dim - margin],
        radius=max(4, dim // 5),
        fill=(20, 23, 28, 255),
        outline=(62, 68, 78, 255),
        width=max(1, dim // 32),
    )

    color = _STATE_COLORS.get(state, _STATE_COLORS[TrayVisualState.IDLE])
    bar_w = max(2, dim // 11)
    cx = dim // 2
    cy = dim // 2
    offsets_heights = [
        (-dim * 0.24, dim * 0.28),
        (-dim * 0.08, dim * 0.52),
        (dim * 0.08, dim * 0.40),
        (dim * 0.24, dim * 0.22),
    ]
    for dx, bh in offsets_heights:
        x0 = int(cx + dx - bar_w / 2)
        y0 = int(cy - bh / 2)
        x1 = int(cx + dx + bar_w / 2)
        y1 = int(cy + bh / 2)
        draw.rounded_rectangle([x0, y0, x1, y1], radius=max(1, bar_w // 2), fill=color)

    if state == TrayVisualState.MUTED:
        pad = max(4, dim // 5)
        draw.line(
            [(pad, dim - pad), (dim - pad, pad)],
            fill=(248, 113, 113, 255),
            width=max(2, dim // 14),
        )

    return img


def export_tray_icon_ico(
    output_path: Path,
    *,
    state: TrayVisualState = TrayVisualState.LISTENING,
) -> Path:
    """Export a multi-resolution Windows .ico asset rendered from the tray waveform icon."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    img = render_tray_icon(state, size=256)
    img.save(
        str(output_path),
        format="ICO",
        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)],
    )
    return output_path


class TrayHubClient:
    """Synchronous httpx wrapper communicating with the local Core Hub from tray threads."""

    def __init__(
        self,
        *,
        hub_url: str,
        bearer_token: str,
        ca_cert_path: Path | None = None,
        timeout_s: float = 4.0,
    ) -> None:
        self._hub_url = hub_url.rstrip("/")
        self._bearer_token = bearer_token
        resolved_ca = ca_cert_path
        if resolved_ca is None:
            env_ca = os.environ.get("OMNI_CA_CERT_PATH", "").strip()
            if env_ca:
                resolved_ca = Path(env_ca)
        if resolved_ca is not None:
            if not resolved_ca.is_file():
                raise FileNotFoundError(f"Configured CA certificate not found: {resolved_ca}")
            verify_arg: bool | ssl.SSLContext = ssl.create_default_context(
                cafile=str(resolved_ca)
            )
            self._verify_arg: bool | str = str(resolved_ca)
        else:
            verify_arg = True
            self._verify_arg = True
        self._client = httpx.Client(timeout=timeout_s, verify=verify_arg)

    def fetch_health(self) -> dict[str, Any] | None:
        """Fetch /health JSON or return None if Hub is unreachable."""
        headers = {"Authorization": f"Bearer {self._bearer_token}"} if self._bearer_token else {}
        try:
            resp = self._client.get(f"{self._hub_url}/health", headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                return data if isinstance(data, dict) else None
        except Exception:
            return None
        return None

    def send_control(self, action: str, *, value: Any = None) -> bool:
        """Dispatch POST /admin/control with Bearer auth cleanly."""
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        payload: dict[str, Any] = {"action": action}
        if value is not None:
            payload["value"] = value
        try:
            resp = self._client.post(
                f"{self._hub_url}/admin/control",
                json=payload,
                headers=headers,
            )
            return resp.status_code == 200
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("tray.control_failed", action=action, error=str(exc))
            return False

    def request_shutdown(self) -> bool:
        """Dispatch POST /admin/shutdown cleanly."""
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        try:
            resp = self._client.post(f"{self._hub_url}/admin/shutdown", headers=headers)
            return resp.status_code == 200
        except Exception:
            return False

    def enable_pairing(self) -> bool:
        """Open the 5-minute Android pairing window via POST /admin/pairing/enable."""
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        try:
            resp = self._client.post(f"{self._hub_url}/admin/pairing/enable", headers=headers)
            return resp.status_code == 200
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("tray.pairing_enable_failed", error=str(exc))
            return False

    def get_updater_status(self) -> dict[str, Any] | None:
        """Fetch GET /api/updater/status from loopback Hub when running."""
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        try:
            resp = self._client.get(f"{self._hub_url}/api/updater/status", headers=headers)
            if resp.status_code == 200:
                payload = resp.json()
                return payload if isinstance(payload, dict) else None
            return None
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("tray.updater_status_failed", error=str(exc))
            return None

    def trigger_updater_install(self) -> bool:
        """Start verified in-app update via POST /api/updater/install."""
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        try:
            resp = self._client.post(f"{self._hub_url}/api/updater/install", headers=headers)
            return resp.status_code in {200, 202}
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("tray.updater_install_failed", error=str(exc))
            return False

    def close(self) -> None:
        """Close underlying HTTP connection pool."""
        with contextlib.suppress(Exception):
            self._client.close()


class OmniTrayApplication:
    """Coordinates pystray UI, background health polling, and optional Hub child lifecycle."""

    def __init__(
        self,
        *,
        hub_url: str,
        client: TrayHubClient,
        child_process: subprocess.Popen[bytes] | None = None,
        poll_interval_s: float = 2.0,
        watchdog_enabled: bool = False,
        hub_launcher: Callable[[], subprocess.Popen[bytes]] | None = None,
        watchdog_policy: HubWatchdogPolicy | None = None,
        ca_cert_path: Path | None = None,
        hud_enabled: bool = False,
        hud_launcher: Callable[[], subprocess.Popen[bytes]] | None = None,
        installed_version: str | None = None,
        update_checker: Callable[[str], HubUpdateCheckResult] | None = None,
        update_installer: Callable[[], bool] | None = None,
    ) -> None:
        self._hub_url = hub_url.rstrip("/")
        self._client = client
        self._child_process = child_process
        self._child_started_at = time.monotonic()
        self._poll_interval_s = max(0.5, poll_interval_s)
        self._watchdog_enabled = watchdog_enabled
        self._hub_launcher = hub_launcher
        self._watchdog = watchdog_policy or HubWatchdogPolicy()
        self._ca_cert_path = ca_cert_path
        self._hud_enabled = hud_enabled
        self._hud_launcher = hud_launcher
        self._hud_process: subprocess.Popen[bytes] | None = None
        self._installed_version = (
            installed_version or resolve_local_tray_version()
        ).strip().lstrip("vV")
        self._update_checker: Callable[[str], HubUpdateCheckResult] = (
            update_checker or (lambda ver: check_for_hub_updates(ver))
        )
        self._update_installer: Callable[[], bool] | None = update_installer
        self._update_result: HubUpdateCheckResult | None = None
        self._update_checking: bool = False
        self._notified_update_version: str = ""
        self._update_sync_counter: int = 0
        self._update_lock = threading.Lock()
        self._status_override: str | None = None
        self._stop_event = threading.Event()
        self._snapshot = determine_tray_visual_state(None)
        self._icon: Any = None
        self._poll_thread: threading.Thread | None = None

    def _next_audio_profile(self) -> str:
        return (
            "headphones_full_duplex"
            if self._snapshot.audio_profile == "laptop_echo_safe"
            else "laptop_echo_safe"
        )

    def open_console(self) -> None:
        """Open the Operator Console in the default desktop web browser."""
        webbrowser.open(f"{self._hub_url}/")

    def open_setup_guide(self) -> None:
        """Open the Operator Console with the live Guided Tour deep-linked."""
        webbrowser.open(f"{self._hub_url}/?tour=1")

    def open_web_hud(self) -> None:
        """Open the browser Dynamic-Island HUD view cleanly."""
        webbrowser.open(f"{self._hub_url}/hud")

    def is_hud_running(self) -> bool:
        """Return True if the managed native Floating HUD process is currently alive."""
        return self._hud_process is not None and self._hud_process.poll() is None

    def start_hud(self) -> bool:
        """Launch the Windows Floating Voice HUD overlay if not already active."""
        if self._hud_launcher is None:
            return False
        if self.is_hud_running():
            return True
        try:
            self._hud_process = self._hud_launcher()
            return True
        except Exception as exc:
            _LOGGER.warning("tray.hud_start_failed", error=str(exc))
            return False

    def stop_hud(self) -> None:
        """Terminate the managed native Floating HUD process cleanly."""
        proc = self._hud_process
        self._hud_process = None
        if proc is None:
            return
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.terminate()
                proc.wait(timeout=1.5)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()

    def toggle_hud(self) -> None:
        """Toggle visibility of the native Windows Floating Voice HUD overlay."""
        if self.is_hud_running():
            self.stop_hud()
        else:
            self.start_hud()
        if self._icon is not None:
            with contextlib.suppress(Exception):
                self._icon.update_menu()

    def enable_android_pairing(self) -> None:
        """Enable 5-minute Android pairing window and open Console if needed."""
        self._client.enable_pairing()

    def update_menu_label(self) -> str:
        """Format dynamic tray menu text reflecting Hub update check state."""
        with self._update_lock:
            checking = self._update_checking
            result = self._update_result
        if checking:
            return "Checking for Hub Updates..."
        if result is not None and result.status == "update_available":
            if self._update_installer is not None:
                return f"Update Ready: Install {result.tag_name}"
            return f"Update Available: Download {result.tag_name}"
        if result is not None and result.status == "up_to_date":
            return f"Check for Hub Updates (v{self._installed_version} · Latest)"
        return f"Check for Hub Updates (v{self._installed_version})"

    def check_for_hub_updates_now(self, *, notify: bool = True) -> HubUpdateCheckResult:
        """Run GitHub Release update check synchronously and notify tray user cleanly."""
        with self._update_lock:
            self._update_checking = True
        if self._icon is not None:
            with contextlib.suppress(Exception):
                self._icon.update_menu()
        try:
            res = self._update_checker(self._installed_version)
        finally:
            with self._update_lock:
                self._update_checking = False
        with self._update_lock:
            self._update_result = res
        if notify and self._icon is not None:
            notify_fn = getattr(self._icon, "notify", None)
            if callable(notify_fn):
                title = (
                    f"OMNI-VOICE {res.tag_name} Available"
                    if res.status == "update_available"
                    else (
                        "OMNI-VOICE Hub Up to Date"
                        if res.status == "up_to_date"
                        else "OMNI-VOICE Update Check"
                    )
                )
                with contextlib.suppress(Exception):
                    notify_fn(res.message, title)
        if self._icon is not None:
            with contextlib.suppress(Exception):
                self._icon.update_menu()
        return res

    def _sync_hub_updater_status(self) -> None:
        """Mirror Hub's auto-updater status to Tray menu, notify once, and yield on 'applying'."""
        get_status = getattr(self._client, "get_updater_status", None)
        if not callable(get_status):
            return
        payload = get_status()
        if not isinstance(payload, dict):
            return
        state = str(payload.get("state") or "")
        latest_ver = str(payload.get("latestVersion") or "").strip().lstrip("vV")
        tag_name = str(payload.get("tagName") or (f"v{latest_ver}" if latest_ver else "")).strip()
        if state in {"ready_to_restart", "applying"}:
            self._watchdog_enabled = False
            self._status_override = (
                f"OMNI-VOICE: Updating to {tag_name or 'latest'}..."
            )
            _LOGGER.info("tray.stopping_for_app_update", version=latest_ver)
            self._stop_event.set()
            self.stop_hud()
            if self._icon is not None:
                with contextlib.suppress(Exception):
                    self._icon.stop()
            return
        if bool(payload.get("updateAvailable")) and latest_ver:
            release_url = str(payload.get("releaseUrl") or DEFAULT_GITHUB_RELEASES_PAGE)
            notes = payload.get("releaseBullets")
            first_bullet = (
                str(notes[0]).strip()
                if isinstance(notes, list) and len(notes) > 0
                else "Click in Operator Console or Tray menu to update in one click."
            )
            with self._update_lock:
                self._update_result = HubUpdateCheckResult(
                    status="update_available",
                    installed_version=self._installed_version,
                    latest_version=latest_ver,
                    tag_name=tag_name or f"v{latest_ver}",
                    release_url=release_url,
                    message=first_bullet,
                )
            if self._notified_update_version != latest_ver:
                self._notified_update_version = latest_ver
                if self._icon is not None:
                    notify_fn = getattr(self._icon, "notify", None)
                    if callable(notify_fn):
                        with contextlib.suppress(Exception):
                            notify_fn(
                                f"{first_bullet} Click Update in OMNI-VOICE to install.",
                                f"New OMNI-VOICE {tag_name} Ready",
                            )
                    with contextlib.suppress(Exception):
                        self._icon.update_menu()

    def handle_check_for_updates_click(self) -> None:
        """Open discovered GitHub release or start background update check on tray click."""
        with self._update_lock:
            existing = self._update_result
            already_checking = self._update_checking
        if existing is not None and existing.status == "update_available":
            if self._update_installer is not None and self._update_installer():
                if self._icon is not None:
                    notify_fn = getattr(self._icon, "notify", None)
                    if callable(notify_fn):
                        with contextlib.suppress(Exception):
                            notify_fn(
                                f"Installing {existing.tag_name} with SHA-256 verification...",
                                "OMNI-VOICE Updating",
                            )
                return
            target_url = (
                existing.release_url
                if is_allowed_github_update_url(existing.release_url)
                else DEFAULT_GITHUB_RELEASES_PAGE
            )
            webbrowser.open(target_url)
            return
        if already_checking:
            return
        threading.Thread(
            target=self.check_for_hub_updates_now,
            kwargs={"notify": True},
            name="omni-tray-update-check",
            daemon=True,
        ).start()

    def trust_windows_ca(self) -> None:
        """Import local OMNI-VOICE dev CA into CurrentUser Trusted Root when clicked."""
        if (
            sys.platform != "win32"
            or self._ca_cert_path is None
            or not self._ca_cert_path.is_file()
        ):
            return
        certutil_exe = shutil.which("certutil.exe") or shutil.which("certutil")
        if not certutil_exe:
            return
        try:
            _spawn_detached_process(
                [certutil_exe, "-user", "-addstore", "Root", str(self._ca_cert_path)]
            )
        except Exception as exc:
            _LOGGER.warning("tray.certutil_launch_failed", error=str(exc))

    def toggle_listening(self) -> None:
        """Toggle active voice capture on the Hub."""
        self._client.send_control("toggle_listen")

    def toggle_mute(self) -> None:
        """Toggle microphone mute gate on the Hub."""
        self._client.send_control("toggle_mute")

    def toggle_screen_share(self) -> None:
        """Toggle opt-in live desktop screen sharing on the Hub."""
        if self._snapshot.vision_mode == "camera":
            self._client.send_control("set_vision_mode", value="off")
        else:
            self._client.send_control("toggle_screen_share")

    def switch_audio_profile(self) -> None:
        """Toggle Echo-Safe laptop speaker vs Headphones Full-Duplex profile."""
        self._client.send_control("set_audio_profile", value=self._next_audio_profile())

    def switch_cloud_offline(self) -> None:
        """Toggle forced Offline Ollama stack vs Cloud Gemini Live."""
        self._client.send_control("set_local_only", value=not self._snapshot.local_only)

    def _shutdown_child_hub(self) -> None:
        """Request graceful Core Hub shutdown and terminate orphaned child process if needed."""
        self._client.request_shutdown()
        if self._child_process is None:
            return
        if self._child_process.poll() is None:
            with contextlib.suppress(Exception):
                self._child_process.wait(timeout=4.0)
        if self._child_process.poll() is None:
            with contextlib.suppress(Exception):
                self._child_process.terminate()
                self._child_process.wait(timeout=2.0)
        if self._child_process.poll() is None:
            with contextlib.suppress(Exception):
                self._child_process.kill()

    def restart_hub(self) -> None:
        """Manually restart child Core Hub after a safety halt or transient crash."""
        if self._hub_launcher is None:
            return
        self._watchdog.reset()
        self._status_override = "OMNI-VOICE: Restarting Hub..."
        if self._child_process is not None and self._child_process.poll() is None:
            self._shutdown_child_hub()
        try:
            self._child_process = self._hub_launcher()
            self._child_started_at = time.monotonic()
            self._status_override = None
        except Exception as exc:
            _LOGGER.error("tray.manual_hub_restart_failed", error=str(exc))
            self._status_override = "OMNI-VOICE: Hub Restart Failed"

    def clean_shutdown(self) -> None:
        """Trigger graceful Core Hub shutdown and close the tray icon cleanly."""
        self._stop_event.set()
        self.stop_hud()
        self._shutdown_child_hub()
        if self._icon is not None:
            with contextlib.suppress(Exception):
                self._icon.stop()

    def build_menu(self) -> pystray.Menu:
        """Construct dynamic right-click pystray Menu."""
        return pystray.Menu(
            pystray.MenuItem("Open Operator Console", lambda _icon, _item: self.open_console()),
            pystray.MenuItem("Open Setup Guide", lambda _icon, _item: self.open_setup_guide()),
            pystray.MenuItem("Open Web Floating HUD", lambda _icon, _item: self.open_web_hud()),
            pystray.MenuItem(
                lambda _item: (
                    "Hide Floating Voice HUD"
                    if self.is_hud_running()
                    else "Show Floating Voice HUD"
                ),
                lambda _icon, _item: self.toggle_hud(),
                visible=lambda _item: self._hud_launcher is not None,
            ),
            pystray.MenuItem(
                "Enable Android Pairing (5 min)",
                lambda _icon, _item: self.enable_android_pairing(),
            ),
            pystray.MenuItem(
                lambda _item: self.update_menu_label(),
                lambda _icon, _item: self.handle_check_for_updates_click(),
            ),
            pystray.MenuItem(
                "Trust Local CA in Windows",
                lambda _icon, _item: self.trust_windows_ca(),
                visible=lambda _item: (
                    sys.platform == "win32"
                    and self._ca_cert_path is not None
                    and self._ca_cert_path.is_file()
                ),
            ),
            pystray.MenuItem(
                "Restart Core Hub",
                lambda _icon, _item: self.restart_hub(),
                visible=lambda _item: self._watchdog.halted and self._hub_launcher is not None,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda _item: (
                    "Resume Listening" if self._snapshot.paused else "Pause Listening"
                ),
                lambda _icon, _item: self.toggle_listening(),
            ),
            pystray.MenuItem(
                lambda _item: "Unmute Mic" if self._snapshot.muted else "Mute Mic",
                lambda _icon, _item: self.toggle_mute(),
            ),
            pystray.MenuItem(
                lambda _item: (
                    "Stop Live Vision Share"
                    if self._snapshot.vision_mode != "off"
                    else "Start Screen Share (1 FPS)"
                ),
                lambda _icon, _item: self.toggle_screen_share(),
            ),
            pystray.MenuItem(
                lambda _item: (
                    "Profile: Switch to Headphones"
                    if self._snapshot.audio_profile == "laptop_echo_safe"
                    else "Profile: Switch to Echo-Safe Speakers"
                ),
                lambda _icon, _item: self.switch_audio_profile(),
            ),
            pystray.MenuItem(
                lambda _item: (
                    "Mode: Switch to Cloud Gemini"
                    if self._snapshot.local_only
                    else "Mode: Switch to Offline Ollama"
                ),
                lambda _icon, _item: self.switch_cloud_offline(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Clean Shutdown", lambda _icon, _item: self.clean_shutdown()),
        )

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            health = self._client.fetch_health()
            next_snap = determine_tray_visual_state(health)
            changed = next_snap.visual_state != self._snapshot.visual_state
            self._snapshot = next_snap
            tooltip = self._status_override or next_snap.tooltip
            if self._icon is not None:
                with contextlib.suppress(Exception):
                    self._icon.title = tooltip
                    if changed:
                        self._icon.icon = render_tray_icon(next_snap.visual_state)
                    self._icon.update_menu()
            if next_snap.visual_state != TrayVisualState.DISCONNECTED:
                self._update_sync_counter += 1
                if self._update_sync_counter == 1 or (self._update_sync_counter % 3 == 0):
                    self._sync_hub_updater_status()
            if self._child_process is not None and self._child_process.poll() is not None:
                exit_code = self._child_process.returncode
                uptime_s = max(0.0, time.monotonic() - self._child_started_at)
                _LOGGER.info("tray.hub_child_exited", code=exit_code, uptime_s=round(uptime_s, 1))
                if (
                    self._watchdog_enabled
                    and self._hub_launcher is not None
                    and not self._watchdog.halted
                ):
                    decision = self._watchdog.record_exit(exit_code, uptime_s)
                    if decision.should_restart:
                        self._status_override = (
                            f"OMNI-VOICE: Hub restarting in {decision.delay_s:.0f}s..."
                        )
                        _LOGGER.warning(
                            "tray.watchdog_restarting",
                            delay_s=decision.delay_s,
                            crash_count=decision.crash_count_in_window,
                        )
                        if self._icon is not None:
                            with contextlib.suppress(Exception):
                                self._icon.title = self._status_override
                        if self._stop_event.wait(decision.delay_s):
                            break
                        try:
                            self._child_process = self._hub_launcher()
                            self._child_started_at = time.monotonic()
                            self._status_override = None
                            continue
                        except Exception as exc:
                            _LOGGER.error("tray.watchdog_spawn_failed", error=str(exc))
                    elif decision.reason == "safety_halt":
                        self._child_process = None
                        self._status_override = "OMNI-VOICE: Hub Crashed (Safety Halt)"
                        _LOGGER.error(
                            "tray.watchdog_safety_halt",
                            crashes=decision.crash_count_in_window,
                        )
                        if self._icon is not None:
                            with contextlib.suppress(Exception):
                                self._icon.title = self._status_override
                                self._icon.icon = render_tray_icon(TrayVisualState.DISCONNECTED)
                                self._icon.update_menu()
                        self._stop_event.wait(self._poll_interval_s)
                        continue
                self._stop_event.set()
                if self._icon is not None:
                    with contextlib.suppress(Exception):
                        self._icon.stop()
                break
            self._stop_event.wait(self._poll_interval_s)

    def run(self) -> None:
        """Start background health poller and block on native Windows tray message loop."""
        icon = pystray.Icon(
            "omni_voice_tray",
            render_tray_icon(self._snapshot.visual_state),
            self._snapshot.tooltip,
            menu=self.build_menu(),
        )
        self._icon = icon
        if self._hud_enabled and self._hud_launcher is not None:
            self.start_hud()
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()
        try:
            icon.run()
        finally:
            self._stop_event.set()
            self.stop_hud()
            self._shutdown_child_hub()
            self._client.close()


def _acquire_single_instance_lock(port: int = 8765) -> Any:
    """Create a named Windows mutex preventing duplicate tray icons per port."""
    if sys.platform != "win32":
        return None
    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
    if kernel32 is None:
        return None
    handle = kernel32.CreateMutexW(None, False, f"Local\\OMNI_VOICE_TRAY_SINGLETON_{port}")
    last_error = kernel32.GetLastError()
    if last_error == 183:  # ERROR_ALREADY_EXISTS
        if handle:
            kernel32.CloseHandle(handle)
        return False
    return handle


def _resolve_connect_host(bind_host: str) -> str:
    """Resolve wildcard bind addresses to concrete local client loopback destinations."""
    stripped = bind_host.strip().strip("[]")
    if not stripped:
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(stripped)
        if addr.is_unspecified:
            return "::1" if addr.version == 6 else "127.0.0.1"
    except ValueError:
        pass
    return bind_host


def _ensure_workspace_sys_path(repo_root: Path) -> None:
    """Append monorepo workspace directories onto sys.path cleanly for pythonw.exe runs."""
    for rel in (
        "shared-contracts",
        "security-policy",
        "audio-pipeline",
        "core-hub",
        "workers",
        "mcp-adapters/windows",
    ):
        pkg_dir = str(repo_root / rel)
        if pkg_dir not in sys.path:
            sys.path.insert(0, pkg_dir)


def _ensure_launch_tls_certs(repo_root: Path) -> bool:
    """Ensure local dev CA & SAN-matched TLS server cert chain exist before Hub launch."""
    _ensure_workspace_sys_path(repo_root)
    certs_dir = repo_root / "certs"
    try:
        from core_hub.pairing import ensure_pairing_tls_certs

        ensure_pairing_tls_certs(certs_dir)
    except Exception as exc:  # noqa: BLE001
        _LOGGER.warning("tray.ensure_tls_certs_failed", error=str(exc))
    return (certs_dir / "server.crt").is_file() and (certs_dir / "server.key").is_file()


def _resolve_or_generate_launch_token(
    cli_token: str,
    *,
    launch_hub: bool,
    token_store_path: Path | None = None,
) -> str:
    """Resolve configured/persisted bearer token or mint encrypted persistent token."""
    configured = (cli_token or os.environ.get("OMNI_MCP_BEARER_TOKEN", "")).strip()
    if configured:
        return configured
    if launch_hub:
        if token_store_path is not None:
            _ensure_workspace_sys_path(token_store_path.resolve().parents[1])
            try:
                from core_hub.secret_store import load_or_create_persistent_bearer_token

                return load_or_create_persistent_bearer_token(token_store_path)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("tray.persistent_token_fallback", error=str(exc))
        return secrets.token_urlsafe(32)
    return ""


def _clear_conflicting_google_env(env: dict[str, str]) -> None:
    """Drop conflicting GOOGLE_API_KEY / Vertex overrides when GEMINI_API_KEY(S) are configured."""
    if (env.get("GEMINI_API_KEYS") or "").strip() or (env.get("GEMINI_API_KEY") or "").strip():
        env.pop("GOOGLE_API_KEY", None)
        env.pop("GOOGLE_GENAI_USE_VERTEXAI", None)


def _spawn_detached_process(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    log_path: Path | None = None,
) -> subprocess.Popen[bytes]:
    creation_flags = (
        (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
        if sys.platform == "win32"
        else 0
    )
    if log_path is not None:
        with contextlib.suppress(OSError):
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("wb") as log_file:
                return subprocess.Popen(  # noqa: S603
                    cmd,
                    cwd=str(cwd) if cwd is not None else None,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    creationflags=creation_flags,
                )
    return subprocess.Popen(  # noqa: S603
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
    )


def _ensure_ollama_running(ollama_url: str = "http://127.0.0.1:11434") -> None:
    """Best-effort hidden Ollama daemon start when installed and not yet listening."""
    try:
        resp = httpx.get(f"{ollama_url.rstrip('/')}/api/tags", timeout=1.2)
        if resp.status_code == 200:
            return
    except Exception as exc:
        _LOGGER.debug("tray.ollama_probe_missed", error=type(exc).__name__)
    ollama_exe = shutil.which("ollama")
    if not ollama_exe:
        return
    try:
        _spawn_detached_process([ollama_exe, "serve"])
    except Exception as exc:
        _LOGGER.debug("tray.ollama_start_failed", error=type(exc).__name__)


def _wait_and_open_console(
    client: TrayHubClient,
    console_url: str,
    *,
    stop_event: threading.Event,
    browser_opener: Callable[[str], Any] = webbrowser.open,
    timeout_s: float = 45.0,
) -> bool:
    """Wait until /health reports ok and open the Operator Console URL in default browser."""
    deadline = time.monotonic() + max(1.0, timeout_s)
    while not stop_event.is_set() and time.monotonic() < deadline:
        health = client.fetch_health()
        if health and health.get("status") == "ok":
            browser_opener(console_url)
            return True
        stop_event.wait(0.25)
    return False


def build_hud_spawn_spec(
    *,
    repo_root: Path,
    hub_url: str,
    port: int,
    ca_cert_path: Path | None,
    bearer_token: str,
    parent_pid: int,
) -> tuple[list[str], dict[str, str]]:
    """Build detached pythonw command and sanitized env for scripts/floating_hud.py."""
    pyw = repo_root / ".venv" / "Scripts" / "pythonw.exe"
    py = repo_root / ".venv" / "Scripts" / "python.exe"
    exe = pyw if pyw.is_file() else (py if py.is_file() else Path(sys.executable))
    cmd = [
        str(exe),
        str(repo_root / "scripts" / "floating_hud.py"),
        "--hub-url",
        hub_url,
        "--port",
        str(port),
        "--parent-pid",
        str(parent_pid),
    ]
    if ca_cert_path is not None and ca_cert_path.is_file():
        cmd.extend(["--ca-cert", str(ca_cert_path)])
    env = os.environ.copy()
    members = [
        str(repo_root / p)
        for p in (
            "shared-contracts",
            "security-policy",
            "audio-pipeline",
            "core-hub",
            "workers",
            "mcp-adapters/windows",
        )
    ]
    env["PYTHONPATH"] = os.pathsep.join(members)
    if bearer_token:
        env["OMNI_MCP_BEARER_TOKEN"] = bearer_token
    return cmd, env


def _spawn_hidden_hub(
    *,
    repo_root: Path,
    bind_host: str,
    port: int,
    no_audio: bool,
    enable_tls: bool,
    bearer_token: str = "",
) -> subprocess.Popen[bytes]:
    py_exe = repo_root / ".venv" / "Scripts" / "python.exe"
    if not py_exe.is_file():
        py_exe = Path(sys.executable)

    env = os.environ.copy()
    members = [
        str(repo_root / p)
        for p in (
            "shared-contracts",
            "security-policy",
            "audio-pipeline",
            "core-hub",
            "workers",
            "mcp-adapters/windows",
        )
    ]
    env["PYTHONPATH"] = os.pathsep.join(members)
    _clear_conflicting_google_env(env)
    if bearer_token:
        env["OMNI_MCP_BEARER_TOKEN"] = bearer_token
    env["OMNI_AUTO_REGISTER_HOST_SPOKE"] = "true"
    env.setdefault("OMNI_AUTO_CONNECT_LIVE", "true")
    env.setdefault("OMNI_ENABLE_BACKGROUND_TRIAGE", "true")
    env.setdefault("OMNI_LISTENING_MODE", "direct_talk")
    if not no_audio:
        env.setdefault("OMNI_ENABLE_DESKTOP_AUDIO", "true")
        env.setdefault("OMNI_ENABLE_HOTKEYS", "true")
        env.setdefault("OMNI_AUDIO_PROFILE", "laptop_echo_safe")
    else:
        env["OMNI_ENABLE_DESKTOP_AUDIO"] = "false"

    env["OMNI_HUB_PORT"] = str(port)
    cmd = [
        str(py_exe),
        "-m",
        "core_hub.server",
        "core_hub.app:create_app",
        "--factory",
        "--no-proxy-headers",
        "--host",
        bind_host,
        "--port",
        str(port),
    ]
    env_file = repo_root / ".env"
    if env_file.is_file():
        cmd.extend(["--env-file", str(env_file)])
    if enable_tls:
        _ensure_launch_tls_certs(repo_root)
    cert_file = repo_root / "certs" / "server.crt"
    key_file = repo_root / "certs" / "server.key"
    ca_file = repo_root / "certs" / "ca.crt"
    if enable_tls and cert_file.is_file() and key_file.is_file():
        env["OMNI_TLS_ENABLED"] = "true"
        if ca_file.is_file() and not env.get("OMNI_CA_CERT_PATH"):
            env["OMNI_CA_CERT_PATH"] = str(ca_file)
        cmd.extend(["--ssl-certfile", str(cert_file), "--ssl-keyfile", str(key_file)])

    hub_log = repo_root / "logs" / "hub_tray.log"
    return _spawn_detached_process(cmd, cwd=repo_root, env=env, log_path=hub_log)


def main(argv: list[str] | None = None) -> int:
    """Entry point for Windows system tray daemon."""
    parser = argparse.ArgumentParser(description="OMNI-VOICE Windows System Tray Daemon")
    parser.add_argument("--hub-url", default="")
    parser.add_argument("--bearer-token", default="")
    parser.add_argument("--ca-cert", default="")
    parser.add_argument("--launch-hub", action="store_true")
    parser.add_argument("--bind-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-audio", action="store_true")
    parser.add_argument("--enable-tls", action="store_true")
    parser.add_argument("--open-console", action="store_true")
    parser.add_argument("--watchdog", action="store_true")
    parser.add_argument("--no-watchdog", action="store_true")
    parser.add_argument("--no-hud", action="store_true")
    parser.add_argument("--export-icon", default="")
    args = parser.parse_args(argv)

    if args.export_icon:
        export_tray_icon_ico(Path(args.export_icon))
        return 0

    repo_root = Path(__file__).resolve().parents[1]
    _ensure_gui_safe_streams(repo_root)
    _ensure_workspace_sys_path(repo_root)
    env_file = repo_root / ".env"
    if env_file.is_file():
        load_dotenv(env_file, override=False)

    is_loopback = _resolve_connect_host(args.bind_host) == args.bind_host and (
        args.bind_host.strip().lower() in {"127.0.0.1", "localhost", "::1"}
    )
    tls_requested = bool(args.enable_tls or not is_loopback)
    if tls_requested:
        _ensure_launch_tls_certs(repo_root)

    token_store = repo_root / "data" / "pairing_token.bin"
    token = _resolve_or_generate_launch_token(
        args.bearer_token,
        launch_hub=bool(args.launch_hub),
        token_store_path=token_store,
    )
    scheme = "https" if tls_requested else "http"
    connect_host = _resolve_connect_host(args.bind_host)
    hub_url = (args.hub_url or f"{scheme}://{connect_host}:{args.port}").rstrip("/")
    default_ca = repo_root / "certs" / "ca.crt"
    env_ca = os.environ.get("OMNI_CA_CERT_PATH", "").strip()
    ca_path = (
        Path(args.ca_cert)
        if args.ca_cert
        else (Path(env_ca) if env_ca else (default_ca if default_ca.is_file() else None))
    )

    lock = _acquire_single_instance_lock(port=args.port)
    if lock is False:
        _LOGGER.info("tray.already_running", port=args.port)
        if args.open_console:
            webbrowser.open(f"{hub_url}/")
        return 0

    client = TrayHubClient(hub_url=hub_url, bearer_token=token, ca_cert_path=ca_path)
    child: subprocess.Popen[bytes] | None = None
    watchdog_on = bool(args.launch_hub and not args.no_watchdog) or bool(args.watchdog)

    def _spawn_managed_hub() -> subprocess.Popen[bytes]:
        _ensure_ollama_running()
        return _spawn_hidden_hub(
            repo_root=repo_root,
            bind_host=args.bind_host,
            port=args.port,
            no_audio=args.no_audio,
            enable_tls=tls_requested,
            bearer_token=token,
        )

    if args.launch_hub:
        existing_health = client.fetch_health()
        if existing_health and existing_health.get("status") == "ok":
            _LOGGER.info("tray.attached_to_existing_hub", hub_url=hub_url)
        else:
            child = _spawn_managed_hub()
            time.sleep(0.6)
            if child.poll() is not None:
                _LOGGER.error("tray.hub_exited_early", returncode=child.returncode)
                client.close()
                return 1

    def _spawn_floating_hud() -> subprocess.Popen[bytes]:
        hud_cmd, hud_env = build_hud_spawn_spec(
            repo_root=repo_root,
            hub_url=hub_url,
            port=args.port,
            ca_cert_path=ca_path,
            bearer_token=token,
            parent_pid=os.getpid(),
        )
        return _spawn_detached_process(
            hud_cmd,
            cwd=repo_root,
            env=hud_env,
            log_path=repo_root / "logs" / "floating_hud.log",
        )

    hud_script = repo_root / "scripts" / "floating_hud.py"
    can_run_hud = sys.platform == "win32" and hud_script.is_file()
    hud_enabled = can_run_hud and not bool(args.no_hud)

    app = OmniTrayApplication(
        hub_url=hub_url,
        client=client,
        child_process=child,
        watchdog_enabled=watchdog_on,
        hub_launcher=_spawn_managed_hub if args.launch_hub else None,
        update_installer=client.trigger_updater_install,
        ca_cert_path=ca_path,
        hud_enabled=hud_enabled,
        hud_launcher=_spawn_floating_hud if can_run_hud else None,
    )
    if args.open_console:
        threading.Thread(
            target=_wait_and_open_console,
            args=(client, f"{hub_url}/"),
            kwargs={"stop_event": app._stop_event},
            daemon=True,
        ).start()
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
