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
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, TextIO

import httpx
import pystray
import structlog
from dotenv import load_dotenv
from PIL import Image, ImageDraw

_LOGGER = structlog.get_logger(__name__)
_GUI_LOG_HANDLER: logging.FileHandler | None = None
_GUI_FALLBACK_STREAM: TextIO | None = None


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
    tooltip = f"OMNI-VOICE [{state.value}] ({mode_tag})"
    return TraySnapshot(
        visual_state=state,
        tooltip=tooltip[:120],
        muted=muted,
        paused=paused,
        local_only=circuit_open,
        audio_profile=audio_profile,
        active_model=active_model,
        hub_reachable=True,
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
        try:
            resp = self._client.get(f"{self._hub_url}/health")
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

    def enable_android_pairing(self) -> None:
        """Enable 5-minute Android pairing window and open Console if needed."""
        self._client.enable_pairing()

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
        self._shutdown_child_hub()
        if self._icon is not None:
            with contextlib.suppress(Exception):
                self._icon.stop()

    def build_menu(self) -> pystray.Menu:
        """Construct dynamic right-click pystray Menu."""
        return pystray.Menu(
            pystray.MenuItem("Open Operator Console", lambda _icon, _item: self.open_console()),
            pystray.MenuItem(
                "Enable Android Pairing (5 min)",
                lambda _icon, _item: self.enable_android_pairing(),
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
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()
        try:
            icon.run()
        finally:
            self._stop_event.set()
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

    app = OmniTrayApplication(
        hub_url=hub_url,
        client=client,
        child_process=child,
        watchdog_enabled=watchdog_on,
        hub_launcher=_spawn_managed_hub if args.launch_hub else None,
        ca_cert_path=ca_path,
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
