"""Native Windows System Tray controller for OMNI-VOICE Core Hub."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import os
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import httpx
import pystray
import structlog
from dotenv import load_dotenv
from PIL import Image, ImageDraw

_LOGGER = structlog.get_logger(__name__)


class TrayVisualState(StrEnum):
    """High-contrast indicator states for the OMNI-VOICE Windows system tray icon."""

    IDLE = "IDLE"
    LISTENING = "LISTENING"
    SPEAKING = "SPEAKING"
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
        verify: bool | str = str(ca_cert_path) if ca_cert_path and ca_cert_path.is_file() else True
        self._client = httpx.Client(timeout=timeout_s, verify=verify)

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
    ) -> None:
        self._hub_url = hub_url.rstrip("/")
        self._client = client
        self._child_process = child_process
        self._poll_interval_s = max(0.5, poll_interval_s)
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

    def clean_shutdown(self) -> None:
        """Trigger graceful Core Hub shutdown and close the tray icon cleanly."""
        self._stop_event.set()
        self._client.request_shutdown()
        if self._child_process is not None and self._child_process.poll() is None:
            with contextlib.suppress(Exception):
                self._child_process.wait(timeout=4.0)
            if self._child_process.poll() is None:
                with contextlib.suppress(Exception):
                    self._child_process.terminate()
        if self._icon is not None:
            with contextlib.suppress(Exception):
                self._icon.stop()

    def build_menu(self) -> pystray.Menu:
        """Construct dynamic right-click pystray Menu."""
        return pystray.Menu(
            pystray.MenuItem("Open Operator Console", lambda _icon, _item: self.open_console()),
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
            if self._icon is not None:
                with contextlib.suppress(Exception):
                    self._icon.title = next_snap.tooltip
                    if changed:
                        self._icon.icon = render_tray_icon(next_snap.visual_state)
                    self._icon.update_menu()
            if self._child_process is not None and self._child_process.poll() is not None:
                _LOGGER.info("tray.hub_child_exited", code=self._child_process.returncode)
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
            self._client.close()


def _acquire_single_instance_lock() -> Any:
    """Create a named Windows mutex preventing duplicate tray icons across launches."""
    if sys.platform != "win32":
        return None
    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
    if kernel32 is None:
        return None
    handle = kernel32.CreateMutexW(None, False, "Local\\OMNI_VOICE_TRAY_SINGLETON")
    last_error = kernel32.GetLastError()
    if last_error == 183:  # ERROR_ALREADY_EXISTS
        if handle:
            kernel32.CloseHandle(handle)
        return False
    return handle


def _spawn_hidden_hub(
    *,
    repo_root: Path,
    bind_host: str,
    port: int,
    no_audio: bool,
    enable_tls: bool,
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
    env["OMNI_AUTO_REGISTER_HOST_SPOKE"] = "true"
    if not no_audio:
        env.setdefault("OMNI_ENABLE_DESKTOP_AUDIO", "true")
        env.setdefault("OMNI_AUTO_CONNECT_LIVE", "true")
        env.setdefault("OMNI_ENABLE_BACKGROUND_TRIAGE", "true")
        env.setdefault("OMNI_ENABLE_HOTKEYS", "true")
        env.setdefault("OMNI_LISTENING_MODE", "direct_talk")
        env.setdefault("OMNI_AUDIO_PROFILE", "laptop_echo_safe")
    else:
        env["OMNI_ENABLE_DESKTOP_AUDIO"] = "false"

    cmd = [
        str(py_exe),
        "-m",
        "uvicorn",
        "core_hub.app:create_app",
        "--factory",
        "--host",
        bind_host,
        "--port",
        str(port),
    ]
    env_file = repo_root / ".env"
    if env_file.is_file():
        cmd.extend(["--env-file", str(env_file)])
    cert_file = repo_root / "certs" / "server.crt"
    key_file = repo_root / "certs" / "server.key"
    if enable_tls and cert_file.is_file() and key_file.is_file():
        cmd.extend(["--ssl-certfile", str(cert_file), "--ssl-keyfile", str(key_file)])

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    return subprocess.Popen(  # noqa: S603
        cmd,
        cwd=str(repo_root),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
    )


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
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[1]
    env_file = repo_root / ".env"
    if env_file.is_file():
        load_dotenv(env_file, override=False)

    token = (args.bearer_token or os.environ.get("OMNI_MCP_BEARER_TOKEN", "")).strip()
    scheme = "https" if args.enable_tls else "http"
    connect_host = (
        "127.0.0.1" if args.bind_host in {"::", "0.0.0.0"} else args.bind_host  # noqa: S104
    )
    hub_url = (args.hub_url or f"{scheme}://{connect_host}:{args.port}").rstrip("/")
    default_ca = repo_root / "certs" / "ca.crt"
    ca_path = (
        Path(args.ca_cert)
        if args.ca_cert
        else (default_ca if default_ca.is_file() else None)
    )

    lock = _acquire_single_instance_lock()
    if lock is False:
        _LOGGER.info("tray.already_running")
        return 0

    child: subprocess.Popen[bytes] | None = None
    if args.launch_hub:
        child = _spawn_hidden_hub(
            repo_root=repo_root,
            bind_host=args.bind_host,
            port=args.port,
            no_audio=args.no_audio,
            enable_tls=args.enable_tls,
        )
        time.sleep(0.6)

    client = TrayHubClient(hub_url=hub_url, bearer_token=token, ca_cert_path=ca_path)
    app = OmniTrayApplication(hub_url=hub_url, client=client, child_process=child)
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
