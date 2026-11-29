"""TDD unit tests for v2.0 DesktopAudioEngine recovery, Windows tray & PS1 launchers."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from typing import Any

from audio_pipeline import DesktopAudioConfig, DesktopAudioEngine, RingBufferPCM

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_tray_module() -> Any:
    path = REPO_ROOT / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("tray_app", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["tray_app"] = mod
    spec.loader.exec_module(mod)
    return mod


async def test_desktop_audio_engine_auto_recovers_on_stream_drop() -> None:
    ring = RingBufferPCM()
    events: list[tuple[str, bool]] = []
    open_attempts = 0
    finished_hooks: list[Any] = []

    class _FakeStream:
        def __init__(self, **kwargs: Any) -> None:
            self._kwargs = kwargs
            hook = kwargs.get("finished_callback")
            if hook is not None:
                finished_hooks.append(hook)

        def start(self) -> None:
            return None

        def stop(self) -> None:
            return None

        def close(self) -> None:
            return None

    def _in_factory(**kwargs: Any) -> _FakeStream:
        nonlocal open_attempts
        open_attempts += 1
        return _FakeStream(**kwargs)

    eng = DesktopAudioEngine(
        ring_buffer=ring,
        on_capture_frame=lambda _f: None,
        on_recovery_event=lambda msg, ok: events.append((msg, ok)),
        config=DesktopAudioConfig(),
        rate_checker_in=lambda **_kw: None,
        rate_checker_out=lambda **_kw: None,
        input_stream_factory=_in_factory,
        output_stream_factory=lambda **kw: _FakeStream(**kw),
    )
    await eng.start()
    assert open_attempts == 1
    assert len(finished_hooks) >= 1

    # Simulate unexpected Windows USB/Bluetooth headset disconnect
    finished_hooks[0]()
    await asyncio.sleep(0.85)
    assert open_attempts >= 2
    assert eng.running is True
    assert any(ok is False for _, ok in events)
    assert any(ok is True for _, ok in events)
    await eng.stop()


def test_tray_visual_states_render_distinct_images_and_client_controls(tmp_path: Path) -> None:
    tray = _load_tray_module()
    assert (
        tray.determine_tray_visual_state(None).visual_state == tray.TrayVisualState.OFFLINE
    )
    assert (
        tray.determine_tray_visual_state(
            {"status": "ok", "muted": True, "circuitState": "CLOSED", "fsmState": "LISTENING"}
        ).visual_state
        == tray.TrayVisualState.MUTED
    )
    assert (
        tray.determine_tray_visual_state(
            {"status": "ok", "muted": False, "circuitState": "OPEN", "fsmState": "LISTENING"}
        ).visual_state
        == tray.TrayVisualState.OFFLINE
    )
    assert (
        tray.determine_tray_visual_state(
            {
                "status": "ok",
                "muted": False,
                "paused": False,
                "circuitState": "CLOSED",
                "fsmState": "MODEL_SPEAKING",
            }
        ).visual_state
        == tray.TrayVisualState.SPEAKING
    )
    assert (
        tray.determine_tray_visual_state(
            {
                "status": "ok",
                "muted": False,
                "paused": False,
                "circuitState": "CLOSED",
                "fsmState": "STREAMING_AUDIO",
            }
        ).visual_state
        == tray.TrayVisualState.LISTENING
    )

    img_listen = tray.render_tray_icon(tray.TrayVisualState.LISTENING, size=48)
    img_muted = tray.render_tray_icon(tray.TrayVisualState.MUTED, size=48)
    assert img_listen.size == (48, 48)
    assert img_muted.size == (48, 48)
    assert img_listen.tobytes() != img_muted.tobytes()


def test_ps1_launch_and_task_scripts_support_tray_and_background_modes() -> None:
    start_text = (REPO_ROOT / "start_omni_voice.ps1").read_text(encoding="utf-8")
    assert "[switch]$Tray" in start_text
    assert "[switch]$Background" in start_text
    assert "tray_app.py" in start_text

    task_text = (REPO_ROOT / "scripts" / "install_windows_task.ps1").read_text(encoding="utf-8")
    assert "[switch]$Tray" in task_text
    assert "tray_app.py" in task_text
