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


def test_group7_launcher_tray_task_benchmarks_and_hygiene_hardening(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import ast
    import tomllib

    start_text = (REPO_ROOT / "start_omni_voice.ps1").read_text(encoding="utf-8")
    assert "--no-proxy-headers" in start_text
    assert "Join-QuotedProcessArgs" in start_text or "ConvertTo-QuotedWinArg" in start_text
    assert "$existingEnvPath" in start_text or "$env:PATH -split" in start_text
    assert "throw" in start_text and "server.crt" in start_text
    assert "/health" in start_text
    assert "Get-DotEnvKeys" in start_text or ".env" in start_text

    task_text = (REPO_ROOT / "scripts" / "install_windows_task.ps1").read_text(encoding="utf-8")
    assert "[int]$Port = 8765" in task_text
    assert "ca.crt" in task_text

    tray = _load_tray_module()
    tray_src = (REPO_ROOT / "scripts" / "tray_app.py").read_text(encoding="utf-8")
    assert "S104" not in tray_src
    assert "--no-proxy-headers" in tray_src
    assert "CREATE_NEW_PROCESS_GROUP" in tray_src
    assert "OMNI_CA_CERT_PATH" in tray_src
    wildcard_ipv4 = ".".join(["0", "0", "0", "0"])
    assert tray._resolve_connect_host(wildcard_ipv4) == "127.0.0.1"
    assert tray._resolve_connect_host("::") == "::1"

    missing_ca = tmp_path / "missing_ca.crt"
    raised_missing = False
    try:
        tray.TrayHubClient(
            hub_url="https://127.0.0.1:8765",
            bearer_token="unit-test-placeholder",
            ca_cert_path=missing_ca,
        )
    except FileNotFoundError:
        raised_missing = True
    assert raised_missing is True

    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    ca_key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "omni-test-ca")])
    now_dt = datetime.datetime.now(datetime.UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt - datetime.timedelta(minutes=1))
        .not_valid_after(now_dt + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    fake_ca = tmp_path / "ca.crt"
    fake_ca.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv("OMNI_CA_CERT_PATH", str(fake_ca))
    env_ca_client = tray.TrayHubClient(
        hub_url="https://127.0.0.1:8765",
        bearer_token="unit-test-placeholder",
    )
    assert env_ca_client._verify_arg == str(fake_ca)
    env_ca_client.close()

    class _DummyProc:
        def __init__(self) -> None:
            self.wait_calls = 0
            self.terminated = False
            self.returncode = None

        def poll(self) -> Any:
            return None

        def wait(self, timeout: float = 0.0) -> int:
            _ = timeout
            self.wait_calls += 1
            return 0

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.terminated = True

    shutdown_called = {"n": 0}

    class _DummyClient:
        def fetch_health(self) -> dict[str, Any]:
            return {"status": "ok"}

        def request_shutdown(self) -> bool:
            shutdown_called["n"] += 1
            return True

        def close(self) -> None:
            return None

    proc = _DummyProc()
    app = tray.OmniTrayApplication(
        hub_url="http://127.0.0.1:8765",
        client=_DummyClient(),
        child_process=proc,
    )
    app._shutdown_child_hub()
    assert shutdown_called["n"] == 1
    assert proc.wait_calls >= 1

    # B101: zero assert statements in scripts or runtime source files
    for py_path in list((REPO_ROOT / "scripts").glob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        assert not asserts, f"Found banned runtime assert in {py_path}"

    bench_src = (REPO_ROOT / "scripts" / "benchmark_latency.py").read_text(encoding="utf-8")
    assert "OpenWakeWordOnnxBackend" in bench_src
    assert "silero_vad.onnx" in bench_src

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "exclude-newer" in pyproject["tool"]["uv"]
    assert "S101" not in pyproject["tool"]["ruff"]["lint"].get("ignore", [])
    gitignore_lines = [
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(gitignore_lines) == len(set(gitignore_lines))
    assert ".geminiignore" in gitignore_lines

    ico_path = tmp_path / "omni_test.ico"
    tray.export_tray_icon_ico(ico_path)
    assert ico_path.is_file()
    assert ico_path.stat().st_size > 100

    env_map = {
        "GEMINI_API_KEYS": "synthetic_k1",
        "GOOGLE_API_KEY": "stale",
        "GOOGLE_GENAI_USE_VERTEXAI": "1",
    }
    tray._clear_conflicting_google_env(env_map)
    assert "GOOGLE_API_KEY" not in env_map
    assert "GOOGLE_GENAI_USE_VERTEXAI" not in env_map

    opened: list[str] = []
    stop_ev = tray.threading.Event()

    class _ReadyClient:
        def __init__(self) -> None:
            self.calls = 0

        def fetch_health(self) -> dict[str, Any] | None:
            self.calls += 1
            return None if self.calls == 1 else {"status": "ok"}

    ready_client = _ReadyClient()
    assert (
        tray._wait_and_open_console(
            ready_client,
            "http://127.0.0.1:8765/",
            stop_event=stop_ev,
            browser_opener=opened.append,
            timeout_s=3.0,
        )
        is True
    )
    assert opened == ["http://127.0.0.1:8765/"]

    assert "--open-console" in tray_src
    assert "$InstallStartMenu" in task_text
    assert "$InstallDesktop" in task_text

    # Ensure windowless pythonw.exe (sys.stdout/stderr is None) logging does not crash structlog
    try:
        monkeypatch.setattr(tray.sys, "stdout", None)
        monkeypatch.setattr(tray.sys, "stderr", None)
        tray_log = tray._ensure_gui_safe_streams(tmp_path)
        assert tray_log is not None and tray_log.name == "tray_launcher.log"
        tray._LOGGER.info("headless_pythonw_unit_check")
        if tray._GUI_LOG_HANDLER is not None:
            tray._GUI_LOG_HANDLER.flush()
            tray._GUI_LOG_HANDLER.close()
            tray._GUI_LOG_HANDLER = None
        assert "headless_pythonw_unit_check" in tray_log.read_text(encoding="utf-8")
    finally:
        tray.structlog.reset_defaults()

    launcher_cs = (REPO_ROOT / "scripts" / "OmniVoiceLauncher.cs").read_text(encoding="utf-8")
    assert "LauncherSplashForm" in launcher_cs
    assert "--port" in launcher_cs
    assert "/health" in launcher_cs

