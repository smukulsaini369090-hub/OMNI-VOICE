"""Pass 1 security hardening TDD tests (A1 UI auth, A2 vision TOCTOU, A4 bg_tasks, A6 locks)."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import multiprocessing
import os
import socket
import sys
import threading
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import render_operator_console_html
from core_hub.hud import render_floating_hud_html
from core_hub.memory_store import VoiceRoutineStepData
from core_hub.orchestrator import OmniOrchestrator
from core_hub.rate_limit import compute_script_csp_sources
from core_hub.secret_store import (
    EncryptedSecretVault,
    load_or_create_persistent_bearer_token,
)
from core_hub.vision_stream import (
    DesktopScreenGrabber,
    default_overlapping_private_window,
)
from fastapi.testclient import TestClient
from omni_mcp_windows.screen_capture import (
    ScreenCaptureService,
    _has_overlapping_private_window,
)
from omni_mcp_windows.uia_control import WindowsToolError
from PIL import Image
from security_policy import PrivacyFilter
from shared_contracts import ToolErrorCode
from shared_contracts.tool_schemas import ScreenCaptureSafeInput
from starlette.websockets import WebSocketDisconnect
from websockets.asyncio.client import connect as ws_async_connect
from websockets.exceptions import InvalidHandshake, InvalidStatus

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_settings(tmp_path: Path) -> HubSettings:
    return HubSettings(
        sqlite_db_path=tmp_path / "pass1_sec.db",
        secret_vault_path=tmp_path / "vault.bin",
        audit_log_path=tmp_path / "actions.jsonl",
        streamable_http_bearer_token="pass1-test-bearer-token-99887766",
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        auto_connect_live=False,
        enable_background_triage=False,
        enable_hotkeys=False,
        local_only_mode=True,
    )


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _ReadyServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config) -> None:
        super().__init__(config)
        self.ready_event = asyncio.Event()

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        self.ready_event.set()


def _mp_add_vault_keys(vault_path_str: str, tag: str) -> None:
    vault = EncryptedSecretVault(Path(vault_path_str), backend="aesgcm")
    for i in range(4):
        vault.add_key(f"AIzaSyProc{tag}Key{i:03d}1234567890", label=tag)


def _mp_load_bearer_token(tok_path_str: str, queue: Any) -> None:
    tok = load_or_create_persistent_bearer_token(Path(tok_path_str), backend="aesgcm")
    queue.put(tok)


# ---------------------------------------------------------------------------
# A1: UI Capability Token, Loopback Auth, Pairing Lock & Console/HUD Meta Injection
# ---------------------------------------------------------------------------


def test_ui_capability_token_meta_injection_and_csp_hash_invariance(tmp_path: Path) -> None:
    """Per-boot ui_session_token renders into meta tags without changing script SHA-256 CSP."""
    app = create_app(
        settings=_make_settings(tmp_path),
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )
    ui_token = getattr(app.state, "ui_session_token", "")
    assert isinstance(ui_token, str) and len(ui_token) >= 32

    # CSP script hashes must never change when arbitrary/escaped ui_token values are injected.
    base_console_csp = compute_script_csp_sources(render_operator_console_html())
    tok_console_html = render_operator_console_html(ui_token=ui_token)
    assert compute_script_csp_sources(tok_console_html) == base_console_csp
    assert f'<meta name="omni-ui-token" content="{ui_token}">' in tok_console_html
    assert "X-Omni-UI-Token" in tok_console_html
    assert "ui_token=" in tok_console_html
    assert "innerHTML" not in tok_console_html

    base_hud_csp = compute_script_csp_sources(render_floating_hud_html())
    tok_hud_html = render_floating_hud_html(ui_token=ui_token)
    assert compute_script_csp_sources(tok_hud_html) == base_hud_csp
    assert f'<meta name="omni-ui-token" content="{ui_token}">' in tok_hud_html
    assert "ui_token=" in tok_hud_html
    assert "innerHTML" not in tok_hud_html

    # HTML escaping prevents XSS breakout from crafted tokens.
    xss_html = render_operator_console_html(ui_token='bad"><script>alert(1)</script>')
    assert '"><script>' not in xss_html
    assert "&quot;&gt;&lt;script&gt;" in xss_html

    with TestClient(app) as client:
        r_root = client.get("/", headers={"Accept": "text/html"})
        assert r_root.status_code == 200
        assert f'<meta name="omni-ui-token" content="{ui_token}">' in r_root.text
        r_hud = client.get("/hud", headers={"Accept": "text/html"})
        assert r_hud.status_code == 200
        assert f'<meta name="omni-ui-token" content="{ui_token}">' in r_hud.text


@pytest.mark.asyncio
async def test_real_loopback_mutating_api_requires_ui_token_or_bearer(tmp_path: Path) -> None:
    """Real loopback (127.0.0.1 / ::1) & require_ui_token=True block unauth mutating /api/*."""
    settings = _make_settings(tmp_path)
    app = create_app(
        settings=settings,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )
    ui_token = str(app.state.ui_session_token)

    for lb_host in ("127.0.0.1", "::1"):
        transport = httpx.ASGITransport(app=app, client=(lb_host, 54321))
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client,
        ):
            # Unauthenticated mutating /api/* must fail 401/403
            r_no_auth = await client.put(
                "/api/settings/weather",
                json={
                    "city": "Delhi",
                    "latitude": 28.6139,
                    "longitude": 77.2090,
                    "units": "celsius",
                },
            )
            assert r_no_auth.status_code in {401, 403}

            r_bad_tok = await client.post(
                "/api/settings/allowlist",
                headers={"X-Omni-UI-Token": "wrong-ui-token"},
                json={"appName": "notepad"},
            )
            assert r_bad_tok.status_code in {401, 403}

            # Valid X-Omni-UI-Token authorizes
            r_ui_ok = await client.put(
                "/api/settings/weather",
                headers={"X-Omni-UI-Token": ui_token},
                json={
                    "city": "Delhi",
                    "latitude": 28.6139,
                    "longitude": 77.2090,
                    "units": "celsius",
                },
            )
            assert r_ui_ok.status_code == 200
            assert r_ui_ok.json()["weather"]["city"] == "Delhi"

            # Valid Bearer token authorizes
            r_bearer_ok = await client.post(
                "/api/settings/allowlist",
                headers={"Authorization": f"Bearer {settings.streamable_http_bearer_token}"},
                json={"appName": "krita"},
            )
            assert r_bearer_ok.status_code == 200

    # Even virtual TestClient must enforce when require_ui_token=True
    strict_app = create_app(
        settings=_make_settings(tmp_path / "strict"),
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
        require_ui_token=True,
    )
    strict_token = str(strict_app.state.ui_session_token)
    with TestClient(strict_app) as tc:
        assert (
            tc.post("/api/settings/allowlist", json={"appName": "krita"}).status_code
            in {401, 403}
        )
        assert (
            tc.post(
                "/api/settings/allowlist",
                headers={"X-Omni-UI-Token": strict_token},
                json={"appName": "krita"},
            ).status_code
            == 200
        )


def test_ws_ui_enforces_capability_token_and_locks_get_pairing_payload(tmp_path: Path) -> None:
    """Strict /ws/ui rejects headerless auth, accepts ui_token/Bearer, and locks pairing payload."""
    settings = _make_settings(tmp_path)
    app = create_app(
        settings=settings,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
        require_ui_token=True,
    )
    ui_token = str(app.state.ui_session_token)

    with TestClient(app) as client:
        # 1. Headerless /ws/ui rejected when require_ui_token=True
        with (
            pytest.raises(WebSocketDisconnect) as no_tok_exc,
            client.websocket_connect("/ws/ui"),
        ):
            pass
        assert no_tok_exc.value.code == 1008

        # 2. Invalid ui_token rejected
        with (
            pytest.raises(WebSocketDisconnect) as bad_tok_exc,
            client.websocket_connect("/ws/ui?ui_token=invalid_token"),
        ):
            pass
        assert bad_tok_exc.value.code == 1008

        # 3. Valid ui_token connects, but get_pairing_payload fails while pairing is disabled
        with client.websocket_connect(f"/ws/ui?ui_token={ui_token}") as ws:
            snap = json.loads(ws.receive_text())
            assert snap["type"] == "state_snapshot"

            ws.send_text(json.dumps({"type": "get_pairing_payload"}))
            err_msg = json.loads(ws.receive_text())
            assert err_msg["type"] == "error"
            assert err_msg["message"] == "Enable QR pairing or present Bearer token first."
            assert settings.streamable_http_bearer_token not in json.dumps(err_msg)

            # Enabling pairing authorizes pairing_bundle with bearerToken
            ws.send_text(json.dumps({"type": "enable_pairing", "ttlSeconds": 120}))
            bundle_msg = None
            for _ in range(5):
                candidate = json.loads(ws.receive_text())
                if candidate.get("type") == "pairing_bundle":
                    bundle_msg = candidate
                    break
            assert bundle_msg is not None
            assert bundle_msg["pairingActive"] is True
            assert bundle_msg["payload"]["bearerToken"] == settings.streamable_http_bearer_token

            # Disabling pairing must stop returning bearerToken when connected via ui_token only
            ws.send_text(json.dumps({"type": "disable_pairing"}))
            for _ in range(5):
                candidate = json.loads(ws.receive_text())
                if candidate.get("type") == "pairing_bundle":
                    assert settings.streamable_http_bearer_token not in json.dumps(candidate)
                    break

        # 4. Valid X-Omni-UI-Token header also connects cleanly
        with client.websocket_connect("/ws/ui", headers={"X-Omni-UI-Token": ui_token}) as ws_hdr:
            snap_hdr = json.loads(ws_hdr.receive_text())
            assert snap_hdr["type"] == "state_snapshot"

        # 5. Valid Bearer auth authorizes get_pairing_payload even while pairing window is off
        with client.websocket_connect(
            "/ws/ui",
            headers={"Authorization": f"Bearer {settings.streamable_http_bearer_token}"},
        ) as ws_bearer:
            _ = json.loads(ws_bearer.receive_text())
            ws_bearer.send_text(json.dumps({"type": "get_pairing_payload"}))
            bearer_bundle = json.loads(ws_bearer.receive_text())
            assert bearer_bundle["type"] == "pairing_bundle"
            assert bearer_bundle["payload"]["bearerToken"] == settings.streamable_http_bearer_token


@pytest.mark.asyncio
async def test_real_tcp_loopback_ws_ui_blocks_headerless_without_require_ui_token_flag(
    tmp_path: Path,
) -> None:
    """Real TCP loopback (127.0.0.1) blocks headerless /ws/ui even when require_ui_token=None."""
    settings = _make_settings(tmp_path)
    app = create_app(
        settings=settings,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )
    ui_token = str(app.state.ui_session_token)
    port = _find_free_loopback_port()
    config = uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="warning")
    server = _ReadyServer(config)
    srv_task = asyncio.create_task(server.serve())
    try:
        await asyncio.wait_for(server.ready_event.wait(), timeout=5.0)

        # Headerless local connection from real 127.0.0.1 must be rejected
        with pytest.raises((InvalidStatus, InvalidHandshake, OSError)):
            async with ws_async_connect(f"ws://127.0.0.1:{port}/ws/ui"):
                pass

        # Valid ?ui_token= connects and receives initial snapshot
        async with ws_async_connect(
            f"ws://127.0.0.1:{port}/ws/ui?ui_token={ui_token}"
        ) as ws:
            snap = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert snap["type"] == "state_snapshot"
    finally:
        server.should_exit = True
        await asyncio.wait_for(srv_task, timeout=5.0)


def test_ws_ui_run_routine_tracked_and_cancelled_on_disconnect(tmp_path: Path) -> None:
    """run_routine background task on /ws/ui is tracked in bg_tasks and cancelled on close."""
    settings = _make_settings(tmp_path)
    orch = OmniOrchestrator(settings=settings)
    started = threading.Event()
    cancelled = threading.Event()

    async def _slow_run_routine(*_args: Any, **_kwargs: Any) -> Any:
        started.set()
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    orch.run_saved_routine = _slow_run_routine  # type: ignore[method-assign]
    app = create_app(
        settings=settings,
        orchestrator=orch,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )

    with TestClient(app) as client:
        portal = getattr(client, "portal", None)
        assert portal is not None
        saved = portal.call(
            lambda: orch.memory_store.upsert_routine(
                name="Slow Test Routine",
                trigger_phrases=["slow test"],
                description="Slow async routine",
                steps=[
                    VoiceRoutineStepData(tool_name="system.media", arguments={"command": "play"})
                ],
                enabled=True,
                routine_id="rt_slow_test",
            )
        )
        with client.websocket_connect("/ws/ui") as ws:
            _ = json.loads(ws.receive_text())
            ws.send_text(json.dumps({"type": "run_routine", "routineId": saved.routine_id}))
            assert started.wait(timeout=2.0) is True
        # Exiting WS context closes /ws/ui and must cancel tracked bg_task cleanly
        assert cancelled.wait(timeout=2.0) is True


# ---------------------------------------------------------------------------
# A2: Vision Fail-Closed Overlap Checks & Post-Grab TOCTOU (hwnd, bbox, overlap)
# ---------------------------------------------------------------------------


def test_overlap_checkers_fail_closed_on_exception_and_window_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Overlap checkers in vision_stream & screen_capture fail closed on errors and >=64 windows."""
    pf = PrivacyFilter()
    monkeypatch.setattr(sys, "platform", "win32")

    class _BoomWin32Gui:
        @staticmethod
        def GetForegroundWindow() -> int:
            raise RuntimeError("win32gui failure")

    fake_con = types.SimpleNamespace(GW_HWNDPREV=3)
    fake_proc = types.SimpleNamespace(GetWindowThreadProcessId=lambda _h: (1, 100))

    monkeypatch.setitem(sys.modules, "win32gui", _BoomWin32Gui)
    monkeypatch.setitem(sys.modules, "win32con", fake_con)
    monkeypatch.setitem(sys.modules, "win32process", fake_proc)

    reason_vs = default_overlapping_private_window((0, 0, 800, 600), pf)
    assert reason_vs is not None and len(reason_vs) > 0

    reason_sc = _has_overlapping_private_window((0, 0, 800, 600), pf)
    assert reason_sc is not None and len(reason_sc) > 0

    # >=64 visible windows without completing z-order walk must fail closed
    class _ManyWindowsGui:
        @staticmethod
        def GetForegroundWindow() -> int:
            return 10

        @staticmethod
        def IsIconic(_hwnd: int) -> bool:
            return False

        @staticmethod
        def GetWindow(hwnd: int, _cmd: int) -> int:
            return hwnd + 1

        @staticmethod
        def IsWindowVisible(_hwnd: int) -> bool:
            return True

        @staticmethod
        def GetWindowRect(_hwnd: int) -> tuple[int, int, int, int]:
            # Non-intersecting window so loop does not early-return on privacy match
            return (2000, 2000, 2100, 2100)

        @staticmethod
        def GetWindowText(_hwnd: int) -> str:
            return "Safe Helper Window"

    monkeypatch.setitem(sys.modules, "win32gui", _ManyWindowsGui)
    limit_vs = default_overlapping_private_window((0, 0, 800, 600), pf)
    assert limit_vs is not None and "64" in limit_vs

    limit_sc = _has_overlapping_private_window((0, 0, 800, 600), pf)
    assert limit_sc is not None and "64" in limit_sc


@pytest.mark.asyncio
async def test_vision_stream_and_screen_capture_post_grab_toctou_guards() -> None:
    """Both capture paths verify hwnd, bbox, and overlap checker AFTER grab_region."""
    pf = PrivacyFilter()

    # 1. DesktopScreenGrabber: hwnd change during grab_region must fail closed
    hwnd_seq = iter([101, 202])
    grab_hwnd = DesktopScreenGrabber(
        foreground_provider=lambda: ("Code.exe", "main.py - VS Code", (0, 0, 1280, 720)),
        foreground_hwnd_provider=lambda: next(hwnd_seq),
        grab_region=lambda _b: Image.new("RGB", (640, 360), (10, 20, 30)),
    )
    res_hwnd = await grab_hwnd.capture_frame(pf)
    assert res_hwnd.allowed is False
    assert res_hwnd.jpeg_bytes is None

    # 2. DesktopScreenGrabber: bbox change during grab_region must fail closed
    bbox_seq = iter(
        [
            ("Code.exe", "main.py - VS Code", (0, 0, 1280, 720)),
            ("Code.exe", "main.py - VS Code", (50, 50, 1330, 770)),
        ]
    )
    grab_bbox = DesktopScreenGrabber(
        foreground_provider=lambda: next(bbox_seq),
        grab_region=lambda _b: Image.new("RGB", (640, 360), (10, 20, 30)),
    )
    res_bbox = await grab_bbox.capture_frame(pf)
    assert res_bbox.allowed is False
    assert res_bbox.jpeg_bytes is None

    # 3. DesktopScreenGrabber: post-grab overlap appearance must fail closed
    overlap_calls = 0

    def _post_overlap(_bbox: tuple[int, int, int, int], _pf: PrivacyFilter) -> str | None:
        nonlocal overlap_calls
        overlap_calls += 1
        return None if overlap_calls == 1 else "Occluding popup '1Password' appeared"

    grab_ov = DesktopScreenGrabber(
        foreground_provider=lambda: ("Code.exe", "main.py - VS Code", (0, 0, 1280, 720)),
        grab_region=lambda _b: Image.new("RGB", (640, 360), (10, 20, 30)),
        overlap_checker=_post_overlap,
    )
    res_ov = await grab_ov.capture_frame(pf)
    assert res_ov.allowed is False
    assert res_ov.jpeg_bytes is None
    assert overlap_calls == 2

    # 4. ScreenCaptureService: hwnd change, bbox change, and post-grab overlap must fail closed
    sc_hwnd_seq = iter([11, 22])
    svc_hwnd = ScreenCaptureService(
        privacy_filter=pf,
        foreground_provider=lambda: ("notepad.exe", "notes.txt", (0, 0, 800, 600)),
        foreground_hwnd_provider=lambda: next(sc_hwnd_seq),
        grab_region=lambda _b: Image.new("RGB", (320, 240), (1, 2, 3)),
        min_interval_seconds=0.0,
    )
    with pytest.raises(WindowsToolError) as err_hwnd:
        await svc_hwnd.capture_safe(ScreenCaptureSafeInput())
    assert err_hwnd.value.code == ToolErrorCode.PRIVACY_REDACTED

    sc_bbox_seq = iter(
        [
            ("notepad.exe", "notes.txt", (0, 0, 800, 600)),
            ("notepad.exe", "notes.txt", (10, 10, 810, 610)),
        ]
    )
    svc_bbox = ScreenCaptureService(
        privacy_filter=pf,
        foreground_provider=lambda: next(sc_bbox_seq),
        grab_region=lambda _b: Image.new("RGB", (320, 240), (1, 2, 3)),
        min_interval_seconds=0.0,
    )
    with pytest.raises(WindowsToolError) as err_bbox:
        await svc_bbox.capture_safe(ScreenCaptureSafeInput())
    assert err_bbox.value.code == ToolErrorCode.PRIVACY_REDACTED

    sc_ov_calls = 0

    def _sc_post_ov(_bbox: tuple[int, int, int, int], _pf: PrivacyFilter) -> str | None:
        nonlocal sc_ov_calls
        sc_ov_calls += 1
        return None if sc_ov_calls == 1 else "Occluding 'Bitwarden' popup appeared"

    svc_ov = ScreenCaptureService(
        privacy_filter=pf,
        foreground_provider=lambda: ("notepad.exe", "notes.txt", (0, 0, 800, 600)),
        grab_region=lambda _b: Image.new("RGB", (320, 240), (1, 2, 3)),
        overlap_checker=_sc_post_ov,
        min_interval_seconds=0.0,
    )
    with pytest.raises(WindowsToolError) as err_ov:
        await svc_ov.capture_safe(ScreenCaptureSafeInput())
    assert err_ov.value.code == ToolErrorCode.PRIVACY_REDACTED
    assert sc_ov_calls == 2


# ---------------------------------------------------------------------------
# A6: EncryptedSecretVault Thread & Cross-Process Advisory File Locking
# ---------------------------------------------------------------------------


def test_secret_vault_concurrent_threads_and_subprocesses_preserve_all_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Thread + sidecar .lock prevents lost updates across threads and OS processes."""
    pkg_dirs = [
        str(REPO_ROOT / rel)
        for rel in (
            "shared-contracts",
            "security-policy",
            "audio-pipeline",
            "core-hub",
            "workers",
            "mcp-adapters/windows",
        )
    ]
    existing_pp = os.environ.get("PYTHONPATH", "")
    new_pp = (
        os.pathsep.join([*pkg_dirs, existing_pp]) if existing_pp else os.pathsep.join(pkg_dirs)
    )
    monkeypatch.setenv("PYTHONPATH", new_pp)
    vault_path = tmp_path / "concurrent_vault.bin"
    # Pre-initialize aesgcm keyfile cleanly
    vault = EncryptedSecretVault(vault_path, backend="aesgcm")
    vault.add_key("AIzaSyInitBaseKey0000000000000", label="init")

    # 1. Multi-thread contention across separate EncryptedSecretVault instances
    def _add_thread_key(idx: int) -> None:
        v = EncryptedSecretVault(vault_path, backend="aesgcm")
        v.add_key(f"AIzaSyThreadKey{idx:04d}999988887777", label=f"t{idx}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_add_thread_key, i) for i in range(10)]
        for f in futs:
            f.result(timeout=15.0)

    # 2. Cross-process contention (two spawned Python processes adding distinct keys)
    mp_ctx = multiprocessing.get_context("spawn")
    procs = [
        mp_ctx.Process(target=_mp_add_vault_keys, args=(str(vault_path), tag))
        for tag in ("P1", "P2")
    ]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=20.0)
        assert proc.exitcode == 0

    final_keys = vault.get_raw_keys()
    # 1 init + 10 threads + 8 subprocesses = 19 distinct keys (max is 20)
    assert len(final_keys) == 19
    assert len(set(final_keys)) == 19
    assert len(vault.list_entries()) == 19

    # Lock FD must have been closed cleanly (unlinking sidecar .lock succeeds on Windows)
    lock_candidates = list(tmp_path.glob("*.lock"))
    assert len(lock_candidates) == 1
    lock_candidates[0].unlink()

    # 3. Persistent bearer token concurrency across threads and OS processes
    tok_path = tmp_path / "pairing_token.bin"
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        tok_results = list(
            pool.map(
                lambda _i: load_or_create_persistent_bearer_token(tok_path, backend="aesgcm"),
                range(8),
            )
        )
    assert len(set(tok_results)) == 1
    assert len(tok_results[0]) >= 24

    tok_queue: Any = mp_ctx.Queue()
    tok_procs = [
        mp_ctx.Process(target=_mp_load_bearer_token, args=(str(tok_path), tok_queue))
        for _ in range(2)
    ]
    for proc in tok_procs:
        proc.start()
    for proc in tok_procs:
        proc.join(timeout=20.0)
        assert proc.exitcode == 0
        assert tok_queue.get(timeout=5.0) == tok_results[0]
