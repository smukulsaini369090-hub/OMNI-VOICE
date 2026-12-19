"""Red-Team security audit regression tests (VULN-01 through VULN-07)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import io
import os
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from core_hub.app import _McpSessionStore
from PIL import Image
from security_policy.engine import PolicyEngine
from shared_contracts.security_types import (
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
)
from shared_contracts.tool_schemas import AppLaunchInput

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


# ---------------------------------------------------------------------------
# VULN-01: win_ocr cache verification & temp fallback hardening
# ---------------------------------------------------------------------------


async def test_vuln01_win_ocr_cache_rejects_tampered_binary_and_bare_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import omni_mcp_windows.win_ocr as win_ocr

    fake_src = tmp_path / "OmniWinOcr.cs"
    fake_src.write_text("public class OmniWinOcr {}", encoding="utf-8")
    fake_fx = tmp_path / "fx"
    fake_fx.mkdir()
    (fake_fx / "csc.exe").write_bytes(b"stub")
    fake_winmd = tmp_path / "winmd"
    fake_winmd.mkdir()
    (fake_winmd / "Windows.Media.winmd").write_bytes(b"stub")

    monkeypatch.setattr(win_ocr.sys, "platform", "win32")
    monkeypatch.setattr(win_ocr, "_CS_SOURCE_PATH", fake_src)
    monkeypatch.setattr(win_ocr, "_FX_DIR", fake_fx)
    monkeypatch.setattr(win_ocr, "_WINMD_DIR", fake_winmd)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    (tmp_path / "home").mkdir()

    # Fallback when LOCALAPPDATA is unset must NEVER use shared system temp root directly
    src_bytes = fake_src.read_bytes()
    resolved_exe = win_ocr._ocr_cache_exe_path(src_bytes)
    assert str(tmp_path / "home") in str(resolved_exe)

    compile_calls = 0

    class _FakeProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b""

    async def _fake_exec(*args: Any, **kwargs: Any) -> _FakeProc:
        nonlocal compile_calls
        compile_calls += 1
        out_arg = next(str(a) for a in args if str(a).startswith("/out:"))
        out_path = Path(out_arg[len("/out:") :])
        payload = b"MZ-valid-compiled-ocr-" + str(compile_calls).encode()
        await asyncio.to_thread(out_path.write_bytes, payload)
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)

    exe_first = await win_ocr.ensure_omni_win_ocr_exe()
    assert exe_first.is_file()
    assert compile_calls == 1

    # Cache hit when unmodified
    exe_second = await win_ocr.ensure_omni_win_ocr_exe()
    assert exe_second == exe_first
    assert compile_calls == 1

    # Tampered binary MUST NOT be returned from cache; triggers clean recompile
    exe_first.write_bytes(b"MZ-TAMPERED-EVIL-PAYLOAD")
    exe_third = await win_ocr.ensure_omni_win_ocr_exe()
    assert compile_calls == 2
    assert hashlib.sha256(exe_third.read_bytes()).hexdigest() != hashlib.sha256(
        b"MZ-TAMPERED-EVIL-PAYLOAD"
    ).hexdigest()


# ---------------------------------------------------------------------------
# VULN-02: Tier-1 app.launch dangerous browser/Electron/extension launchArgs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_arg",
    [
        "--gpu-launcher=calc.exe",
        "--renderer-cmd-prefix=python",
        "--utility-cmd-prefix=cmd",
        "--ppapi-plugin-launcher=evil.exe",
        "--browser-subprocess-path=C:\\evil.exe",
        "--load-extension=C:\\temp\\evil_ext",
        "--disable-extensions-except=C:\\temp\\ext",
        "--extensions-dir=C:\\temp\\exts",
        "--install-extension=evil.vsix",
        "--disable-web-security",
        "--no-sandbox",
        "--remote-debugging-port=9222",
        "--user-data-dir=C:\\tmp\\profile",
        "--proxy-server=http://127.0.0.1:8080",
        "--ignore-certificate-errors",
        "--allow-file-access-from-files",
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "javascript:alert(1)",
        "\\\\evil-share\\payload",
    ],
)
async def test_vuln02_launch_args_dangerous_flags_blocked_across_policy_and_adapters(
    bad_arg: str,
) -> None:
    from omni_mcp_linux.dbus_bridge import LinuxToolError
    from omni_mcp_linux.input_control import LinuxInputController
    from omni_mcp_macos.ax_bridge import MacosAxController, MacosToolError
    from omni_mcp_windows.uia_control import WindowsToolError, WindowsUiaController

    engine = PolicyEngine()
    decision = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="app.launch",
            args={"appIdentifier": "chrome", "launchArgs": [bad_arg]},
            platform=OsPlatform.WINDOWS,
            session_id="redteam-sess",
            actor="redteam-tester",
        )
    )
    assert decision.kind == PolicyDecisionKind.DENY_TIER_3
    assert decision.allowed is False

    async def _noop_spawn(_exe: str, _args: list[str]) -> tuple[int, str | None]:
        return (0, None)

    win_ctrl = WindowsUiaController(spawn_process=_noop_spawn)
    with pytest.raises(WindowsToolError) as win_exc:
        await win_ctrl.app_launch(AppLaunchInput(app_identifier="chrome", launch_args=[bad_arg]))
    assert win_exc.value.code.value == "POLICY_TIER_3_BLOCKED"

    mac_ctrl = MacosAxController(platform_name="darwin")
    with pytest.raises(MacosToolError) as mac_exc:
        await mac_ctrl.app_launch(AppLaunchInput(app_identifier="chrome", launch_args=[bad_arg]))
    assert mac_exc.value.code.value == "POLICY_TIER_3_BLOCKED"

    lin_ctrl = LinuxInputController(platform_name="linux")
    with pytest.raises(LinuxToolError) as lin_exc:
        await lin_ctrl.app_launch(AppLaunchInput(app_identifier="chrome", launch_args=[bad_arg]))
    assert lin_exc.value.code.value == "POLICY_TIER_3_BLOCKED"


def test_vuln02_safe_launch_args_still_allowed_for_tier1_app() -> None:
    engine = PolicyEngine()
    decision = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="app.launch",
            args={"appIdentifier": "chrome", "launchArgs": ["https://docs.python.org/3/"]},
            platform=OsPlatform.WINDOWS,
            session_id="redteam-sess",
            actor="redteam-tester",
        )
    )
    assert decision.allowed is True
    assert decision.kind == PolicyDecisionKind.ALLOW


# ---------------------------------------------------------------------------
# VULN-03: C# Launcher TLS validation hardening & SHA-256 chain verification
# ---------------------------------------------------------------------------


def test_vuln03_launcher_cs_uses_sha256_and_x509chain_build() -> None:
    cs_text = (SCRIPTS_DIR / "OmniVoiceLauncher.cs").read_text(encoding="utf-8")
    assert "GetCertHashString()" not in cs_text
    assert "X509Chain" in cs_text
    assert "ExtraStore.Add" in cs_text
    assert "UntrustedRoot" in cs_text
    assert "RemoteCertificateNameMismatch" in cs_text
    assert "SHA256" in cs_text


# ---------------------------------------------------------------------------
# VULN-04: GitHub Actions CI/Release least privilege, credentials & caches
# ---------------------------------------------------------------------------


def test_vuln04_github_workflows_harden_permissions_checkout_and_release_cache() -> None:
    yaml_mod: Any = importlib.import_module("yaml")
    ci_doc = yaml_mod.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
    rel_doc = yaml_mod.safe_load(rel_text)

    # Release top-level permissions must be read-only; contents:write strictly on publish-release
    assert rel_doc["permissions"] == {"contents": "read"}
    assert rel_doc["jobs"]["publish-release"]["permissions"] == {"contents": "write"}

    for wf_name, wf_doc in (("ci.yml", ci_doc), ("release.yml", rel_doc)):
        for job_name, job_cfg in wf_doc["jobs"].items():
            for step in job_cfg.get("steps", []):
                uses = str(step.get("uses") or "")
                if uses.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False, (
                        f"{wf_name}:{job_name} checkout must set persist-credentials: false"
                    )

    # Release artifact build jobs must NOT enable mutable caches
    java_step = next(
        s
        for s in rel_doc["jobs"]["build-android-apk"]["steps"]
        if str(s.get("uses") or "").startswith("actions/setup-java@")
    )
    assert "cache" not in java_step.get("with", {})

    uv_step = next(
        s
        for s in rel_doc["jobs"]["build-windows-portable"]["steps"]
        if str(s.get("uses") or "").startswith("astral-sh/setup-uv@")
    )
    assert uv_step.get("with", {}).get("enable-cache") is False


# ---------------------------------------------------------------------------
# VULN-05: _McpSessionStore bounded capacity prevents unbounded memory growth
# ---------------------------------------------------------------------------


def test_vuln05_mcp_session_store_bounds_sessions_and_evicts_oldest() -> None:
    closed_ids: list[str] = []
    store = _McpSessionStore(
        ttl_seconds=3600.0,
        max_sessions=3,
        on_session_closed=lambda sess: closed_ids.append(sess.session_id),
    )
    s1 = store.mint(spoke_platform=OsPlatform.ANDROID)
    s2 = store.mint(spoke_platform=OsPlatform.ANDROID)
    s3 = store.mint(spoke_platform=OsPlatform.ANDROID)
    s4 = store.mint(spoke_platform=OsPlatform.ANDROID)
    s5 = store.mint(spoke_platform=OsPlatform.ANDROID)

    assert store.active_count <= 3
    assert store.get(s1.session_id) is None
    assert store.get(s2.session_id) is None
    assert s5.session_id in {
        s.session_id for s in (s3, s4, s5) if store.get(s.session_id) is not None
    }
    assert s1.session_id in closed_ids
    assert s2.session_id in closed_ids


# ---------------------------------------------------------------------------
# VULN-06: setup_models SHA-256 verification + symlink safety + bootstrap .sha256
# ---------------------------------------------------------------------------


def test_vuln06_setup_models_enforces_optional_sha256_and_blocks_tamper(tmp_path: Path) -> None:
    import scripts.setup_models as setup_models

    good_bytes = b"\x02" * 2048
    expected_sha = hashlib.sha256(good_bytes).hexdigest()
    spec = setup_models.ModelArtifactSpec(
        name="pinned_test_model",
        relative_path="pinned.onnx",
        url="https://github.com/snakers4/silero-vad/raw/v5.1/silero_vad.onnx",
        optional=False,
        min_bytes=1024,
        sha256=expected_sha,
    )

    def _bad_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"\x03" * 2048)

    dest = tmp_path / "pinned.onnx"
    with (
        httpx.Client(transport=httpx.MockTransport(_bad_handler)) as client,
        pytest.raises(RuntimeError, match="SHA-256"),
    ):
        setup_models._download_with_allowlisted_redirects(client, spec.url, dest, spec)
    assert not dest.exists()

    def _good_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=good_bytes)

    with httpx.Client(transport=httpx.MockTransport(_good_handler)) as ok_client:
        written = setup_models._download_with_allowlisted_redirects(
            ok_client, spec.url, dest, spec
        )
    assert written == len(good_bytes)
    assert setup_models._validate_existing_file(dest, spec)[0] is True

    dest.write_bytes(b"\x04" * 2048)
    ok_existing, _, reason = setup_models._validate_existing_file(dest, spec)
    assert ok_existing is False
    assert reason is not None and "SHA-256" in reason


def test_vuln06_bootstrap_ps1_verifies_uv_sha256_and_supports_tls13() -> None:
    ps_text = (SCRIPTS_DIR / "bootstrap_windows_install.ps1").read_text(encoding="utf-8")
    assert ".sha256" in ps_text
    assert "Get-FileHash" in ps_text
    assert "Tls13" in ps_text


# ---------------------------------------------------------------------------
# VULN-07: macOS / Linux screen capture uses private TemporaryDirectory (0700)
# ---------------------------------------------------------------------------


def test_vuln07_screen_capture_avoids_bare_named_tempfile_delete_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import omni_mcp_linux.screen_capture as lin_sc
    import omni_mcp_macos.screen_capture as mac_sc

    mac_src = (
        REPO_ROOT / "mcp-adapters" / "macos" / "omni_mcp_macos" / "screen_capture.py"
    ).read_text(encoding="utf-8")
    lin_src = (
        REPO_ROOT / "mcp-adapters" / "linux" / "omni_mcp_linux" / "screen_capture.py"
    ).read_text(encoding="utf-8")

    assert "NamedTemporaryFile" not in mac_src
    assert "NamedTemporaryFile" not in lin_src
    assert "TemporaryDirectory" in mac_src
    assert "TemporaryDirectory" in lin_src

    # Force the scrot fallback path without mutating global importlib.import_module
    monkeypatch.setitem(sys.modules, "mss", None)
    monkeypatch.setattr(
        "omni_mcp_linux.screen_capture.shutil.which",
        lambda name: "/usr/bin/scrot" if name == "scrot" else None,
    )

    def _fake_scrot(cmd: list[str], **_kwargs: Any) -> Any:
        out_path = Path(cmd[-1])
        assert out_path.parent != Path("/tmp")
        assert out_path.parent.name.startswith("omni_cap_")
        if os.name == "posix":
            assert (out_path.parent.stat().st_mode & 0o077) == 0
        buf = io.BytesIO()
        Image.new("RGB", (8, 8), color=(10, 20, 30)).save(buf, format="PNG")
        out_path.write_bytes(buf.getvalue())

        class _Res:
            returncode = 0

        return _Res()

    monkeypatch.setattr("omni_mcp_linux.screen_capture.subprocess.run", _fake_scrot)
    img = lin_sc._capture_x11_scrot_or_mss((0, 0, 8, 8))
    assert img.size == (8, 8)
    _ = mac_sc


async def test_win_ocr_compile_timeout_kills_waits_and_cleans_tmp_exe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import omni_mcp_windows.win_ocr as win_ocr
    from omni_mcp_windows.uia_control import WindowsToolError
    from shared_contracts.mcp_types import ToolErrorCode

    fake_src = tmp_path / "OmniWinOcr.cs"
    fake_src.write_text("public class OmniWinOcr {}", encoding="utf-8")
    fake_fx = tmp_path / "fx"
    fake_fx.mkdir()
    (fake_fx / "csc.exe").write_bytes(b"stub")
    fake_winmd = tmp_path / "winmd"
    fake_winmd.mkdir()
    monkeypatch.setattr(win_ocr.sys, "platform", "win32")
    monkeypatch.setattr(win_ocr, "_CS_SOURCE_PATH", fake_src)
    monkeypatch.setattr(win_ocr, "_FX_DIR", fake_fx)
    monkeypatch.setattr(win_ocr, "_WINMD_DIR", fake_winmd)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))

    events: list[str] = []
    observed_timeout: float | None = None
    created_tmp: list[Path] = []

    class _HangingProc:
        returncode: int | None = None

        async def communicate(self) -> tuple[bytes, bytes]:
            await asyncio.sleep(5.0)
            return b"", b""

        def kill(self) -> None:
            events.append("kill")

        async def wait(self) -> int:
            events.append("wait")
            self.returncode = -9
            return -9

    async def _fake_exec(*args: Any, **kwargs: Any) -> _HangingProc:
        out_arg = next(str(a) for a in args if str(a).startswith("/out:"))
        created_tmp.append(Path(out_arg[len("/out:") :]))
        return _HangingProc()

    real_wait_for = asyncio.wait_for

    async def _fast_timeout_wait_for(aw: Any, **kwargs: Any) -> Any:
        nonlocal observed_timeout
        raw_t = kwargs.get("timeout")
        observed_timeout = float(raw_t) if isinstance(raw_t, (int, float)) else None
        return await real_wait_for(aw, timeout=0.01)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)
    monkeypatch.setattr(win_ocr.asyncio, "wait_for", _fast_timeout_wait_for)

    with pytest.raises(WindowsToolError) as exc_info:
        await win_ocr.ensure_omni_win_ocr_exe()

    assert exc_info.value.code == ToolErrorCode.TIMEOUT
    assert exc_info.value.retryable is True
    assert observed_timeout == 45.0
    assert events == ["kill", "wait"]
    assert len(created_tmp) == 1
    assert not created_tmp[0].exists()
