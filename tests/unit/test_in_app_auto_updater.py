"""TDD unit tests for the zero-trust 1-click in-app auto-updater engine."""

from __future__ import annotations

import hashlib
import shutil
import stat
import subprocess  # noqa: S404
import zipfile
from pathlib import Path

import httpx
import pytest
from core_hub.updater import (
    AppUpdaterService,
    compare_semver,
    detect_install_mode,
    extract_expected_sha256,
    safe_extract_zip,
    validate_github_update_url,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_semver_comparison_blocks_downgrade_and_equal() -> None:
    assert compare_semver("2.10.0", "2.9.1") > 0
    assert compare_semver("v3.0.0", "2.9.1") > 0
    assert compare_semver("2.9.1", "2.9.1") == 0
    assert compare_semver("2.9.0", "2.9.1") < 0
    assert compare_semver("1.99.99", "2.0.0") < 0


def test_strict_github_host_allowlist() -> None:
    assert validate_github_update_url(
        "https://api.github.com/repos/smukulsaini369090-hub/OMNI-VOICE/releases/latest"
    )
    assert validate_github_update_url(
        "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.0/app.exe"
    )
    assert validate_github_update_url(
        "https://objects.githubusercontent.com/github-production-release-asset/123/file"
    )
    assert validate_github_update_url(
        "https://release-assets.githubusercontent.com/github-production-release-asset/123/file"
    )
    # Disallowed schemes, ports, credentials, traversal, evil hosts, wildcard subdomains
    for bad in (
        "http://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/latest",
        "https://user:pass@github.com/a/b",
        "https://github.com:8443/a/b",
        "https://evil.example.com/omni.exe",
        "https://evil.githubusercontent.com/omni.exe",
        "https://github.com/smukulsaini369090-hub/OMNI-VOICE/../../evil",
    ):
        assert not validate_github_update_url(bad), f"Expected rejection for {bad}"


def test_extract_expected_sha256_and_zip_slip_containment(tmp_path: Path) -> None:
    digest = "a" * 64
    sums = f"{digest}  omni-voice-windows-setup-2.10.0.exe\n"
    assert extract_expected_sha256(sums, "omni-voice-windows-setup-2.10.0.exe") == digest
    assert extract_expected_sha256(sums, "missing.exe") is None
    assert extract_expected_sha256("not-a-hash  file.exe\n", "file.exe") is None

    # Safe zip extracts cleanly
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("scripts/hello.py", "print('ok')\n")
    dest = tmp_path / "extracted"
    safe_extract_zip(good_zip, dest)
    assert (dest / "scripts" / "hello.py").read_text(encoding="utf-8") == "print('ok')\n"

    # Traversal zip fails closed
    bad_rel = tmp_path / "bad_rel.zip"
    with zipfile.ZipFile(bad_rel, "w") as zf:
        zf.writestr("../escape.txt", "owned")
    with pytest.raises(ValueError, match="Unsafe ZIP entry"):
        safe_extract_zip(bad_rel, tmp_path / "bad_dest1")

    # Absolute path zip fails closed
    bad_abs = tmp_path / "bad_abs.zip"
    with zipfile.ZipFile(bad_abs, "w") as zf:
        zf.writestr("C:/Windows/System32/evil.dll", "owned")
    with pytest.raises(ValueError, match="Unsafe ZIP entry"):
        safe_extract_zip(bad_abs, tmp_path / "bad_dest2")

    # Symlink entry fails closed
    bad_sym = tmp_path / "bad_sym.zip"
    with zipfile.ZipFile(bad_sym, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(ValueError, match="symlink"):
        safe_extract_zip(bad_sym, tmp_path / "bad_dest3")


def test_detect_install_mode_variants(tmp_path: Path) -> None:
    git_dir = tmp_path / "git_repo"
    (git_dir / ".git").mkdir(parents=True)
    assert detect_install_mode(git_dir, platform_name="win32") == "git_dev"

    inno_dir = tmp_path / "inno_app"
    inno_dir.mkdir()
    (inno_dir / "unins000.exe").write_bytes(b"mz")
    assert detect_install_mode(inno_dir, platform_name="win32") == "inno_setup"

    portable_dir = tmp_path / "portable_app"
    portable_dir.mkdir()
    (portable_dir / "OMNI-VOICE.exe").write_bytes(b"mz")
    assert detect_install_mode(portable_dir, platform_name="win32") == "portable_zip"

    unix_dir = tmp_path / "unix_app"
    unix_dir.mkdir()
    assert detect_install_mode(unix_dir, platform_name="linux") == "unix_source"


async def test_updater_check_download_verify_and_tamper_rejection(tmp_path: Path) -> None:
    app_dir = tmp_path / "inno_install"
    data_dir = tmp_path / "data"
    app_dir.mkdir()
    data_dir.mkdir()
    (app_dir / "unins000.exe").write_bytes(b"mz")

    fake_exe_bytes = b"OMNI_VOICE_INSTALLER_PAYLOAD_2_10_0"
    real_sha = hashlib.sha256(fake_exe_bytes).hexdigest()
    tampered_sha = "0" * 64

    release_json = {
        "tag_name": "v2.10.0",
        "name": "OMNI-VOICE v2.10.0",
        "body": "## Release\n**Fixes** <script>alert(1)</script>",
        "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.10.0",
        "draft": False,
        "prerelease": False,
        "assets": [
            {
                "name": "omni-voice-windows-setup-2.10.0.exe",
                "size": len(fake_exe_bytes),
                "browser_download_url": (
                    "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/"
                    "download/v2.10.0/omni-voice-windows-setup-2.10.0.exe"
                ),
            },
            {
                "name": "SHA256SUMS.txt",
                "size": 100,
                "browser_download_url": (
                    "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/"
                    "download/v2.10.0/SHA256SUMS.txt"
                ),
            },
        ],
    }

    current_sums = f"{tampered_sha}  omni-voice-windows-setup-2.10.0.exe\n"
    redirect_evil = False

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/releases/latest"):
            return httpx.Response(200, json=release_json)
        if url.endswith("SHA256SUMS.txt"):
            return httpx.Response(200, text=current_sums)
        if url.endswith(".exe"):
            if redirect_evil:
                return httpx.Response(
                    302,
                    headers={"Location": "https://evil.example.com/payload.exe"},
                )
            return httpx.Response(200, content=fake_exe_bytes)
        return httpx.Response(404)

    launched: list[tuple[list[str], Path]] = []
    shutdowns: list[bool] = []
    transport = httpx.MockTransport(_handler)

    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
        svc = AppUpdaterService(
            current_version="2.9.1",
            app_root=app_dir,
            data_dir=data_dir,
            http_client=client,
            platform_name="win32",
            launcher_fn=lambda argv, cwd: launched.append((list(argv), cwd)),
            shutdown_fn=lambda: shutdowns.append(True),
        )
        status = await svc.check_for_updates(force=True)
        assert status.updateAvailable is True
        assert status.latestVersion == "2.10.0"
        assert "<script>" not in status.releaseNotes

        # 1. Tampered SHA-256 fails closed, deletes staging file, NEVER executes
        res_bad = await svc.run_install_pipeline()
        assert res_bad.state == "error"
        assert "sha-256" in (res_bad.error or "").lower()
        assert not launched
        assert list((data_dir / "updates").rglob("*.exe")) == []

        # 2. Malicious redirect fails closed
        current_sums = f"{real_sha}  omni-voice-windows-setup-2.10.0.exe\n"
        redirect_evil = True
        res_redir = await svc.run_install_pipeline()
        assert res_redir.state == "error"
        assert not launched

        # 3. Valid SHA-256 succeeds and passes explicit safe argv (no shell=True)
        redirect_evil = False
        res_ok = await svc.run_install_pipeline()
        assert res_ok.state == "applying"
        assert len(launched) == 1
        argv, _cwd = launched[0]
        assert argv[0].endswith("omni-voice-windows-setup-2.10.0.exe")
        assert "/SILENT" in argv
        assert "/NORESTART" in argv
        assert "/RESTARTAPPLICATIONS" in argv
        assert f"/DIR={app_dir}" in argv
        assert shutdowns == [True]


async def test_updater_git_dev_checkout_refuses_binary_overwrite(tmp_path: Path) -> None:
    dev_dir = tmp_path / "dev_repo"
    (dev_dir / ".git").mkdir(parents=True)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    svc = AppUpdaterService(
        current_version="2.9.1",
        app_root=dev_dir,
        data_dir=data_dir,
        platform_name="win32",
    )
    status = svc.status_snapshot()
    assert status.installMode == "git_dev"
    res = await svc.run_install_pipeline()
    assert res.state == "readonly_dev"
    assert res.errorCode == "DEV_CHECKOUT_READONLY"


async def test_updater_portable_zip_unwraps_single_top_level_folder(tmp_path: Path) -> None:
    app_dir = tmp_path / "portable_install"
    data_dir = tmp_path / "data"
    app_dir.mkdir()
    data_dir.mkdir()
    (app_dir / "OMNI-VOICE.exe").write_bytes(b"mz")

    zip_path = tmp_path / "portable.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("OMNI-VOICE/OMNI-VOICE.exe", b"new-exe")
        zf.writestr("OMNI-VOICE/Start Here.txt", "Open OMNI-VOICE.exe to start.\n")
        zf.writestr("OMNI-VOICE/Docs/How to Start.txt", "Simple guide.\n")
    zip_bytes = zip_path.read_bytes()
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()

    release_json = {
        "tag_name": "v2.10.1",
        "name": "OMNI-VOICE v2.10.1",
        "body": "Clean single OMNI-VOICE folder layout.",
        "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.10.1",
        "draft": False,
        "prerelease": False,
        "assets": [
            {
                "name": "omni-voice-windows-portable-2.10.1.zip",
                "size": len(zip_bytes),
                "browser_download_url": (
                    "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/"
                    "download/v2.10.1/omni-voice-windows-portable-2.10.1.zip"
                ),
            },
            {
                "name": "SHA256SUMS.txt",
                "size": 100,
                "browser_download_url": (
                    "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/"
                    "download/v2.10.1/SHA256SUMS.txt"
                ),
            },
        ],
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/releases/latest"):
            return httpx.Response(200, json=release_json)
        if url.endswith("SHA256SUMS.txt"):
            return httpx.Response(
                200, text=f"{zip_sha}  omni-voice-windows-portable-2.10.1.zip\n"
            )
        if url.endswith(".zip"):
            return httpx.Response(200, content=zip_bytes)
        return httpx.Response(404)

    launched: list[tuple[list[str], Path]] = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), follow_redirects=False
    ) as client:
        svc = AppUpdaterService(
            current_version="2.10.0",
            app_root=app_dir,
            data_dir=data_dir,
            http_client=client,
            platform_name="win32",
            launcher_fn=lambda argv, cwd: launched.append((list(argv), cwd)),
        )
        status = await svc.check_for_updates(force=True)
        assert status.updateAvailable is True
        res = await svc.run_install_pipeline()
        assert res.state == "applying"
        assert len(launched) == 1
        argv, _cwd = launched[0]
        staging_arg = argv[argv.index("-StagingDir") + 1]
        assert Path(staging_arg).name == "OMNI-VOICE"
        assert (Path(staging_arg) / "Start Here.txt").is_file()
        assert (Path(staging_arg) / "Docs" / "How to Start.txt").is_file()


def test_format_friendly_update_bullets_strips_jargon_and_caps_count() -> None:
    from core_hub.updater import format_friendly_update_bullets

    raw_notes = (
        "## What's Changed\n"
        "- feat(installer): keep all files in one clean OMNI-VOICE folder (#123)\n"
        "- fix(ui): update directly from inside the app without downloading again by @dev\n"
        "- `core_hub/updater.py` faster voice start on Windows 11\n"
        "Full Changelog: https://github.com/smukulsaini369090-hub/OMNI-VOICE/compare/v2.10.1...v2.10.2\n"
    )
    bullets = format_friendly_update_bullets(raw_notes)
    assert len(bullets) == 3
    assert "Keep all files in one clean OMNI-VOICE folder" in bullets[0]
    assert "feat(" not in bullets[0]
    assert "#123" not in bullets[0]
    assert "@dev" not in bullets[1]
    assert "core_hub/updater.py" not in bullets[2]
    assert all("Full Changelog" not in b for b in bullets)

    fallback = format_friendly_update_bullets("")
    assert len(fallback) >= 2


def test_apply_inno_update_ps1_parses_and_iss_enables_restart_applications() -> None:
    ps1_path = REPO_ROOT / "scripts" / "apply_inno_update.ps1"
    assert ps1_path.is_file(), "scripts/apply_inno_update.ps1 must exist"
    raw = ps1_path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "must not have UTF-8 BOM"
    text = raw.decode("utf-8")
    assert "&&" not in text
    assert "||" not in text
    for required in (
        "$ParentPid",
        "$InstallerExe",
        "$InstallDir",
        "$RelaunchExe",
        "/SILENT",
        "/CLOSEAPPLICATIONS",
    ):
        assert required in text

    iss_text = (REPO_ROOT / "installer" / "omni-voice-setup.iss").read_text(encoding="utf-8")
    assert "RestartApplications=yes" in iss_text

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe is not None:
        parse_cmd = (
            "$errs = $null; $tokens = $null; "
            "$null = [System.Management.Automation.Language.Parser]::ParseFile("
            f"'{ps1_path}', [ref]$tokens, [ref]$errs); "
            "if ($errs -and $errs.Count -gt 0) { exit 1 }"
        )
        proc = subprocess.run(  # noqa: S603
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", parse_cmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert proc.returncode == 0, f"PS parse failed: {proc.stderr}\n{proc.stdout}"


async def test_updater_inno_setup_uses_apply_inno_helper_when_present(tmp_path: Path) -> None:
    app_dir = tmp_path / "inno_with_helper"
    data_dir = tmp_path / "data"
    (app_dir / "scripts").mkdir(parents=True)
    data_dir.mkdir()
    (app_dir / "unins000.exe").write_bytes(b"mz")
    (app_dir / "OMNI-VOICE.exe").write_bytes(b"mz")
    (app_dir / "scripts" / "apply_inno_update.ps1").write_text("# helper\n", encoding="utf-8")

    payload = b"INNO_SETUP_2_10_2"
    sha = hashlib.sha256(payload).hexdigest()
    release_json = {
        "tag_name": "v2.10.2",
        "name": "OMNI-VOICE v2.10.2",
        "body": (
            "- Easier 1-click updates right inside OMNI-VOICE\n"
            "- App restarts automatically after updating"
        ),
        "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.10.2",
        "draft": False,
        "prerelease": False,
        "assets": [
            {
                "name": "omni-voice-windows-setup-2.10.2.exe",
                "size": len(payload),
                "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.2/omni-voice-windows-setup-2.10.2.exe",
            },
            {
                "name": "SHA256SUMS.txt",
                "size": 100,
                "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.2/SHA256SUMS.txt",
            },
        ],
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u.endswith("/releases/latest"):
            return httpx.Response(200, json=release_json)
        if u.endswith("SHA256SUMS.txt"):
            return httpx.Response(200, text=f"{sha}  omni-voice-windows-setup-2.10.2.exe\n")
        if u.endswith(".exe"):
            return httpx.Response(200, content=payload)
        return httpx.Response(404)

    launched: list[tuple[list[str], Path]] = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), follow_redirects=False
    ) as client:
        svc = AppUpdaterService(
            current_version="2.10.1",
            app_root=app_dir,
            data_dir=data_dir,
            http_client=client,
            platform_name="win32",
            launcher_fn=lambda argv, cwd: launched.append((list(argv), cwd)),
        )
        st = await svc.check_for_updates(force=True)
        assert st.updateAvailable is True
        assert len(st.releaseBullets) == 2
        res = await svc.run_install_pipeline()
        assert res.state == "applying"
        assert len(launched) == 1
        argv, _cwd = launched[0]
        assert any("apply_inno_update.ps1" in a for a in argv)
        assert "-InstallerExe" in argv
        assert "-RelaunchExe" in argv


def test_apply_portable_update_ps1_parses_and_preserves_user_data() -> None:
    ps1_path = REPO_ROOT / "scripts" / "apply_portable_update.ps1"
    assert ps1_path.is_file(), "scripts/apply_portable_update.ps1 must exist"
    raw = ps1_path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "must not have UTF-8 BOM"
    text = raw.decode("utf-8")
    assert "&&" not in text
    assert "||" not in text
    for preserved in (".env", "data", "certs", "models", "logs", ".venv"):
        assert preserved in text
    for param in ("$ParentPid", "$InstallDir", "$StagingDir", "$RelaunchExe"):
        assert param in text

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe is not None:
        parse_cmd = (
            "$errs = $null; $tokens = $null; "
            "$null = [System.Management.Automation.Language.Parser]::ParseFile("
            f"'{ps1_path}', [ref]$tokens, [ref]$errs); "
            "if ($errs -and $errs.Count -gt 0) { exit 1 }"
        )
        proc = subprocess.run(  # noqa: S603
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", parse_cmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert proc.returncode == 0, f"PS parse failed: {proc.stderr}\n{proc.stdout}"


def test_updater_and_audio_routing_api_auth_csp_and_zero_innerhtml(tmp_path: Path) -> None:
    from core_hub.app import create_app
    from core_hub.config import AudioProfile, HubSettings
    from core_hub.console import render_operator_console_html
    from core_hub.rate_limit import compute_script_csp_sources
    from fastapi.testclient import TestClient

    html = render_operator_console_html()
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "onclick=", "linear-gradient"):
        assert banned.lower() not in html.lower(), f"Forbidden token {banned!r} in console.py"
    for required_id in (
        'id="update-banner"',
        'id="update-install-btn"',
        'id="update-modal"',
        'id="update-modal-title"',
        'id="update-modal-bullets"',
        'id="update-modal-install-btn"',
        'id="update-modal-later-btn"',
        'id="ob-check-updates-btn"',
        'id="audio-auto-switch-select"',
        'id="audio-switch-toast"',
        'id="audio-switch-revert-btn"',
    ):
        assert required_id in html
    assert len(compute_script_csp_sources(html)) >= 1

    settings = HubSettings(
        local_only_mode=True,
        sqlite_db_path=tmp_path / "api.db",
        audit_log_path=tmp_path / "actions.jsonl",
        audio_profile=AudioProfile.LAPTOP_ECHO_SAFE,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        # Unauthenticated loopback calls with bogus token must be rejected
        bad_hdr = {"X-Omni-UI-Token": "invalid-token"}
        assert client.get("/api/updater/status", headers=bad_hdr).status_code == 401
        assert client.post("/api/updater/check", headers=bad_hdr).status_code == 401
        assert client.post("/api/updater/install", headers=bad_hdr).status_code == 401
        assert (
            client.put(
                "/api/settings/audio-routing",
                headers={**bad_hdr, "Content-Type": "application/json"},
                json={"autoSwitchPolicy": "ask"},
            ).status_code
            == 401
        )

        # Acquire valid UI session token from rendered console HTML
        tok = str(app.state.ui_session_token)
        good_hdr = {"X-Omni-UI-Token": tok, "Content-Type": "application/json"}

        r_status = client.get("/api/updater/status", headers=good_hdr)
        assert r_status.status_code == 200
        assert r_status.json()["installMode"] in {
            "inno_setup",
            "portable_zip",
            "git_dev",
            "unix_source",
        }

        # Strict extra="forbid" schema check
        r_bad_schema = client.post(
            "/api/updater/install",
            headers=good_hdr,
            json={"targetVersion": "2.10.0", "extraEvilField": 1},
        )
        assert r_bad_schema.status_code == 422

        # Audio routing policy toggle persists & validates
        r_pol = client.put(
            "/api/settings/audio-routing",
            headers=good_hdr,
            json={"autoSwitchPolicy": "ask"},
        )
        assert r_pol.status_code == 200
        assert r_pol.json()["autoSwitchPolicy"] == "ask"
        r_pol_bad = client.put(
            "/api/settings/audio-routing",
            headers=good_hdr,
            json={"autoSwitchPolicy": "invalid"},
        )
        assert r_pol_bad.status_code == 422
        r_rev = client.post("/api/settings/audio-routing/revert", headers=good_hdr)
        assert r_rev.status_code == 409

