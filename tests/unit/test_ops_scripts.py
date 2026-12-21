"""Unit tests for Phase 4 deployment scripts, .env.example, and PowerShell task script."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess  # noqa: S404
import sys
from pathlib import Path

import pytest
from core_hub.config import HubSettings
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key, pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID
from dotenv import dotenv_values
from shared_contracts.security_types import ALLOWED_LIVE_MODELS, BANNED_LIVE_MODELS

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)


def test_generate_dev_certs_imports_without_workspace_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    mod = importlib.import_module("scripts.generate_dev_certs")
    importlib.reload(mod)
    assert not (tmp_path / "certs").exists()


def test_generate_dev_certs_creates_valid_ca_and_server_chain(tmp_path: Path) -> None:
    from scripts.generate_dev_certs import generate_dev_certs

    out_dir = tmp_path / "dev-certs"
    bundle = generate_dev_certs(
        out_dir=out_dir,
        san_ips=["100.64.10.25"],
        san_dns=["hub.tailnet.ts.net"],
        include_android_client=False,
    )

    assert bundle.out_dir == out_dir
    assert bundle.ca_cert_path.is_file()
    assert bundle.ca_key_path.is_file()
    assert bundle.server_cert_path.is_file()
    assert bundle.server_key_path.is_file()
    assert bundle.client_cert_path is None
    assert bundle.client_key_path is None
    assert bundle.client_p12_path is None

    ca_cert = x509.load_pem_x509_certificate(bundle.ca_cert_path.read_bytes())
    server_cert = x509.load_pem_x509_certificate(bundle.server_cert_path.read_bytes())
    ca_key = load_pem_private_key(bundle.ca_key_path.read_bytes(), password=None)
    server_key = load_pem_private_key(bundle.server_key_path.read_bytes(), password=None)

    assert isinstance(ca_key, ec.EllipticCurvePrivateKey)
    assert isinstance(ca_key.curve, ec.SECP256R1)
    assert isinstance(server_key, ec.EllipticCurvePrivateKey)
    assert isinstance(server_key.curve, ec.SECP256R1)

    ca_pub = ca_cert.public_key()
    server_pub = server_cert.public_key()
    assert isinstance(ca_pub, ec.EllipticCurvePublicKey)
    assert isinstance(server_pub, ec.EllipticCurvePublicKey)
    assert ca_pub.public_numbers() == ca_key.public_key().public_numbers()
    assert server_pub.public_numbers() == server_key.public_key().public_numbers()

    ca_bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    server_bc = server_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert ca_bc.ca is True
    assert server_bc.ca is False

    eku = server_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku

    san = server_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_names = san.get_values_for_type(x509.DNSName)
    ip_addrs = san.get_values_for_type(x509.IPAddress)
    assert "localhost" in dns_names
    assert "hub.tailnet.ts.net" in dns_names
    assert ipaddress.IPv4Address("127.0.0.1") in ip_addrs
    assert ipaddress.IPv4Address("100.64.10.25") in ip_addrs

    server_cert.verify_directly_issued_by(ca_cert)
    sig_hash = server_cert.signature_hash_algorithm
    assert sig_hash is not None
    ca_pub.verify(server_cert.signature, server_cert.tbs_certificate_bytes, ec.ECDSA(sig_hash))


def test_generate_dev_certs_cli_and_android_client_pkcs12(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from scripts.generate_dev_certs import main

    out_dir = tmp_path / "android-certs"
    p12_pass = "dev-test-bundle-pass"
    exit_code = main(
        [
            "--out-dir",
            str(out_dir),
            "--san-ip",
            "100.100.1.5",
            "--san-dns",
            "omni-hub.local",
            "--android-client",
            "--p12-password",
            p12_pass,
            "--valid-days",
            "90",
        ]
    )
    assert exit_code == 0

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert Path(payload["outDir"]) == out_dir

    ca_cert = x509.load_pem_x509_certificate(Path(payload["caCert"]).read_bytes())
    client_cert = x509.load_pem_x509_certificate(Path(payload["clientCert"]).read_bytes())
    client_key = load_pem_private_key(Path(payload["clientKey"]).read_bytes(), password=None)

    client_cert.verify_directly_issued_by(ca_cert)
    eku = client_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku

    p12_bytes = Path(payload["clientP12"]).read_bytes()
    loaded_key, loaded_cert, loaded_cas = pkcs12.load_key_and_certificates(
        p12_bytes,
        p12_pass.encode("utf-8"),
    )
    assert isinstance(loaded_key, ec.EllipticCurvePrivateKey)
    assert isinstance(client_key, ec.EllipticCurvePrivateKey)
    assert (
        loaded_key.public_key().public_numbers()
        == client_key.public_key().public_numbers()
    )
    assert loaded_cert == client_cert
    assert ca_cert in loaded_cas


def test_generate_dev_certs_rejects_invalid_inputs(tmp_path: Path) -> None:
    from scripts.generate_dev_certs import generate_dev_certs

    with pytest.raises(ValueError, match="IP"):
        generate_dev_certs(out_dir=tmp_path, san_ips=["not-an-ip"])

    with pytest.raises(ValueError, match="DNS"):
        generate_dev_certs(out_dir=tmp_path, san_dns=["   "])

    with pytest.raises(ValueError, match="valid_days"):
        generate_dev_certs(out_dir=tmp_path, valid_days=0)


def test_env_example_parses_cleanly_with_allowed_models_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_example = REPO_ROOT / ".env.example"
    assert env_example.is_file(), ".env.example must exist at repository root"

    raw_text = env_example.read_text(encoding="utf-8")
    for banned in BANNED_LIVE_MODELS:
        assert banned not in raw_text, f"Banned model {banned!r} found in .env.example"
    for pattern in _SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like literal matched {pattern.pattern}"

    parsed = dotenv_values(env_example)
    expected_keys = {
        "GEMINI_API_KEY",
        "GEMINI_FAST_MODEL",
        "GEMINI_THINKING_MODEL",
        "LOCAL_ONLY_MODE",
        "OMNI_RTT_THRESHOLD_MS",
        "OMNI_RTT_CONSECUTIVE_SAMPLES",
        "OMNI_SQLITE_DB_PATH",
        "OMNI_AUDIT_LOG_PATH",
        "OMNI_MCP_BEARER_TOKEN",
        "OMNI_EPHEMERAL_TOKEN_TTL_S",
        "OMNI_PRIVACY_BLOCKED_PROCESSES",
        "OMNI_PRIVACY_BLOCKED_TITLE_REGEX",
        "OLLAMA_BASE_URL",
        "OLLAMA_MODEL",
        "WHISPER_MODEL_SIZE",
        "PIPER_MODEL_PATH",
    }
    assert expected_keys.issubset(parsed.keys())
    assert parsed["GEMINI_FAST_MODEL"] == ALLOWED_LIVE_MODELS[0]
    assert parsed["GEMINI_THINKING_MODEL"] == ALLOWED_LIVE_MODELS[1]

    for key, val in parsed.items():
        if val is not None:
            monkeypatch.setenv(key, val)

    settings = HubSettings.from_env()
    assert settings.primary_model == "gemini-3.8-live"
    assert settings.escalation_model == "gemini-3.8-live-extended-thinking"
    assert settings.local_only_mode is False


def _assert_ps1_parses_cleanly(ps1_path: Path, *, required: bool = True) -> None:
    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe is None:
        if required:
            pytest.skip("PowerShell executable not installed on host")
        return

    parse_cmd = (
        "$errors = $null; $tokens = $null; "
        f"$content = [System.IO.File]::ReadAllText('{ps1_path.as_posix()}'); "
        "[void][System.Management.Automation.Language.Parser]::ParseInput("
        "$content, [ref]$tokens, [ref]$errors); "
        "if ($errors.Count -gt 0) { "
        "$errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 "
        "}"
    )
    proc = subprocess.run(  # noqa: S603
        [ps_exe, "-NoProfile", "-NonInteractive", "-Command", parse_cmd],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"PowerShell syntax parse failed: {proc.stderr}\n{proc.stdout}"


def test_install_windows_task_ps1_parses_cleanly_with_powershell_parser() -> None:
    ps1_path = REPO_ROOT / "scripts" / "install_windows_task.ps1"
    assert ps1_path.is_file(), "scripts/install_windows_task.ps1 must exist"

    script_text = ps1_path.read_text(encoding="utf-8")
    for required_param in ("$Uninstall", "$TaskName", "$RepoRoot", "$PythonExe"):
        assert required_param in script_text
    assert "-ErrorAction Stop" in script_text
    assert "-EncodedCommand" not in script_text
    assert "Invoke-Expression" not in script_text
    for pattern in _SECRET_PATTERNS:
        assert not pattern.search(script_text)

    _assert_ps1_parses_cleanly(ps1_path)


async def test_health_check_masks_keys_and_verifies_subsystems(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from core_hub.key_manager import KeyProbeOutcome

    from scripts.health_check import run_health_check

    monkeypatch.delenv("LOCAL_ONLY_MODE", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEYS", raising=False)

    secret_candidate = "AIzaSyntheticHealthCheckSecretKey0000001234"
    typo_candidate = "AlzaSyntheticHealthCheckSecretKey0000001234"

    async def fake_probe(candidate: str) -> KeyProbeOutcome:
        if candidate == secret_candidate:
            return KeyProbeOutcome(ok=True, status_code=200, message="OK")
        return KeyProbeOutcome(ok=False, status_code=401, error_code="INVALID", permanent=True)

    async def fake_list_models(_api_key: str) -> list[dict[str, object]]:
        return [
            {"name": "models/gemini-3.8-live", "supported_actions": ["bidiGenerateContent"]},
            {
                "name": "models/gemini-3.8-live-extended-thinking",
                "supported_actions": ["bidiGenerateContent"],
            },
        ]

    async def fake_ollama_tags(_base_url: str) -> list[str]:
        return ["qwen2.5:3b"]

    report = await run_health_check(
        raw_keys=[typo_candidate],
        probe_fn=fake_probe,
        list_models_fn=fake_list_models,
        ollama_tags_fn=fake_ollama_tags,
        skip_windows_stdio_subprocess=False,
    )

    serialized = json.dumps(report)
    assert secret_candidate not in serialized
    assert typo_candidate not in serialized
    assert f"{secret_candidate[:6]}...{secret_candidate[-4:]}" in serialized
    assert report["gemini"]["selectedModel"] == "gemini-3.8-live"
    assert report["ollama"]["selectedModel"] == "qwen2.5:3b"
    assert report["windowsMcpSpoke"]["ok"] is True
    assert report["windowsMcpSpoke"]["toolCount"] == 21


def _assert_ps1_parse_file_clean(ps1_path: Path) -> None:
    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe is None:
        return
    parse_cmd = (
        "$errs = $null; $tokens = $null; "
        "$null = [System.Management.Automation.Language.Parser]::ParseFile("
        f"'{ps1_path}', [ref]$tokens, [ref]$errs); "
        "if ($errs -and $errs.Count -gt 0) { "
        "$errs | ForEach-Object { Write-Error $_.ToString() }; exit 1 "
        "}"
    )
    proc = subprocess.run(  # noqa: S603
        [ps_exe, "-NoProfile", "-NonInteractive", "-Command", parse_cmd],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"Parser::ParseFile failed: {proc.stderr}\n{proc.stdout}"


def test_start_omni_voice_ps1_tray_logging_token_safety_and_tray_fallback(
    tmp_path: Path,
) -> None:
    """start_omni_voice.ps1 avoids ephemeral token minting, logs -Tray stderr, and syncs 2.11.0."""
    ps1_path = REPO_ROOT / "start_omni_voice.ps1"
    raw_bytes = ps1_path.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), "start_omni_voice.ps1 must not have UTF-8 BOM"
    script_text = raw_bytes.decode("utf-8")

    assert "RandomNumberGenerator" not in script_text
    assert "read_persistent_bearer_token" in script_text
    assert "startup_error.log" in script_text
    assert "-RedirectStandardError" in script_text
    assert "&&" not in script_text
    _assert_ps1_parse_file_clean(ps1_path)

    tray_path = REPO_ROOT / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("omni_tray_ops_ver_test", tray_path)
    assert spec is not None and spec.loader is not None
    tray_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = tray_mod
    spec.loader.exec_module(tray_mod)
    assert tray_mod.resolve_local_tray_version(tmp_path / "missing_pyproject.toml") == "2.11.0"

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if sys.platform == "win32" and ps_exe is not None:
        sandbox = tmp_path / "ps_sandbox"
        (sandbox / ".venv" / "Scripts").mkdir(parents=True)
        (sandbox / "data").mkdir(parents=True)
        (sandbox / "core-hub" / "core_hub").mkdir(parents=True)
        (sandbox / "scripts").mkdir(parents=True)

        shutil.copy2(ps1_path, sandbox / "start_omni_voice.ps1")
        shutil.copy2(REPO_ROOT / ".venv" / "pyvenv.cfg", sandbox / ".venv" / "pyvenv.cfg")
        shutil.copy2(
            REPO_ROOT / ".venv" / "Scripts" / "python.exe",
            sandbox / ".venv" / "Scripts" / "python.exe",
        )

        sentinel_bytes = b"PERSISTED_PAIRING_TOKEN_BLOB_DO_NOT_OVERWRITE"
        (sandbox / "data" / "pairing_token.bin").write_bytes(sentinel_bytes)

        (sandbox / "core-hub" / "core_hub" / "__init__.py").write_text("", encoding="utf-8")
        (sandbox / "core-hub" / "core_hub" / "secret_store.py").write_text(
            (
                "import sys\n"
                "def read_persistent_bearer_token(_path):\n"
                "    sys.stderr.write('transient read failure\\n')\n"
                "    raise RuntimeError('transient dpapi read error')\n"
                "def load_or_create_persistent_bearer_token(_path):\n"
                "    raise AssertionError('must not overwrite existing pairing_token.bin')\n"
            ),
            encoding="utf-8",
        )
        (sandbox / "scripts" / "tray_app.py").write_text(
            (
                "import os, sys\n"
                "from pathlib import Path\n"
                "Path(__file__).resolve().parents[1].joinpath('observed_token.txt').write_text(\n"
                "    os.environ.get('OMNI_MCP_BEARER_TOKEN', ''), encoding='utf-8'\n"
                ")\n"
                "sys.stderr.write('SIMULATED_TRAY_BOOT_FAILURE_STDERR\\n')\n"
                "sys.stderr.flush()\n"
                "raise SystemExit(17)\n"
            ),
            encoding="utf-8",
        )

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = int(sock.getsockname()[1])

        clean_env = {k: v for k, v in os.environ.items() if k != "OMNI_MCP_BEARER_TOKEN"}
        clean_env["OMNI_SKIP_OLLAMA_START"] = "1"
        proc = subprocess.run(  # noqa: S603
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(sandbox / "start_omni_voice.ps1"),
                "-Tray",
                "-SkipHealthCheck",
                "-NoAudio",
                "-NoHud",
                "-Port",
                str(free_port),
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=25,
        )
        assert proc.returncode != 0
        assert (sandbox / "data" / "pairing_token.bin").read_bytes() == sentinel_bytes
        assert (sandbox / "observed_token.txt").read_text(encoding="utf-8") == ""
        err_log = sandbox / "logs" / "startup_error.log"
        assert err_log.is_file(), "logs/startup_error.log must be created on -Tray launch"
        combined = proc.stdout + "\n" + proc.stderr
        assert "startup_error.log" in combined
        assert "SIMULATED_TRAY_BOOT_FAILURE_STDERR" in combined
        assert "SIMULATED_TRAY_BOOT_FAILURE_STDERR" in err_log.read_text(encoding="utf-8")


def test_start_omni_voice_ps1_parses_cleanly_and_references_hub() -> None:
    ps1_path = REPO_ROOT / "start_omni_voice.ps1"
    assert ps1_path.is_file(), "start_omni_voice.ps1 must exist at repo root"

    script_text = ps1_path.read_text(encoding="utf-8")
    assert "scripts/health_check.py" in script_text or "health_check.py" in script_text
    assert "core_hub.app:create_app" in script_text
    assert "-ErrorAction Stop" in script_text
    for banned in BANNED_LIVE_MODELS:
        assert banned not in script_text
    for pattern in _SECRET_PATTERNS:
        assert not pattern.search(script_text)

    _assert_ps1_parses_cleanly(ps1_path)


async def test_build_windows_launcher_ps1_and_exe_self_check() -> None:
    ps1_path = REPO_ROOT / "scripts" / "build_windows_launcher.ps1"
    cs_path = REPO_ROOT / "scripts" / "OmniVoiceLauncher.cs"
    assert ps1_path.is_file(), "scripts/build_windows_launcher.ps1 must exist"
    assert cs_path.is_file(), "scripts/OmniVoiceLauncher.cs must exist"

    script_text = ps1_path.read_text(encoding="utf-8")
    assert "Invoke-Expression" not in script_text
    assert "-EncodedCommand" not in script_text
    assert "Start-Process" in script_text
    assert "-PassThru" in script_text
    assert ".ExitCode" in script_text
    assert "& $OutputExe --check" not in script_text
    for pattern in _SECRET_PATTERNS:
        assert not pattern.search(script_text)

    cs_text = cs_path.read_text(encoding="utf-8")
    assert "bootstrap_windows_install.ps1" in cs_text
    assert "MessageBoxButtons.YesNo" in cs_text

    _assert_ps1_parses_cleanly(ps1_path, required=False)

    launcher_exe = REPO_ROOT / "OMNI-VOICE.exe"
    if sys.platform == "win32" and launcher_exe.is_file():
        chk = await asyncio.create_subprocess_exec(
            str(launcher_exe),
            "--check",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(chk.communicate(), timeout=10.0)
        assert chk.returncode == 0, (
            f"OMNI-VOICE.exe --check failed: {stderr_b.decode()} {stdout_b.decode()}"
        )


def test_windows_setup_installer_iss_and_bootstrap_script_contract(tmp_path: Path) -> None:
    """Inno Setup .iss and PowerShell 5.1 bootstrapper maintain safe zero-admin install parity."""
    iss_path = REPO_ROOT / "installer" / "omni-voice-setup.iss"
    bootstrap_path = REPO_ROOT / "scripts" / "bootstrap_windows_install.ps1"
    assert iss_path.is_file(), "installer/omni-voice-setup.iss must exist"
    assert bootstrap_path.is_file(), "scripts/bootstrap_windows_install.ps1 must exist"

    iss_text = iss_path.read_text(encoding="utf-8")
    for required_directive in (
        "PrivilegesRequired=lowest",
        "RedirectionGuard=no",
        "AppendDefaultDirName=yes",
        "DefaultDirName={localappdata}\\OMNI-VOICE",
        "LicenseFile={#StageDir}\\Docs\\LICENSE",
        "[Messages]",
        "[Code]",
        "function EndsWithOmniFolder",
        "function EnsureOmniFolder",
        "procedure InitializeWizard",
        "function NextButtonClick",
        "x64compatible",
        "OutputBaseFilename=omni-voice-windows-setup-",
        "bootstrap_windows_install.ps1",
        "OMNI-VOICE.exe",
        "install_windows_task.ps1",
        'Name: "autostart"',
        "--loopback-only --no-tls",
        "[UninstallDelete]",
    ):
        assert required_directive in iss_text, f"Missing '{required_directive}' in .iss"

    rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "cache: gradle" not in rel_text, "release.yml must keep gradle cache disabled (VULN-04)"
    assert 'Remove-Item -Recurse -Force -LiteralPath (Join-Path $dst "android")' in rel_text, (
        "Windows portable-stage must exclude mcp-adapters/android source tree"
    )
    for required_rel in (
        'Join-Path $stage "Docs"',
        "How to Start.txt",
        "Start Here.txt",
        'Join-Path $zipRoot "OMNI-VOICE"',
        "Compress-Archive -Path $zipAppDir",
        "body_path: release_body.md",
        "generate_release_notes: false",
    ):
        assert required_rel in rel_text, f"Missing '{required_rel}' in release.yml"

    raw_bytes = bootstrap_path.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), (
        "bootstrap_windows_install.ps1 must not contain UTF-8 BOM"
    )
    boot_text = raw_bytes.decode("utf-8")
    assert "Invoke-Expression" not in boot_text
    assert "-EncodedCommand" not in boot_text
    assert "&&" not in boot_text
    assert "uv-x86_64-pc-windows-msvc.zip" in boot_text
    assert "setup_models.py" in boot_text
    assert "generate_dev_certs.py" in boot_text
    assert "--loopback-only" in boot_text
    assert "--no-tls" in boot_text
    assert "SkipCertTrust" in boot_text
    assert "$global:LASTEXITCODE = 0" in boot_text
    assert "Start-Process -FilePath $launcherExe" in boot_text
    assert ".ExitCode" in boot_text
    for pattern in _SECRET_PATTERNS:
        assert not pattern.search(boot_text)

    _assert_ps1_parses_cleanly(bootstrap_path, required=False)
    _assert_ps1_parse_file_clean(bootstrap_path)

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if sys.platform == "win32" and ps_exe is not None:
        sandbox = tmp_path / "installer_sandbox"
        (sandbox / "scripts").mkdir(parents=True)
        (sandbox / "logs").mkdir(parents=True)
        (sandbox / ".venv" / "Scripts").mkdir(parents=True)
        (sandbox / "models" / "openwakeword").mkdir(parents=True)

        shutil.copy2(bootstrap_path, sandbox / "scripts" / "bootstrap_windows_install.ps1")
        shutil.copy2(
            REPO_ROOT / ".venv" / "Scripts" / "python.exe",
            sandbox / ".venv" / "Scripts" / "python.exe",
        )
        shutil.copy2(REPO_ROOT / ".venv" / "pyvenv.cfg", sandbox / ".venv" / "pyvenv.cfg")
        (sandbox / ".env.example").write_text(
            "GEMINI_API_KEY=\nLOCAL_ONLY_MODE=false\n",
            encoding="utf-8",
        )
        (sandbox / "scripts" / "setup_models.py").write_text(
            "import json\nprint(json.dumps({'ready': True}))\n",
            encoding="utf-8",
        )
        (sandbox / "uv.bat").write_text(
            (
                "@echo off\n"
                "echo UV_CALL %* >> \"%~dp0uv_calls.log\"\n"
                "exit /b 0\n"
            ),
            encoding="utf-8",
        )

        # Preserve existing .env when already populated; seed cleanly when absent.
        proc = subprocess.run(  # noqa: S603
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(sandbox / "scripts" / "bootstrap_windows_install.ps1"),
                "-RepoRoot",
                str(sandbox),
                "-UvExecutable",
                str(sandbox / "uv.bat"),
                "-SkipModels",
                "-SkipCertTrust",
                "-NoLaunch",
                "-NonInteractive",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=25,
        )
        assert proc.returncode == 0, f"Bootstrap sandbox failed: {proc.stdout}\n{proc.stderr}"
        assert (sandbox / ".env").read_text(encoding="utf-8") == (
            "GEMINI_API_KEY=\nLOCAL_ONLY_MODE=false\n"
        )
        uv_log = (sandbox / "uv_calls.log").read_text(encoding="utf-8")
        assert "python install 3.12" in uv_log
        assert "sync --locked --no-dev" in uv_log
        assert (sandbox / "logs" / "installer_bootstrap.log").is_file()

        # Verify existing .env is NEVER overwritten on repair / upgrade run
        (sandbox / ".env").write_text(
            "GEMINI_API_KEY=USER_SAVED_DO_NOT_OVERWRITE\n",
            encoding="utf-8",
        )
        proc2 = subprocess.run(  # noqa: S603
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(sandbox / "scripts" / "bootstrap_windows_install.ps1"),
                "-RepoRoot",
                str(sandbox),
                "-UvExecutable",
                str(sandbox / "uv.bat"),
                "-SkipModels",
                "-SkipCertTrust",
                "-NoLaunch",
                "-NonInteractive",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=25,
        )
        assert proc2.returncode == 0
        assert (sandbox / ".env").read_text(encoding="utf-8") == (
            "GEMINI_API_KEY=USER_SAVED_DO_NOT_OVERWRITE\n"
        )

        # Reject non-GitHub untrusted uv download URL
        proc_bad_url = subprocess.run(  # noqa: S603
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(sandbox / "scripts" / "bootstrap_windows_install.ps1"),
                "-RepoRoot",
                str(sandbox),
                "-UvZipUrl",
                "http://evil.example.com/uv.zip",
                "-SkipModels",
                "-SkipCertTrust",
                "-NoLaunch",
                "-NonInteractive",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert proc_bad_url.returncode != 0


def _run_bootstrap_ps_harness(
    tmp_path: Path,
    script_name: str,
    harness_body: str,
    extra_env: dict[str, str] | None = None,
) -> dict[str, object]:
    """Run an isolated PowerShell 5.1 AST harness extracting helpers from bootstrap script."""
    if sys.platform != "win32":
        pytest.skip("Windows PowerShell bootstrap execution test requires win32")
    ps_exe = shutil.which("powershell") or shutil.which("pwsh")
    if ps_exe is None:
        pytest.skip("PowerShell executable not available")

    harness_ps1 = tmp_path / script_name
    harness_ps1.write_text(harness_body, encoding="utf-8")

    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)

    async def _invoke() -> tuple[int | None, bytes, bytes]:
        proc = await asyncio.create_subprocess_exec(
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(harness_ps1),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        return proc.returncode, out_b, err_b

    returncode, stdout_b, stderr_b = asyncio.run(_invoke())
    stdout = stdout_b.decode("utf-8", errors="replace")
    stderr = stderr_b.decode("utf-8", errors="replace")
    assert returncode == 0, f"Harness failed: stderr={stderr!r} stdout={stdout!r}"
    return dict(json.loads(stdout.strip().splitlines()[-1]))


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows PowerShell bootstrap execution test requires win32",
)
def test_bootstrap_install_uv_safely_isolates_winget_stdout_and_finds_winget_packages(
    tmp_path: Path,
) -> None:
    """Regression test: noisy winget stdout/stderr never corrupts $uvExe."""
    ps1_path = REPO_ROOT / "scripts" / "bootstrap_windows_install.ps1"
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    fake_local = tmp_path / "localappdata"
    fake_user = tmp_path / "userprofile"
    fake_repo = tmp_path / "repo"
    (fake_repo / "scripts").mkdir(parents=True)
    fake_local.mkdir()
    fake_user.mkdir()

    system_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
    system_exe = system_root / "System32" / "where.exe"
    assert system_exe.is_file()
    fake_uv_src = tmp_path / "uv_stub_src.exe"
    shutil.copyfile(system_exe, fake_uv_src)

    winget_pkg_rel = (
        r"Microsoft\WinGet\Packages"
        r"\astral-sh.uv_Microsoft.Winget.Source_8wekyb3d8bbwe"
    )
    winget_cmd = fake_bin / "winget.cmd"
    pkg_env_dir = f"%LOCALAPPDATA%\\{winget_pkg_rel}"
    winget_cmd.write_text(
        "@echo off\r\n"
        "echo Found uv [astral-sh.uv] Version 0.13.15\r\n"
        "echo This application is licensed to you by its owner.\r\n"
        "echo Third-party dependency check passed.\r\n"
        "echo Path environment variable modified; restart your shell.\r\n"
        "echo winget progress stderr notice 1>&2\r\n"
        f'if not exist "{pkg_env_dir}" mkdir "{pkg_env_dir}"\r\n'
        f'copy /Y "{fake_uv_src}" "{pkg_env_dir}\\uv.exe" >nul\r\n'
        f"echo Successfully installed {pkg_env_dir}\\uv.exe\r\n"
        "exit /b 0\r\n",
        encoding="ascii",
    )

    zip_url = (
        "https://github.com/astral-sh/uv/releases/latest/download/"
        "uv-x86_64-pc-windows-msvc.zip"
    )
    harness_body = f"""
$ErrorActionPreference = 'Stop'
$RepoRoot = '{fake_repo}'
function Write-BootstrapLog {{ param([string]$Message) }}

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    '{ps1_path}', [ref]$tokens, [ref]$errors
)
if ($errors.Count -gt 0) {{ throw "Parse error in bootstrap_windows_install.ps1" }}
$targetNames = @(
    'Refresh-SessionPath',
    'Test-AllowedUvDownloadUrl',
    'Resolve-UvExecutable',
    'Install-UvSafely'
)
$funcs = $ast.FindAll({{
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    ($targetNames -contains $node.Name)
}}, $true)
foreach ($fn in $funcs) {{ . ([scriptblock]::Create($fn.Extent.Text)) }}

function Get-Command {{
    param([string]$Name, [System.Management.Automation.ActionPreference]$ErrorAction)
    if ($Name -eq 'uv') {{ return $null }}
    if ($Name -eq 'winget') {{
        return (Microsoft.PowerShell.Core\\Get-Command -Name '{winget_cmd}' -ErrorAction Stop)
    }}
    return (Microsoft.PowerShell.Core\\Get-Command @PSBoundParameters)
}}

function Invoke-WebRequest {{
    throw "Unexpected network download in winget-success unit test"
}}

$res = Install-UvSafely -ZipUrl '{zip_url}'
$isSingleString = ($res -is [string])
$existsLeaf = ($isSingleString -and (Test-Path -LiteralPath $res -PathType Leaf))
@{{
    is_string = $isSingleString
    type_name = if ($null -eq $res) {{ 'null' }} else {{ $res.GetType().FullName }}
    value = [string]$res
    exists_leaf = $existsLeaf
}} | ConvertTo-Json -Compress
"""
    sys32 = str(system_root / "System32")
    data = _run_bootstrap_ps_harness(
        tmp_path,
        "harness.ps1",
        harness_body,
        extra_env={
            "LOCALAPPDATA": str(fake_local),
            "USERPROFILE": str(fake_user),
            "PATH": f"{fake_bin};{sys32}",
        },
    )
    expected_uv = fake_local / winget_pkg_rel / "uv.exe"
    assert data["is_string"] is True, f"Expected single [string], got {data}"
    val = str(data["value"])
    assert "Found uv" not in val, f"winget stdout leaked into $uvExe: {data}"
    assert data["exists_leaf"] is True, f"Returned path missing: {data}"
    assert Path(val).resolve() == expected_uv.resolve()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows PowerShell bootstrap execution test requires win32",
)
def test_bootstrap_resolve_uv_finds_winget_links_and_expands_env_path(
    tmp_path: Path,
) -> None:
    """Verify Refresh-SessionPath expands %ENV% and finds WinGet Links."""
    ps1_path = REPO_ROOT / "scripts" / "bootstrap_windows_install.ps1"
    fake_local = tmp_path / "localappdata"
    fake_user = tmp_path / "userprofile"
    fake_repo = tmp_path / "repo"
    links_dir = fake_local / "Microsoft" / "WinGet" / "Links"
    links_dir.mkdir(parents=True)
    fake_user.mkdir()
    fake_repo.mkdir()

    system_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
    system_exe = system_root / "System32" / "where.exe"
    link_uv = links_dir / "uv.exe"
    shutil.copyfile(system_exe, link_uv)

    harness_body = f"""
$ErrorActionPreference = 'Stop'
$RepoRoot = '{fake_repo}'
function Write-BootstrapLog {{ param([string]$Message) }}

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    '{ps1_path}', [ref]$tokens, [ref]$errors
)
$targetNames = @('Refresh-SessionPath', 'Resolve-UvExecutable')
$funcs = $ast.FindAll({{
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    ($targetNames -contains $node.Name)
}}, $true)
foreach ($fn in $funcs) {{ . ([scriptblock]::Create($fn.Extent.Text)) }}

function Get-Command {{
    param([string]$Name, [System.Management.Automation.ActionPreference]$ErrorAction)
    if ($Name -eq 'uv') {{ return $null }}
    return (Microsoft.PowerShell.Core\\Get-Command @PSBoundParameters)
}}

$env:PATH = '%OMNI_TEST_EXPAND_DIR%;' + $env:PATH
Refresh-SessionPath
$found = Resolve-UvExecutable
@{{
    path_has_expanded = ($env:PATH -like '*expanded_bin_sentinel*')
    found = [string]$found
}} | ConvertTo-Json -Compress
"""
    data = _run_bootstrap_ps_harness(
        tmp_path,
        "resolve_harness.ps1",
        harness_body,
        extra_env={
            "LOCALAPPDATA": str(fake_local),
            "USERPROFILE": str(fake_user),
            "OMNI_TEST_EXPAND_DIR": str(tmp_path / "expanded_bin_sentinel"),
        },
    )
    assert data["path_has_expanded"] is True
    assert Path(str(data["found"])).resolve() == link_uv.resolve()


def test_generate_dev_certs_runs_with_pythonpath_stripped(tmp_path: Path) -> None:
    """Subprocess invocation without PYTHONPATH resolves all 8 workspace packages cleanly."""
    script_path = REPO_ROOT / "scripts" / "generate_dev_certs.py"
    out_dir = tmp_path / "clean_certs"
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in {"PYTHONPATH", "PYTHONHOME"}
    }
    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(script_path), "--out-dir", str(out_dir)],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    payload = json.loads(proc.stdout)
    assert Path(payload["caCert"]).is_file()
    assert Path(payload["serverCert"]).is_file()
    assert Path(payload["serverKey"]).is_file()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows PowerShell bootstrap execution test requires win32",
)
def test_bootstrap_invoke_checked_native_resets_lastexitcode_and_logs_output(
    tmp_path: Path,
) -> None:
    """Invoke-CheckedNative clears stale $LASTEXITCODE and captures failing stdout/stderr."""
    ps1_path = REPO_ROOT / "scripts" / "bootstrap_windows_install.ps1"
    log_path = tmp_path / "installer_bootstrap.log"
    fail_cmd = tmp_path / "fail_native.cmd"
    fail_cmd.write_text(
        "@echo off\r\n"
        "echo NATIVE_STDOUT_DIAGNOSTIC\r\n"
        "echo NATIVE_STDERR_DIAGNOSTIC 1>&2\r\n"
        "exit /b 42\r\n",
        encoding="ascii",
    )
    ok_cmd = tmp_path / "ok_native.cmd"
    ok_cmd.write_text("@echo off\r\necho NATIVE_OK\r\nexit /b 0\r\n", encoding="ascii")

    harness_body = f"""
$ErrorActionPreference = 'Stop'
$bootstrapLog = '{log_path}'
function Write-BootstrapLog {{
    param([Parameter(Mandatory = $true)][string]$Message)
    Add-Content -LiteralPath $bootstrapLog -Value $Message -Encoding UTF8
}}

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    '{ps1_path}', [ref]$tokens, [ref]$errors
)
if ($errors.Count -gt 0) {{ throw 'Parse error in bootstrap_windows_install.ps1' }}
$funcs = $ast.FindAll({{
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Invoke-CheckedNative'
}}, $true)
foreach ($fn in $funcs) {{ . ([scriptblock]::Create($fn.Extent.Text)) }}

$global:LASTEXITCODE = 99
$okPassed = $true
try {{
    Invoke-CheckedNative -FilePath '{ok_cmd}' -FailureMessage 'ok_cmd should pass' -Quiet
}} catch {{
    $okPassed = $false
}}

$global:LASTEXITCODE = 0
$failThrew = $false
$failMsg = ''
try {{
    Invoke-CheckedNative -FilePath '{fail_cmd}' -FailureMessage 'fail_cmd failed' -Quiet
}} catch {{
    $failThrew = $true
    $failMsg = $_.Exception.Message
}}

@{{
    ok_passed = $okPassed
    fail_threw = $failThrew
    fail_msg = $failMsg
}} | ConvertTo-Json -Compress
"""
    data = _run_bootstrap_ps_harness(tmp_path, "checked_native_harness.ps1", harness_body)
    assert data["ok_passed"] is True, f"Stale LASTEXITCODE leaked: {data}"
    assert data["fail_threw"] is True, f"Failing native command did not throw: {data}"
    assert "42" in str(data["fail_msg"])
    assert log_path.is_file(), "Failing native command must log to installer_bootstrap.log"
    log_text = log_path.read_text(encoding="utf-8")
    assert "NATIVE_STDOUT_DIAGNOSTIC" in log_text
    assert "NATIVE_STDERR_DIAGNOSTIC" in log_text


def test_restore_classic_ui_ps1_parses_cleanly_and_scopes_to_4_ui_files() -> None:
    """restore_classic_ui.ps1 is PS 5.1 clean, BOM-free, and restores only the 4 UI files."""
    ps1_path = REPO_ROOT / "scripts" / "restore_classic_ui.ps1"
    assert ps1_path.is_file(), "scripts/restore_classic_ui.ps1 must exist"
    raw_bytes = ps1_path.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), "must not have UTF-8 BOM"
    text = raw_bytes.decode("utf-8")
    assert "&&" not in text
    assert "||" not in text
    assert "SupportsShouldProcess" in text
    assert "RebuildLauncher" in text
    assert "ui-classic-baseline" in text
    for ui_file in (
        "scripts/OmniVoiceLauncher.cs",
        "scripts/floating_hud.py",
        "core-hub/core_hub/console.py",
        "core-hub/core_hub/hud.py",
    ):
        assert ui_file in text
    assert "onboarding_tour.py" not in text
    _assert_ps1_parse_file_clean(ps1_path)


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows PowerShell bootstrap execution test requires win32",
)
def test_bootstrap_python_install_fallback_to_isolated_dir_and_sync_core_fallback(
    tmp_path: Path,
) -> None:
    """Fallback handles uv python install exit 2, broken cross-PC .venv, and offline-voice sync."""
    ps1_path = REPO_ROOT / "scripts" / "bootstrap_windows_install.ps1"
    sandbox = tmp_path / "resilient_sandbox"
    (sandbox / "scripts").mkdir(parents=True)
    (sandbox / "logs").mkdir(parents=True)
    (sandbox / ".venv" / "Scripts").mkdir(parents=True)
    fake_local = tmp_path / "fake_localappdata"
    fake_local.mkdir()

    shutil.copy2(ps1_path, sandbox / "scripts" / "bootstrap_windows_install.ps1")
    # Simulate stale cross-PC .venv pointing to missing Python home on PC #2
    (sandbox / ".venv" / "pyvenv.cfg").write_text(
        "home = C:\\Users\\OldPC_DoesNotExist\\AppData\\Roaming\\uv\\python\\cpython-3.12\n",
        encoding="utf-8",
    )
    (sandbox / ".venv" / "Scripts" / "python.exe").write_text("stale", encoding="utf-8")
    (sandbox / ".env").write_text("GEMINI_API_KEY=KEEP_ME\n", encoding="utf-8")
    (sandbox / "uv.bat").write_text(
        "@echo off\r\n"
        "echo UV_CALL %* >> \"%~dp0uv_calls.log\"\r\n"
        "if /I \"%1\"==\"python\" if /I \"%2\"==\"install\" goto :pyinstall\r\n"
        "if /I \"%1\"==\"sync\" goto :sync\r\n"
        "exit /b 0\r\n"
        ":pyinstall\r\n"
        "echo %* | find \"--install-dir\" >nul\r\n"
        "if errorlevel 1 (\r\n"
        "  echo os error 448: untrusted mount point 1>&2\r\n"
        "  exit /b 2\r\n"
        ")\r\n"
        "exit /b 0\r\n"
        ":sync\r\n"
        "echo %* | find \"offline-voice\" >nul\r\n"
        "if not errorlevel 1 (\r\n"
        "  echo simulated offline-voice wheel failure 1>&2\r\n"
        "  exit /b 2\r\n"
        ")\r\n"
        "if not exist \"%~dp0.venv\\Scripts\" mkdir \"%~dp0.venv\\Scripts\"\r\n"
        f'copy /Y "{REPO_ROOT / ".venv" / "Scripts" / "python.exe"}" '
        "\"%~dp0.venv\\Scripts\\python.exe\" >nul\r\n"
        f'copy /Y "{REPO_ROOT / ".venv" / "pyvenv.cfg"}" '
        "\"%~dp0.venv\\pyvenv.cfg\" >nul\r\n"
        "exit /b 0\r\n",
        encoding="ascii",
    )

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    assert ps_exe is not None
    env = os.environ.copy()
    env["LOCALAPPDATA"] = str(fake_local)
    proc = subprocess.run(  # noqa: S603
        [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(sandbox / "scripts" / "bootstrap_windows_install.ps1"),
            "-RepoRoot",
            str(sandbox),
            "-UvExecutable",
            str(sandbox / "uv.bat"),
            "-SkipModels",
            "-SkipCertTrust",
            "-NoLaunch",
            "-NonInteractive",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    uv_calls = (sandbox / "uv_calls.log").read_text(encoding="utf-8")
    assert "--install-dir" in uv_calls
    assert "--no-bin" in uv_calls
    assert "--no-registry" in uv_calls
    assert "--reinstall" in uv_calls
    assert "sync --locked --no-dev --python 3.12" in uv_calls
    assert (sandbox / ".env").read_text(encoding="utf-8") == "GEMINI_API_KEY=KEEP_ME\n"
    log_text = (sandbox / "logs" / "installer_bootstrap.log").read_text(encoding="utf-8")
    assert "isolated local directory" in log_text.lower()
    assert "recreating" in log_text.lower()
    assert "core dependencies" in log_text.lower()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows PowerShell bootstrap execution test requires win32",
)
def test_bootstrap_python_install_falls_back_to_system_python_312(
    tmp_path: Path,
) -> None:
    """When both uv python install attempts fail, reuse an existing system Python 3.12."""
    ps1_path = REPO_ROOT / "scripts" / "bootstrap_windows_install.ps1"
    sandbox = tmp_path / "sys_py_sandbox"
    (sandbox / "scripts").mkdir(parents=True)
    (sandbox / "logs").mkdir(parents=True)
    (sandbox / ".venv" / "Scripts").mkdir(parents=True)
    fake_local = tmp_path / "fake_localappdata"
    fake_local.mkdir()

    shutil.copy2(ps1_path, sandbox / "scripts" / "bootstrap_windows_install.ps1")
    shutil.copy2(
        REPO_ROOT / ".venv" / "Scripts" / "python.exe",
        sandbox / ".venv" / "Scripts" / "python.exe",
    )
    shutil.copy2(REPO_ROOT / ".venv" / "pyvenv.cfg", sandbox / ".venv" / "pyvenv.cfg")
    system_py = Path(sys.executable).resolve()
    (sandbox / "uv.bat").write_text(
        "@echo off\r\n"
        "echo UV_CALL %* >> \"%~dp0uv_calls.log\"\r\n"
        "if \"%1\"==\"python\" if \"%2\"==\"install\" (\r\n"
        "  echo simulated uv python install failure 1>&2\r\n"
        "  exit /b 2\r\n"
        ")\r\n"
        "if \"%1\"==\"python\" if \"%2\"==\"find\" (\r\n"
        f"  echo {system_py}\r\n"
        "  exit /b 0\r\n"
        ")\r\n"
        "exit /b 0\r\n",
        encoding="ascii",
    )

    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    assert ps_exe is not None
    env = os.environ.copy()
    env["LOCALAPPDATA"] = str(fake_local)
    proc = subprocess.run(  # noqa: S603
        [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(sandbox / "scripts" / "bootstrap_windows_install.ps1"),
            "-RepoRoot",
            str(sandbox),
            "-UvExecutable",
            str(sandbox / "uv.bat"),
            "-SkipModels",
            "-SkipCertTrust",
            "-NoLaunch",
            "-NonInteractive",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    uv_calls = (sandbox / "uv_calls.log").read_text(encoding="utf-8")
    assert "python find 3.12 --no-managed-python" in uv_calls
    assert str(system_py) in uv_calls
    log_text = (sandbox / "logs" / "installer_bootstrap.log").read_text(encoding="utf-8")
    assert "system python 3.12" in log_text.lower()


def test_tray_stops_watchdog_when_hub_update_is_applying(tmp_path: Path) -> None:
    """Tray syncs Hub updater status, notifies cleanly once, and stops watchdog on 'applying'."""
    tray_path = REPO_ROOT / "scripts" / "tray_app.py"
    spec = importlib.util.spec_from_file_location("omni_tray_updater_sync_test", tray_path)
    assert spec is not None and spec.loader is not None
    tray_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = tray_mod
    spec.loader.exec_module(tray_mod)

    notices: list[tuple[str, str]] = []

    class _FakeIcon:
        title = ""
        icon = None

        def update_menu(self) -> None:
            return None

        def notify(self, msg: str, title: str) -> None:
            notices.append((title, msg))

        def stop(self) -> None:
            return None

    class _FakeClient:
        def __init__(self, updater_payload: dict[str, object]) -> None:
            self.payload = updater_payload

        def fetch_health(self) -> dict[str, object]:
            return {"status": "ok", "fsmState": "IDLE_WAKEWORD", "listeningMode": "wake_word"}

        def get_updater_status(self) -> dict[str, object]:
            return dict(self.payload)

        def close(self) -> None:
            return None

    app = tray_mod.OmniTrayApplication(
        hub_url="http://127.0.0.1:8765",
        client=_FakeClient(
            {
                "state": "update_available",
                "updateAvailable": True,
                "latestVersion": "2.10.2",
                "tagName": "v2.10.2",
                "releaseUrl": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.10.2",
                "releaseBullets": ["Cleaner 1-click updates right inside OMNI-VOICE."],
            }
        ),
        watchdog_enabled=True,
        update_installer=lambda: True,
        installed_version="2.10.1",
    )
    app._icon = _FakeIcon()
    app._sync_hub_updater_status()
    assert len(notices) == 1
    assert "2.10.2" in notices[0][0]
    assert "Install v2.10.2" in app.update_menu_label()

    # Duplicate sync for same version must not re-spam tray balloon notification
    app._sync_hub_updater_status()
    assert len(notices) == 1

    # When update reaches 'applying', watchdog shuts down Tray cleanly without respawning Hub
    app._client.payload = {"state": "applying", "latestVersion": "2.10.2"}
    app._sync_hub_updater_status()
    assert app._watchdog_enabled is False
    assert app._stop_event.is_set() is True




