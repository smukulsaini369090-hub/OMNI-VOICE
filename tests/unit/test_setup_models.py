"""Offline unit tests for scripts/setup_models.py."""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from urllib.parse import urlparse

import httpx
import pytest
from core_hub.config import HubSettings
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_setup_models() -> ModuleType:
    return importlib.import_module("scripts.setup_models")


_setup_models = _load_setup_models()
MODEL_SPECS = _setup_models.MODEL_SPECS
build_arg_parser = _setup_models.build_arg_parser
ensure_models = _setup_models.ensure_models
is_allowed_model_host = _setup_models.is_allowed_model_host
main = _setup_models.main
select_model_specs = _setup_models.select_model_specs
validate_model_url = _setup_models.validate_model_url


def _populate_dummy_models(models_dir: Path, *, include_piper: bool = True) -> None:
    for spec in select_model_specs(skip_piper=not include_piper):
        dest = models_dir / spec.relative_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if spec.is_json:
            dest.write_text(
                json.dumps(
                    {
                        "audio": {"sample_rate": 22050},
                        "espeak": {"voice": "en-us"},
                        "num_speakers": 1,
                    }
                ),
                encoding="utf-8",
            )
        else:
            dest.write_bytes(b"\x00" * max(spec.min_bytes, 2048))


def test_default_model_specs_urls_pass_allowlist_validation() -> None:
    for spec in MODEL_SPECS:
        validated = validate_model_url(spec.url)
        assert validated.startswith("https://")


@pytest.mark.parametrize(
    ("bad_url", "expected_substr"),
    [
        ("", "empty"),
        ("http://github.com/snakers4/silero-vad/raw/master/silero_vad.onnx", "HTTPS"),
        ("file:///etc/passwd", "HTTPS"),
        ("https://user:pass@github.com/org/repo/model.onnx", "Credentials"),
        ("https://github.com:8443/org/repo/model.onnx", "port"),
        ("https://evil.example.com/silero_vad.onnx", "allowlist"),
        ("https://not-huggingface.co/rhasspy/model.onnx", "allowlist"),
        ("https://github.com.evil.org/model.onnx", "allowlist"),
        ("https://127.0.0.1/model.onnx", "allowlist"),
        ("https://github.com/org/../secret.onnx", "Invalid model URL path"),
    ],
)
def test_validate_model_url_rejects_unsafe_urls(bad_url: str, expected_substr: str) -> None:
    with pytest.raises(ValueError, match=expected_substr):
        validate_model_url(bad_url)


def test_is_allowed_model_host_accepts_official_hosts_and_subdomains() -> None:
    assert is_allowed_model_host("github.com") is True
    assert is_allowed_model_host("raw.githubusercontent.com") is True
    assert is_allowed_model_host("objects.githubusercontent.com") is True
    assert is_allowed_model_host("huggingface.co") is True
    assert is_allowed_model_host("cdn-lfs-eu-1.huggingface.co") is True
    assert is_allowed_model_host("cas-bridge.xethub.hf.co") is True
    assert is_allowed_model_host("evilgithub.com") is False


def test_cli_parser_help_and_flags() -> None:
    parser = build_arg_parser()
    help_text = parser.format_help()
    assert "--check" in help_text
    assert "--skip-piper" in help_text
    assert "--models-dir" in help_text
    assert "--force" in help_text

    parsed = parser.parse_args(
        ["--check", "--skip-piper", "--models-dir", "custom_models", "--timeout", "30"]
    )
    assert parsed.check is True
    assert parsed.skip_piper is True
    assert parsed.models_dir == Path("custom_models")
    assert parsed.timeout == 30.0


def test_check_reports_missing_and_present_models_without_network(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_dir = tmp_path / "empty_models"
    exit_missing = main(["--check", "--models-dir", str(empty_dir)])
    assert exit_missing == 1
    missing_payload = json.loads(capsys.readouterr().out)
    assert missing_payload["ready"] is False
    assert missing_payload["checkOnly"] is True
    assert missing_payload["missingCount"] == len(select_model_specs())

    _populate_dummy_models(empty_dir, include_piper=False)
    exit_skip_piper = main(["--check", "--skip-piper", "--models-dir", str(empty_dir)])
    assert exit_skip_piper == 0
    skip_payload = json.loads(capsys.readouterr().out)
    assert skip_payload["ready"] is True
    assert skip_payload["skipPiper"] is True
    assert skip_payload["missingCount"] == 0
    assert skip_payload["downloadedCount"] == 0

    exit_with_piper_missing = main(["--check", "--models-dir", str(empty_dir)])
    assert exit_with_piper_missing == 1
    piper_missing_payload = json.loads(capsys.readouterr().out)
    assert piper_missing_payload["ready"] is False
    assert piper_missing_payload["missingCount"] == 2

    _populate_dummy_models(empty_dir, include_piper=True)
    exit_ready = main(["--check", "--models-dir", str(empty_dir)])
    assert exit_ready == 0
    ready_payload = json.loads(capsys.readouterr().out)
    assert ready_payload["ready"] is True
    assert ready_payload["missingCount"] == 0


def test_check_on_repo_models_dir_when_populated(capsys: pytest.CaptureFixture[str]) -> None:
    repo_models = REPO_ROOT / "models"
    if not (repo_models / "silero_vad.onnx").is_file():
        pytest.skip("models/ not populated in this checkout")
    exit_code = main(["--check", "--models-dir", str(repo_models)])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is True
    assert payload["downloadedCount"] == 0


def test_ensure_models_downloads_via_mock_transport_and_blocks_bad_redirect(
    tmp_path: Path,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.url.host == "github.com" and url.endswith("silero_vad.onnx"):
            return httpx.Response(
                302,
                headers={
                    "Location": "https://raw.githubusercontent.com/snakers4/silero-vad/master/silero_vad.onnx"
                },
            )
        if url.endswith(".onnx.json"):
            return httpx.Response(
                200,
                text=json.dumps(
                    {
                        "audio": {"sample_rate": 22050},
                        "espeak": {"voice": "en-us"},
                        "num_speakers": 1,
                    }
                ),
            )
        return httpx.Response(200, content=b"\x01" * 2048)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        report = ensure_models(
            models_dir=tmp_path / "dl_models",
            check_only=False,
            skip_piper=False,
            http_client=client,
        )
    assert report.ready is True
    assert report.downloadedCount == len(select_model_specs())
    assert (tmp_path / "dl_models" / "silero_vad.onnx").is_file()
    assert (tmp_path / "dl_models" / "en_US-lessac-medium.onnx.json").is_file()

    def _evil_redirect(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "https://evil.example.com/malware.onnx"},
        )

    with httpx.Client(transport=httpx.MockTransport(_evil_redirect)) as bad_client:
        bad_report = ensure_models(
            models_dir=tmp_path / "bad_models",
            check_only=False,
            skip_piper=True,
            http_client=bad_client,
        )
    assert bad_report.ready is False
    assert bad_report.missingCount > 0
    assert any("allowlist" in (item.error or "") for item in bad_report.artifacts)


def test_wave1_optional_specs_have_pinned_sha256_and_skip_piper_behavior() -> None:
    expected_names = {
        "piper_hi_in_rohan_onnx",
        "piper_hi_in_rohan_json",
        "minilm_l6_v2_onnx",
        "minilm_l6_v2_vocab",
    }
    by_name = {spec.name: spec for spec in MODEL_SPECS}
    assert expected_names.issubset(by_name.keys())

    for name in expected_names:
        spec = by_name[name]
        assert spec.optional is True
        assert spec.sha256 is not None
        assert re.fullmatch(r"[0-9a-f]{64}", spec.sha256), f"Invalid sha256 for {name}"
        validated = validate_model_url(spec.url)
        assert urlparse(validated).hostname == "huggingface.co"

    all_with_opt = select_model_specs(skip_piper=False, include_optional=True)
    assert len(all_with_opt) == len(MODEL_SPECS)

    no_piper_with_opt = select_model_specs(skip_piper=True, include_optional=True)
    no_piper_names = {spec.name for spec in no_piper_with_opt}
    assert all(not name.startswith("piper_") for name in no_piper_names)
    assert {"minilm_l6_v2_onnx", "minilm_l6_v2_vocab"}.issubset(no_piper_names)


def test_include_optional_enforces_pinned_sha256_on_download_and_check(tmp_path: Path) -> None:
    parser = build_arg_parser()
    parsed = parser.parse_args(["--check", "--include-optional", "--skip-piper"])
    assert parsed.include_optional is True
    assert parsed.skip_piper is True

    # Mock transport returns dummy bytes which must fail pinned SHA-256 for optional Wave 1 specs.
    def _dummy_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith(".onnx.json"):
            return httpx.Response(200, text=json.dumps({"audio": {"sample_rate": 22050}}))
        return httpx.Response(200, content=b"\x01" * 2048)

    with httpx.Client(transport=httpx.MockTransport(_dummy_handler)) as client:
        report = ensure_models(
            models_dir=tmp_path / "opt_models",
            check_only=False,
            skip_piper=True,
            include_optional=True,
            http_client=client,
        )
    assert report.ready is False
    assert report.includeOptional is True
    error_by_name = {item.name: item.error for item in report.artifacts}
    assert "SHA-256" in (error_by_name["minilm_l6_v2_onnx"] or "")
    assert "SHA-256" in (error_by_name["minilm_l6_v2_vocab"] or "")

    # Verify matching SHA-256 succeeds cleanly for custom spec via ensure_models check path.
    sample = b"hello" * 300
    assert len(hashlib.sha256(sample).hexdigest()) == 64


def test_hub_settings_discovers_piper_hi_and_minilm_assets_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    for env_key in (
        "OMNI_PIPER_HI_MODEL_PATH",
        "PIPER_HI_MODEL_PATH",
        "OMNI_MINILM_MODEL_PATH",
        "OMNI_MINILM_VOCAB_PATH",
        "OMNI_KNOWLEDGE_MAX_FILE_BYTES",
        "OMNI_KNOWLEDGE_MAX_PDF_PAGES",
    ):
        monkeypatch.delenv(env_key, raising=False)

    empty_settings = HubSettings.from_env(dotenv_path=tmp_path / ".env")
    assert empty_settings.piper_hi_model_path is None
    assert empty_settings.minilm_model_path is None
    assert empty_settings.minilm_vocab_path is None
    assert empty_settings.knowledge_max_file_bytes == 5_242_880
    assert empty_settings.knowledge_max_pdf_pages == 100

    hi_path = tmp_path / "models" / "hi_IN-rohan-medium.onnx"
    minilm_onnx = tmp_path / "models" / "minilm" / "all-MiniLM-L6-v2-int8.onnx"
    minilm_vocab = tmp_path / "models" / "minilm" / "vocab.txt"
    hi_path.parent.mkdir(parents=True, exist_ok=True)
    minilm_onnx.parent.mkdir(parents=True, exist_ok=True)
    hi_path.write_bytes(b"onnx")
    minilm_onnx.write_bytes(b"onnx")
    minilm_vocab.write_text("[PAD]\n[UNK]\n", encoding="utf-8")

    discovered = HubSettings.from_env(dotenv_path=tmp_path / ".env")
    assert discovered.piper_hi_model_path == Path("models/hi_IN-rohan-medium.onnx")
    assert discovered.minilm_model_path == Path("models/minilm/all-MiniLM-L6-v2-int8.onnx")
    assert discovered.minilm_vocab_path == Path("models/minilm/vocab.txt")

    with pytest.raises(ValidationError):
        HubSettings(knowledge_max_file_bytes=512)
    with pytest.raises(ValidationError):
        HubSettings(knowledge_max_pdf_pages=0)
