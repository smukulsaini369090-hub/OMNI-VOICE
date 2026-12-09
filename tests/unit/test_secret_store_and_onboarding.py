"""TDD tests for Deliverable 1: EncryptedSecretVault, onboarding API, and audio defaults."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, cast

from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.key_manager import ApiKeyManager, KeyProbeOutcome
from core_hub.live_client import LiveSessionClient
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.model_router import ModelCapability
from core_hub.orchestrator import OmniOrchestrator
from core_hub.secret_store import EncryptedSecretVault
from fastapi.testclient import TestClient
from shared_contracts import OsPlatform


class _MockLive(LiveSessionClient):
    def __init__(self) -> None:
        self._connected = False
        self._active_model: str | None = "gemini-3.8-live"

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def active_model(self) -> str | None:
        return self._active_model

    async def connect(self, **_kwargs: Any) -> None:
        self._connected = True

    async def close(self) -> None:
        self._connected = False


def _build_onboarding_test_orchestrator(
    tmp_path: Path,
    *,
    env_keys: tuple[str, ...] = (),
    valid_probe_keys: set[str] | None = None,
) -> OmniOrchestrator:
    vault_path = tmp_path / "vault.bin"
    vault = EncryptedSecretVault(vault_path, backend="aesgcm")
    allowed = set(valid_probe_keys or set())

    async def _probe(key: str) -> KeyProbeOutcome:
        if key in allowed:
            return KeyProbeOutcome(ok=True, status_code=200, message="OK")
        return KeyProbeOutcome(
            ok=False,
            status_code=400,
            error_code="API_KEY_INVALID",
            message="Invalid API key",
            permanent=True,
        )

    settings = HubSettings(
        host_platform=OsPlatform.WINDOWS,
        sqlite_db_path=tmp_path / "omni_onboarding.db",
        secret_vault_path=vault_path,
        gemini_api_keys=env_keys,
        auto_register_host_spoke=False,
        auto_connect_live=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
        enable_background_triage=False,
    )
    km = ApiKeyManager(raw_keys=list(env_keys), probe_fn=_probe, vault=vault)
    return OmniOrchestrator(
        settings=settings,
        key_manager=km,
        live_client=_MockLive(),
        memory_store=AsyncSQLiteMemoryStore(settings.sqlite_db_path),
    )


def test_encrypted_secret_vault_roundtrip_masking_and_tamper_rejection(tmp_path: Path) -> None:
    """Vault encrypts keys (AES-GCM & DPAPI), masks previews, and rejects tampering."""
    vault_path = tmp_path / "vault.bin"
    posix_vault = EncryptedSecretVault(vault_path, backend="aesgcm")

    raw_typo = "AlzaSyTestSecretKeyValue1234567890"
    preview = posix_vault.add_key(raw_typo, label="Primary")
    assert preview.masked_key == "AIzaSy...7890"
    assert preview.key_id
    assert "Alza" not in preview.masked_key

    # Plaintext key must never appear anywhere on disk
    disk_bytes = vault_path.read_bytes()
    assert b"AIzaSyTestSecretKeyValue1234567890" not in disk_bytes
    assert b"7890" not in disk_bytes

    # Reload from fresh instance
    reloaded = EncryptedSecretVault(vault_path, backend="aesgcm")
    assert reloaded.get_raw_keys() == ["AIzaSyTestSecretKeyValue1234567890"]
    previews = reloaded.list_entries()
    assert len(previews) == 1
    assert previews[0].masked_key == "AIzaSy...7890"

    if sys.platform != "win32":
        mode = os.stat(vault_path).st_mode & 0o777
        assert mode == 0o600

    assert posix_vault.delete_key("missing") is False

    # Tampered ciphertext must fail closed cleanly
    corrupted = bytearray(disk_bytes)
    corrupted[-5] ^= 0xFF
    vault_path.write_bytes(bytes(corrupted))
    try:
        reloaded.get_raw_keys()
        raise AssertionError("Expected ValueError on tampered vault blob")
    except ValueError:
        pass

    # Native Windows DPAPI verification on Windows hosts
    if sys.platform == "win32":
        dpapi_path = tmp_path / "dpapi_vault.bin"
        dpapi_vault = EncryptedSecretVault(dpapi_path, backend="dpapi")
        dpapi_prev = dpapi_vault.add_key("AIzaSyDpapiKeySample000011112222", label="WinDPAPI")
        assert dpapi_prev.masked_key == "AIzaSy...2222"
        assert b"AIzaSyDpapiKeySample000011112222" not in dpapi_path.read_bytes()
        dpapi_reloaded = EncryptedSecretVault(dpapi_path, backend="dpapi")
        assert dpapi_reloaded.get_raw_keys() == ["AIzaSyDpapiKeySample000011112222"]
        assert dpapi_reloaded.delete_key(dpapi_prev.key_id) is True
        assert dpapi_reloaded.get_raw_keys() == []


def test_onboarding_api_validate_save_delete_and_audio_defaults(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Onboarding API validates probes, masks saved keys, and persists audio defaults."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEYS", raising=False)
    valid_key = "AIzaSyValidOnboardingKey99887766"
    invalid_key = "AIzaSyBrokenOnboardingKey00112233"
    orch = _build_onboarding_test_orchestrator(tmp_path, valid_probe_keys={valid_key})

    async def _fake_discover(*, force: bool = False, raise_on_error: bool = False):
        _ = force, raise_on_error
        return [
            ModelCapability(
                model_id="gemini-3.8-live",
                priority_tier=1,
                supports_bidi=True,
                supports_thinking=False,
            )
        ]

    monkeypatch.setattr(orch.model_router, "discover_models", _fake_discover)
    monkeypatch.setattr(orch.model_router, "select_ollama_model", lambda: "qwen2.5:3b")
    _ = cast(Any, orch)

    async def _fake_tags(_url: str = "") -> list[str]:
        return ["qwen2.5:3b"]

    class _FakeProbe:
        audio_available = True
        input_devices = ["Mic Array", "USB Headset Mic"]
        output_devices = ["Laptop Speakers", "USB Headset"]
        default_input = "Mic Array"
        default_output = "Laptop Speakers"
        error = None

    monkeypatch.setattr("core_hub.app.probe_audio_devices", lambda: _FakeProbe())
    monkeypatch.setattr("core_hub.app.default_fetch_ollama_tags", _fake_tags)

    app = create_app(
        settings=orch.settings,
        orchestrator=orch,
        dotenv_path=tmp_path / ".env",
        probe_keys_on_start=False,
    )

    with TestClient(app) as client:
        # Initial status with 0 keys -> needsOnboarding True
        st = client.get("/api/onboarding/status")
        assert st.status_code == 200
        st_json = st.json()
        assert st_json["needsOnboarding"] is True
        assert st_json["keys"]["totalKeys"] == 0
        assert "Mic Array" in st_json["audio"]["inputDevices"]
        assert st_json["localAi"]["ollamaAvailable"] is True
        assert "qwen2.5:3b" in st_json["localAi"]["ollamaModels"]

        # Cross-origin blocked (CSRF defense)
        csrf_bad = client.post(
            "/api/onboarding/keys/validate-and-save",
            headers={"Origin": "https://evil.example"},
            json={"apiKey": valid_key},
        )
        assert csrf_bad.status_code == 403

        # Invalid key fails closed with 422 and is NOT written to vault
        bad_save = client.post(
            "/api/onboarding/keys/validate-and-save",
            json={"apiKey": invalid_key, "label": "Broken"},
        )
        assert bad_save.status_code == 422
        assert invalid_key not in bad_save.text
        assert EncryptedSecretVault(tmp_path / "vault.bin", backend="aesgcm").get_raw_keys() == []

        # Valid key passes probe, encrypts into vault, reloads KeyManager, never leaks raw key
        good_save = client.post(
            "/api/onboarding/keys/validate-and-save",
            json={"apiKey": valid_key, "label": "Primary Personal"},
        )
        assert good_save.status_code == 200
        good_json = good_save.json()
        serialized = json.dumps(good_json)
        assert valid_key not in serialized
        assert "AIzaSy...7766" in serialized
        assert good_json["saved"] is True
        assert good_json["status"]["needsOnboarding"] is False
        assert good_json["status"]["keys"]["healthyKeys"] == 1
        saved_key_id = good_json["key"]["keyId"]

        # Audio probe & defaults persistence
        probe_resp = client.get("/api/onboarding/audio/probe")
        assert probe_resp.status_code == 200
        assert probe_resp.json()["inputDevices"] == ["Mic Array", "USB Headset Mic"]

        aud_put = client.put(
            "/api/onboarding/audio/defaults",
            json={"inputDevice": "USB Headset Mic", "outputDevice": "USB Headset"},
        )
        assert aud_put.status_code == 200
        aud_json = aud_put.json()
        assert aud_json["inputDevice"] == "USB Headset Mic"
        assert aud_json["outputDevice"] == "USB Headset"

        # Delete vault key cleans pool cleanly
        del_resp = client.delete(f"/api/onboarding/keys/{saved_key_id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["keys"]["totalKeys"] == 0

        del_missing = client.delete("/api/onboarding/keys/nonexistent_id")
        assert del_missing.status_code == 404

    assert "onboarding-drawer" in OPERATOR_CONSOLE_HTML
    assert "onboarding-open-btn" in OPERATOR_CONSOLE_HTML
    assert "https://aistudio.google.com/apikey" in OPERATOR_CONSOLE_HTML
    assert "ob-use-offline-btn" in OPERATOR_CONSOLE_HTML
    assert "https://ollama.com/download" in OPERATOR_CONSOLE_HTML
    assert "ob-activate-offline-btn" in OPERATOR_CONSOLE_HTML
    assert "onboarding-drawer" in render_operator_console_html("2.7.1")


def test_persistent_bearer_token_encryption_and_readonly_behavior(tmp_path: Path) -> None:
    """Pairing bearer token persists encrypted on disk and never writes on read_only probe."""
    from core_hub.secret_store import (
        load_or_create_persistent_bearer_token,
        read_persistent_bearer_token,
    )

    token_file = tmp_path / "pairing_token.bin"
    assert read_persistent_bearer_token(token_file) is None
    assert not token_file.exists()

    first = load_or_create_persistent_bearer_token(token_file, backend="aesgcm")
    assert len(first) >= 24
    assert token_file.is_file()
    raw_bytes = token_file.read_bytes()
    assert first.encode("utf-8") not in raw_bytes

    second = load_or_create_persistent_bearer_token(token_file, backend="aesgcm")
    assert second == first
    assert read_persistent_bearer_token(token_file, backend="aesgcm") == first

