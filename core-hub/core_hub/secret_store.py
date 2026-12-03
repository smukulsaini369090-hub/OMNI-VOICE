"""Encrypted local Gemini API key vault backed by Windows DPAPI or POSIX 0600 AES-GCM."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core_hub.key_manager import mask_api_key, normalize_and_repair_key

VaultBackendKind = Literal["dpapi", "aesgcm"]

_DEFAULT_VAULT_PATH = Path("data/vault.bin")
_AES_AAD = b"omni-voice-vault-v1"
_DPAPI_DESCRIPTION = "omni-voice-vault"
_DPAPI_UI_FORBIDDEN = 0x1
_MAX_VAULT_KEYS = 20


@dataclass(frozen=True, slots=True)
class VaultKeyPreview:
    """Strictly masked public metadata for one vault-managed API key."""

    key_id: str
    masked_key: str
    label: str
    created_utc: str
    backend: VaultBackendKind


def default_vault_backend() -> VaultBackendKind:
    """Select native Windows DPAPI on win32 or AES-GCM 0600 keyfile elsewhere."""
    return "dpapi" if sys.platform == "win32" else "aesgcm"


def _utc_iso_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _chmod_owner_only(path: Path) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        _chmod_owner_only(tmp_path)
        os.replace(tmp_path, path)
        _chmod_owner_only(path)
    finally:
        if tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def _validate_api_key_value(raw_key: str) -> str:
    repaired, _ = normalize_and_repair_key(raw_key)
    if len(repaired) < 10:
        raise ValueError("API key must be at least 10 characters")
    if len(repaired) > 256:
        raise ValueError("API key exceeds maximum allowed length")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in repaired):
        raise ValueError("API key must not contain whitespace or control characters")
    return repaired


def _clean_label(label: str) -> str:
    stripped = "".join(ch for ch in label.strip() if 32 <= ord(ch) != 127)
    return stripped[:64]


def _derive_key_id(raw_key: str) -> str:
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return f"vk_{digest[:12]}"


class EncryptedSecretVault:
    """Thread/process-safe local encrypted API key vault never exposing plaintext in listings."""

    def __init__(
        self,
        vault_path: Path | str = _DEFAULT_VAULT_PATH,
        *,
        backend: VaultBackendKind | None = None,
    ) -> None:
        self._vault_path = Path(vault_path)
        chosen: VaultBackendKind = backend or default_vault_backend()
        if chosen == "dpapi" and sys.platform != "win32":
            chosen = "aesgcm"
        self._backend: VaultBackendKind = chosen

    @property
    def vault_path(self) -> Path:
        """Return configured encrypted vault file path."""
        return self._vault_path

    @property
    def backend(self) -> VaultBackendKind:
        """Return active encryption backend identifier."""
        return self._backend

    @property
    def _aes_key_path(self) -> Path:
        return self._vault_path.with_name(f".{self._vault_path.stem}.key")

    def _load_or_create_aes_key(self, *, create: bool) -> bytes:
        key_path = self._aes_key_path
        if key_path.is_file():
            raw = key_path.read_bytes()
            if len(raw) != 32:
                raise ValueError("Vault key file has invalid length")
            _chmod_owner_only(key_path)
            return raw
        if not create:
            raise ValueError("Vault key file is missing")
        key_bytes = AESGCM.generate_key(bit_length=256)
        _atomic_write_bytes(key_path, key_bytes)
        return key_bytes

    def _encrypt_blob(self, plaintext: bytes, backend: VaultBackendKind) -> bytes:
        if backend == "dpapi":
            win32crypt: Any = importlib.import_module("win32crypt")
            protected = win32crypt.CryptProtectData(
                plaintext,
                _DPAPI_DESCRIPTION,
                None,
                None,
                None,
                _DPAPI_UI_FORBIDDEN,
            )
            return bytes(protected)
        key_bytes = self._load_or_create_aes_key(create=True)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key_bytes).encrypt(nonce, plaintext, _AES_AAD)
        return nonce + ciphertext

    def _decrypt_blob(self, blob: bytes, backend: VaultBackendKind) -> bytes:
        if backend == "dpapi":
            if sys.platform != "win32":
                raise ValueError("DPAPI vault cannot be decrypted on non-Windows host")
            win32crypt: Any = importlib.import_module("win32crypt")
            try:
                _desc, plain = win32crypt.CryptUnprotectData(
                    blob, None, None, None, _DPAPI_UI_FORBIDDEN
                )
            except Exception as exc:
                raise ValueError("Failed to decrypt DPAPI secret vault") from exc
            return bytes(plain)
        if len(blob) < 28:
            raise ValueError("Encrypted vault payload is truncated")
        key_bytes = self._load_or_create_aes_key(create=False)
        nonce = blob[:12]
        ciphertext = blob[12:]
        try:
            return AESGCM(key_bytes).decrypt(nonce, ciphertext, _AES_AAD)
        except InvalidTag as exc:
            raise ValueError("Encrypted vault integrity check failed") from exc

    def _read_records_locked(self) -> list[dict[str, str]]:
        if not self._vault_path.is_file():
            return []
        try:
            inner = _decrypt_envelope_json(self, self._vault_path)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Corrupted secret vault envelope") from exc
        raw_items = inner.get("keys")
        if not isinstance(raw_items, list):
            raise ValueError("Invalid decrypted secret vault structure")
        records: list[dict[str, str]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            api_key = item.get("apiKey")
            key_id = item.get("keyId")
            if isinstance(api_key, str) and api_key and isinstance(key_id, str) and key_id:
                records.append(
                    {
                        "keyId": key_id,
                        "apiKey": api_key,
                        "label": str(item.get("label") or ""),
                        "createdUtc": str(item.get("createdUtc") or ""),
                    }
                )
        return records

    def _write_records_locked(self, records: list[dict[str, str]]) -> None:
        _write_envelope_json(self, self._vault_path, {"keys": records})

    def get_raw_keys(self) -> list[str]:
        """Return decrypted raw keys strictly for internal ApiKeyManager pool assembly."""
        return [rec["apiKey"] for rec in self._read_records_locked()]

    def list_entries(self) -> list[VaultKeyPreview]:
        """Return masked preview entries for UI/diagnostics without exposing raw secrets."""
        records = self._read_records_locked()
        return [
            VaultKeyPreview(
                key_id=rec["keyId"],
                masked_key=mask_api_key(rec["apiKey"]),
                label=rec.get("label", ""),
                created_utc=rec.get("createdUtc", ""),
                backend=self._backend,
            )
            for rec in records
        ]

    def add_key(self, raw_key: str, *, label: str = "") -> VaultKeyPreview:
        """Encrypt and persist a validated Gemini API key cleanly."""
        repaired = _validate_api_key_value(raw_key)
        clean_lbl = _clean_label(label)
        records = self._read_records_locked()
        key_id = _derive_key_id(repaired)
        now_utc = _utc_iso_now()

        for rec in records:
            if rec["apiKey"] == repaired or rec["keyId"] == key_id:
                if clean_lbl:
                    rec["label"] = clean_lbl
                rec["createdUtc"] = rec.get("createdUtc") or now_utc
                self._write_records_locked(records)
                return VaultKeyPreview(
                    key_id=rec["keyId"],
                    masked_key=mask_api_key(repaired),
                    label=rec.get("label", ""),
                    created_utc=rec["createdUtc"],
                    backend=self._backend,
                )

        if len(records) >= _MAX_VAULT_KEYS:
            raise ValueError(f"Maximum {_MAX_VAULT_KEYS} encrypted vault keys reached")

        records.append(
            {
                "keyId": key_id,
                "apiKey": repaired,
                "label": clean_lbl,
                "createdUtc": now_utc,
            }
        )
        self._write_records_locked(records)
        return VaultKeyPreview(
            key_id=key_id,
            masked_key=mask_api_key(repaired),
            label=clean_lbl,
            created_utc=now_utc,
            backend=self._backend,
        )

    def delete_key(self, key_id: str) -> bool:
        """Remove a stored key by key_id; return True if removed."""
        clean_id = key_id.strip()
        if not clean_id or not self._vault_path.is_file():
            return False
        records = self._read_records_locked()
        remaining = [rec for rec in records if rec["keyId"] != clean_id]
        if len(remaining) == len(records):
            return False
        self._write_records_locked(remaining)
        return True


def _decrypt_envelope_json(vault: EncryptedSecretVault, path: Path) -> dict[str, Any]:
    raw_txt = path.read_bytes().decode("utf-8")
    envelope = json.loads(raw_txt)
    if not isinstance(envelope, dict) or envelope.get("v") != 1:
        raise ValueError("Unsupported secret vault version")
    file_backend = envelope.get("backend")
    if file_backend not in {"dpapi", "aesgcm"}:
        raise ValueError("Invalid secret vault backend tag")
    payload_b64 = envelope.get("payload")
    if not isinstance(payload_b64, str) or not payload_b64:
        raise ValueError("Missing secret vault ciphertext")
    try:
        blob = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Invalid secret vault base64 payload") from exc
    backend_lit: VaultBackendKind = "dpapi" if file_backend == "dpapi" else "aesgcm"
    plaintext = vault._decrypt_blob(blob, backend_lit)
    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Corrupted decrypted secret vault payload") from exc
    if not isinstance(inner, dict):
        raise ValueError("Invalid decrypted secret vault structure")
    return inner


def _write_envelope_json(
    vault: EncryptedSecretVault,
    path: Path,
    payload: dict[str, Any],
) -> None:
    inner_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encrypted_blob = vault._encrypt_blob(inner_bytes, vault.backend)
    envelope: dict[str, Any] = {
        "v": 1,
        "backend": vault.backend,
        "payload": base64.b64encode(encrypted_blob).decode("ascii"),
    }
    _atomic_write_bytes(
        path,
        json.dumps(envelope, separators=(",", ":")).encode("utf-8"),
    )


def read_persistent_bearer_token(
    token_path: Path | str,
    *,
    backend: VaultBackendKind | None = None,
) -> str | None:
    """Read encrypted persistent pairing bearer token without creating files on disk."""
    target = Path(token_path)
    if not target.is_file():
        return None
    vault = EncryptedSecretVault(target, backend=backend)
    try:
        inner = _decrypt_envelope_json(vault, target)
    except Exception:
        return None
    token_raw = inner.get("bearerToken")
    if isinstance(token_raw, str):
        cleaned = token_raw.strip()
        if len(cleaned) >= 16:
            return cleaned
    return None


def load_or_create_persistent_bearer_token(
    token_path: Path | str,
    *,
    backend: VaultBackendKind | None = None,
) -> str:
    """Load persistent pairing bearer token or create and encrypt one atomically."""
    import secrets

    target = Path(token_path)
    existing = read_persistent_bearer_token(target, backend=backend)
    if existing is not None:
        return existing
    vault = EncryptedSecretVault(target, backend=backend)
    new_token = secrets.token_urlsafe(32)
    _write_envelope_json(
        vault,
        target,
        {"bearerToken": new_token, "createdUtc": _utc_iso_now()},
    )
    return new_token
