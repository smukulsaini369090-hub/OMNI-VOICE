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
import threading
import time
from collections.abc import Iterator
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
_LOCK_TIMEOUT_SECONDS = 15.0
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _get_path_thread_lock(path: Path) -> threading.Lock:
    try:
        key = str(path.resolve())
    except OSError:
        key = os.path.abspath(str(path))
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def _vault_file_lock(
    path: Path,
    *,
    thread_lock: threading.Lock | None = None,
) -> Iterator[None]:
    """Serialize read-modify-write vault operations across threads and OS processes."""
    active_thread_lock = thread_lock or _get_path_thread_lock(path)
    lock_path = path.with_name(f".{path.name}.lock")
    with active_thread_lock:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        _chmod_owner_only(lock_path)
        locked = False
        try:
            if sys.platform == "win32":
                import msvcrt

                deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        if os.fstat(fd).st_size < 1:
                            os.write(fd, b"\x00")
                            os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                f"Timed out waiting for secret vault lock: {lock_path}"
                            ) from None
                        time.sleep(0.01)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            yield
        finally:
            if locked:
                with contextlib.suppress(OSError):
                    if sys.platform == "win32":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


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
        self._lock = _get_path_thread_lock(self._vault_path)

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
        if not self._vault_path.parent.is_dir() and not self._vault_path.is_file():
            return []
        with _vault_file_lock(self._vault_path, thread_lock=self._lock):
            return [rec["apiKey"] for rec in self._read_records_locked()]

    def list_entries(self) -> list[VaultKeyPreview]:
        """Return masked preview entries for UI/diagnostics without exposing raw secrets."""
        if not self._vault_path.parent.is_dir() and not self._vault_path.is_file():
            return []
        with _vault_file_lock(self._vault_path, thread_lock=self._lock):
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
        key_id = _derive_key_id(repaired)
        now_utc = _utc_iso_now()

        with _vault_file_lock(self._vault_path, thread_lock=self._lock):
            records = self._read_records_locked()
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
        if not clean_id or (
            not self._vault_path.parent.is_dir() and not self._vault_path.is_file()
        ):
            return False
        with _vault_file_lock(self._vault_path, thread_lock=self._lock):
            if not self._vault_path.is_file():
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


def _read_persistent_bearer_token_unlocked(
    target: Path,
    *,
    backend: VaultBackendKind | None = None,
) -> str | None:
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


def read_persistent_bearer_token(
    token_path: Path | str,
    *,
    backend: VaultBackendKind | None = None,
) -> str | None:
    """Read encrypted persistent pairing bearer token without creating files on disk."""
    target = Path(token_path)
    if not target.is_file():
        return None
    with _vault_file_lock(target):
        return _read_persistent_bearer_token_unlocked(target, backend=backend)


def load_or_create_persistent_bearer_token(
    token_path: Path | str,
    *,
    backend: VaultBackendKind | None = None,
) -> str:
    """Load persistent pairing bearer token or create and encrypt one atomically."""
    import secrets

    target = Path(token_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with _vault_file_lock(target):
        existing = _read_persistent_bearer_token_unlocked(target, backend=backend)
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
