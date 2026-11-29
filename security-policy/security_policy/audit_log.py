"""Tamper-evident SHA-256 hash-chained audit ledger for OMNI-VOICE."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from pydantic import ValidationError
from shared_contracts.security_types import AuditRecord, AuditRecordInput

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_LOGGER = structlog.get_logger(__name__)
GENESIS_PREV_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(prev_hash: str, record_without_entry_hash: dict[str, Any]) -> str:
    """Compute SHA-256(prevHash + ':' + canonical_json(record_without_entryHash))."""
    filtered = {k: v for k, v in record_without_entry_hash.items() if k != "entryHash"}
    material = f"{prev_hash}:{_canonical_json(filtered)}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@contextmanager
def _interprocess_lock(lock_path: Path, timeout_s: float = 5.0) -> Iterator[None]:
    """Acquire an OS-level exclusive advisory lock on a sidecar lockfile."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock_file:
        lock_file.seek(0, os.SEEK_END)
        if lock_file.tell() == 0:
            lock_file.write(b"\x00")
            lock_file.flush()
        fd = lock_file.fileno()
        deadline = time.monotonic() + max(0.2, timeout_s)
        acquired = False
        try:
            while not acquired:
                try:
                    if sys.platform == "win32":
                        lock_file.seek(0)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting for audit lock {lock_path}"
                        ) from None
                    time.sleep(0.002)
            yield
        finally:
            if acquired:
                try:
                    if sys.platform == "win32":
                        lock_file.seek(0)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass


def _stream_verify_with_tail(path: Path) -> tuple[bool, int, str, int | None]:
    """Stream audit log line-by-line, returning (valid, last_seq, last_hash, bad_line_offset)."""
    if not path.exists() or not path.is_file():
        return False, 0, GENESIS_PREV_HASH, None

    expected_seq = 1
    expected_prev_hash = GENESIS_PREV_HASH
    saw_any = False

    try:
        with path.open("rb") as handle:
            while True:
                line_offset = handle.tell()
                raw_bytes = handle.readline()
                if not raw_bytes:
                    break
                saw_any = True
                line = raw_bytes.decode("utf-8", errors="strict").rstrip("\r\n")
                if not line.strip():
                    return False, expected_seq - 1, expected_prev_hash, line_offset
                try:
                    raw_obj = json.loads(line)
                except json.JSONDecodeError:
                    return False, expected_seq - 1, expected_prev_hash, line_offset
                if not isinstance(raw_obj, dict):
                    return False, expected_seq - 1, expected_prev_hash, line_offset
                try:
                    record = AuditRecord.model_validate(raw_obj)
                except ValidationError:
                    return False, expected_seq - 1, expected_prev_hash, line_offset
                if record.seq != expected_seq or record.prev_hash != expected_prev_hash:
                    return False, expected_seq - 1, expected_prev_hash, line_offset
                expected_entry_hash = compute_entry_hash(expected_prev_hash, raw_obj)
                if record.entry_hash != expected_entry_hash:
                    return False, expected_seq - 1, expected_prev_hash, line_offset
                expected_seq += 1
                expected_prev_hash = record.entry_hash
    except (OSError, UnicodeDecodeError):
        return False, 0, GENESIS_PREV_HASH, None

    if not saw_any:
        return False, 0, GENESIS_PREV_HASH, None
    return True, expected_seq - 1, expected_prev_hash, None


def verify_chain(path: Path) -> bool:
    """Validate unbroken sequence numbers and SHA-256 hash linkage across an audit log file."""
    valid, _, _, _ = _stream_verify_with_tail(path)
    return valid


class HashChainedAuditLogger:
    """Process- and thread-safe append-only SHA-256 hash-chained JSONL audit logger."""

    def __init__(self, path: Path | None = None, *, strict_startup: bool = False) -> None:
        self._path = path or (Path("logs") / "actions.jsonl")
        self._lock_path = self._path.with_name(f"{self._path.name}.lock")
        self._lock = threading.Lock()
        self._strict_startup = strict_startup
        self._next_seq = 1
        self._prev_hash = GENESIS_PREV_HASH
        self._last_synced_size = 0
        self._initialize_state_from_disk()

    @property
    def path(self) -> Path:
        """Return the configured audit log file path."""
        return self._path

    def _read_tail_state(self) -> tuple[int, str, int]:
        if not self._path.exists():
            return 1, GENESIS_PREV_HASH, 0
        size = self._path.stat().st_size
        if size == 0:
            return 1, GENESIS_PREV_HASH, 0
        valid, last_seq, last_hash, _ = _stream_verify_with_tail(self._path)
        if not valid:
            raise ValueError(f"Audit log at {self._path} failed cryptographic chain verification")
        return last_seq + 1, last_hash, size

    def _initialize_state_from_disk(self) -> None:
        if not self._path.exists() or self._path.stat().st_size == 0:
            return
        with self._lock, _interprocess_lock(self._lock_path):
            valid, last_seq, last_hash, bad_offset = _stream_verify_with_tail(self._path)
            if valid:
                self._next_seq = last_seq + 1
                self._prev_hash = last_hash
                self._last_synced_size = self._path.stat().st_size
                return
            if self._strict_startup:
                raise ValueError(
                    f"Audit log at {self._path} failed cryptographic chain verification"
                )
            # Recover gracefully from truncated EOF write or corrupted archive on startup.
            file_size = self._path.stat().st_size
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            if bad_offset is not None and bad_offset > 0:
                with self._path.open("rb") as src:
                    src.seek(bad_offset)
                    trailing = src.read()
                if b"\n" not in trailing:
                    partial_backup = self._path.with_name(f"{self._path.name}.partial.{stamp}")
                    partial_backup.write_bytes(trailing)
                    with self._path.open("r+b") as dst:
                        dst.truncate(bad_offset)
                        dst.flush()
                        os.fsync(dst.fileno())
                    _LOGGER.warning(
                        "audit_log_recovered_partial_tail",
                        path=str(self._path),
                        backup=str(partial_backup),
                        last_valid_seq=last_seq,
                    )
                    self._next_seq = last_seq + 1
                    self._prev_hash = last_hash
                    self._last_synced_size = self._path.stat().st_size
                    return
            corrupt_backup = self._path.with_name(f"{self._path.name}.corrupt.{stamp}")
            if file_size > 0:
                self._path.replace(corrupt_backup)
            _LOGGER.error(
                "audit_log_quarantined_corrupt_file",
                path=str(self._path),
                backup=str(corrupt_backup),
            )
            self._next_seq = 1
            self._prev_hash = GENESIS_PREV_HASH
            self._last_synced_size = 0

    @staticmethod
    def verify_chain(path: Path) -> bool:
        """Validate unbroken sequence numbers and cryptographic linkage for an audit log."""
        return verify_chain(path)

    def append(self, entry: AuditRecordInput) -> AuditRecord:
        """Append one validated, SHA-256 chained audit record under cross-process lock."""
        with self._lock, _interprocess_lock(self._lock_path):
            self._path.parent.mkdir(parents=True, exist_ok=True)
            disk_size = self._path.stat().st_size if self._path.exists() else 0
            if disk_size != self._last_synced_size:
                if disk_size == 0:
                    self._next_seq = 1
                    self._prev_hash = GENESIS_PREV_HASH
                    self._last_synced_size = 0
                else:
                    self._next_seq, self._prev_hash, self._last_synced_size = (
                        self._read_tail_state()
                    )

            seq = self._next_seq
            prev_hash = self._prev_hash
            timestamp_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

            base_payload = entry.model_dump(by_alias=True, mode="json")
            base_payload["seq"] = seq
            base_payload["timestampUtc"] = timestamp_utc
            base_payload["prevHash"] = prev_hash

            entry_hash = compute_entry_hash(prev_hash, base_payload)
            base_payload["entryHash"] = entry_hash

            record = AuditRecord.model_validate(base_payload)
            line = _canonical_json(record.model_dump(by_alias=True, mode="json"))

            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())

            self._next_seq = seq + 1
            self._prev_hash = entry_hash
            self._last_synced_size = self._path.stat().st_size
            return record
