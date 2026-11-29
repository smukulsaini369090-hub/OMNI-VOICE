"""Tamper-evident SHA-256 hash-chained audit ledger for OMNI-VOICE."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from shared_contracts.security_types import AuditRecord, AuditRecordInput

GENESIS_PREV_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(prev_hash: str, record_without_entry_hash: dict[str, Any]) -> str:
    """Compute SHA-256(prevHash + ':' + canonical_json(record_without_entryHash))."""
    filtered = {k: v for k, v in record_without_entry_hash.items() if k != "entryHash"}
    material = f"{prev_hash}:{_canonical_json(filtered)}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def verify_chain(path: Path) -> bool:
    """Validate unbroken sequence numbers and SHA-256 hash linkage across an audit log file."""
    if not path.exists() or not path.is_file():
        return False

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError:
        return False

    if not raw_text:
        return False

    lines = raw_text.splitlines()
    if not lines:
        return False

    expected_seq = 1
    expected_prev_hash = GENESIS_PREV_HASH

    for line in lines:
        if not line.strip():
            return False
        try:
            raw_obj = json.loads(line)
        except json.JSONDecodeError:
            return False
        if not isinstance(raw_obj, dict):
            return False
        try:
            record = AuditRecord.model_validate(raw_obj)
        except ValidationError:
            return False

        if record.seq != expected_seq:
            return False
        if record.prev_hash != expected_prev_hash:
            return False

        expected_entry_hash = compute_entry_hash(expected_prev_hash, raw_obj)
        if record.entry_hash != expected_entry_hash:
            return False

        expected_seq += 1
        expected_prev_hash = record.entry_hash

    return True


class HashChainedAuditLogger:
    """Thread-safe, append-only SHA-256 hash-chained JSONL audit logger."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (Path("logs") / "actions.jsonl")
        self._lock = threading.Lock()
        self._next_seq = 1
        self._prev_hash = GENESIS_PREV_HASH
        self._initialize_state_from_disk()

    @property
    def path(self) -> Path:
        """Return the configured audit log file path."""
        return self._path

    def _initialize_state_from_disk(self) -> None:
        if not self._path.exists():
            return
        raw_text = self._path.read_text(encoding="utf-8")
        if not raw_text:
            return
        if not verify_chain(self._path):
            raise ValueError(f"Audit log at {self._path} failed cryptographic chain verification")

        last_line = raw_text.splitlines()[-1]
        last_record = AuditRecord.model_validate(json.loads(last_line))
        self._next_seq = last_record.seq + 1
        self._prev_hash = last_record.entry_hash

    @staticmethod
    def verify_chain(path: Path) -> bool:
        """Validate unbroken sequence numbers and cryptographic linkage for an audit log."""
        return verify_chain(path)

    def append(self, entry: AuditRecordInput) -> AuditRecord:
        """Append one validated, SHA-256 chained audit record under lock."""
        with self._lock:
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

            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()

            self._next_seq = seq + 1
            self._prev_hash = entry_hash
            return record
