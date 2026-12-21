"""Async SQLite WAL memory store for resumption handles, quarantined turns, and tokens."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import secrets
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Final, Literal

import aiosqlite
import numpy as np
import structlog
from audio_pipeline.hotkeys import HOTKEY_ACTION_DEFAULTS, validate_hotkey_map
from numpy.typing import NDArray
from security_policy.engine import validate_custom_tier1_app_name
from security_policy.privacy_filter import PrivacyRuleKind, validate_custom_privacy_rule
from security_policy.sanitizer import (
    quarantine_untrusted_text,
    redact_secrets,
    sanitize_plain_text,
)
from shared_contracts.tool_schemas import NewsCategory
from workers.news_briefing import WeatherUnit, validate_custom_rss_feed_url

from core_hub.vector_index import (
    build_fts5_match_query,
    cosine_top_k,
    decode_vector_blob,
    encode_vector_blob,
    reciprocal_rank_fusion,
)

if TYPE_CHECKING:
    from core_hub.vector_index import LocalOnnxEmbedder

_LOGGER = structlog.get_logger(__name__)

SCHEMA_VERSION: Final[int] = 2


def _utc_iso_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _epoch_ms_now() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True, slots=True)
class SessionResumptionRecord:
    """Persisted Gemini Live session resumption handle metadata."""

    session_id: str
    handle: str
    model_name: str
    updated_utc: str


@dataclass(frozen=True, slots=True)
class TurnRecord:
    """Persisted quarantined conversation turn or external context record."""

    id: int
    session_id: str
    role: str
    quarantined_text: str
    created_utc: str


@dataclass(frozen=True, slots=True)
class EphemeralTokenRecord:
    """Issued ephemeral authentication token metadata."""

    token_id: str
    expires_at_epoch_ms: int
    revoked: bool


@dataclass(frozen=True, slots=True)
class UserMemoryRecord:
    """Persistent user preference or remembered fact stored in SQLite."""

    memory_key: str
    category: str
    value_text: str
    updated_utc: str


def _normalize_step_target_platform(
    raw: Any,
) -> Literal["host", "windows", "android", "macos", "linux"]:
    cleaned = str(raw or "host").strip().lower()
    if cleaned == "windows":
        return "windows"
    if cleaned == "android":
        return "android"
    if cleaned == "macos":
        return "macos"
    if cleaned == "linux":
        return "linux"
    return "host"


@dataclass(frozen=True, slots=True)
class VoiceRoutineStepData:
    """Persisted step inside a multi-step voice routine."""

    tool_name: str
    arguments: dict[str, Any]
    delay_ms: int = 0
    on_error: Literal["stop", "continue"] = "continue"
    label: str | None = None
    target_platform: Literal["host", "windows", "android", "macos", "linux"] = "host"


@dataclass(frozen=True, slots=True)
class VoiceRoutineRecord:
    """Persisted multi-step voice routine stored in SQLite."""

    routine_id: str
    slug: str
    name: str
    trigger_phrases: tuple[str, ...]
    description: str
    steps: tuple[VoiceRoutineStepData, ...]
    enabled: bool = True
    is_builtin: bool = False
    run_count: int = 0
    last_run_utc: str | None = None
    created_utc: str = ""
    updated_utc: str = ""


@dataclass(frozen=True, slots=True)
class ScheduledReminderRecord:
    """Persisted bilingual alarm, timer, or reminder scheduled in SQLite."""

    reminder_id: str
    kind: str
    title: str
    due_epoch_ms: int
    local_time_hhmm: str | None = None
    tz_name: str = "UTC"
    rrule: str | None = None
    status: str = "scheduled"
    target_device: str = "host"
    routine_id: str | None = None
    snooze_count: int = 0
    created_utc: str = ""
    updated_utc: str = ""


@dataclass(frozen=True, slots=True)
class KnowledgeSourceRecord:
    """Persisted opted-in filesystem directory scope registered for knowledge indexing."""

    source_id: str
    scope: str
    root_rel_path: str
    enabled: bool = True
    last_indexed_utc: str | None = None
    created_utc: str = ""


@dataclass(frozen=True, slots=True)
class KnowledgeChunkRecord:
    """Persisted redacted text chunk indexed into FTS5 and optional vector storage."""

    chunk_id: str
    source_id: str
    scope: str
    rel_path: str
    chunk_index: int
    mtime_ns: int
    sha256: str
    content_text: str


@dataclass(frozen=True, slots=True)
class WeatherSettingsRecord:
    """Persisted custom Open-Meteo weather location & unit preferences."""

    city: str
    latitude: float
    longitude: float
    units: WeatherUnit = "celsius"
    updated_utc: str = ""


@dataclass(frozen=True, slots=True)
class CustomRssFeedRecord:
    """Persisted user-configured HTTPS RSS/Atom feed subscription."""

    id: str
    name: str
    url: str
    category: str = "world"
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class CustomPrivacyRuleRecord:
    """Persisted additive user privacy rule."""

    id: str
    pattern: str
    kind: PrivacyRuleKind = "title"


@dataclass(frozen=True, slots=True)
class AccessibilitySettingsRecord:
    """Persisted assistive accessibility mode and global hotkey bindings."""

    high_contrast: bool = False
    font_scale: int = 100
    verbose_audio_readback: bool = False
    hotkeys: dict[str, str] = field(default_factory=lambda: dict(HOTKEY_ACTION_DEFAULTS))


@dataclass(frozen=True, slots=True)
class AudioDefaultsRecord:
    """Persisted preferred desktop microphone, speaker, and auto-switch policy."""

    input_device: str | None = None
    output_device: str | None = None
    auto_switch_policy: Literal["auto", "ask"] | None = None


@dataclass(frozen=True, slots=True)
class OperatorSettingsSnapshot:
    """Unified snapshot of all Operator Console persisted self-service settings."""

    weather: WeatherSettingsRecord | None
    rss_feeds: list[CustomRssFeedRecord]
    custom_tier1_apps: list[str]
    custom_privacy_rules: list[CustomPrivacyRuleRecord]
    updated_utc: str
    accessibility: AccessibilitySettingsRecord = field(
        default_factory=AccessibilitySettingsRecord
    )
    audio_defaults: AudioDefaultsRecord = field(default_factory=AudioDefaultsRecord)


SettingsResetSection = Literal[
    "weather", "rss", "allowlist", "privacy", "accessibility", "audio", "all"
]


def _sanitize_clean_memory_text(raw: str, *, source: str, max_chars: int = 500) -> str:
    """Strip ANSI, control chars, bidi overrides, and breakout tags via security quarantine."""
    wrapped = quarantine_untrusted_text(source, raw, max_chars=max_chars)
    start = wrapped.find(">")
    end = wrapped.rfind("</untrusted_os_data>")
    if start != -1 and end > start:
        return wrapped[start + 1 : end].strip()
    return wrapped.strip()


class AsyncSQLiteMemoryStore:
    """Async WAL-backed SQLite store for session state, quarantined turns, and auth tokens."""

    def __init__(
        self,
        db_path: Path | str = Path("data/omni_voice.db"),
        *,
        embedder: LocalOnnxEmbedder | None = None,
    ) -> None:
        self._db_path_str: str = str(db_path)
        self._db_path: Path | None = None if self._db_path_str == ":memory:" else Path(db_path)
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()
        self._embedder: LocalOnnxEmbedder | None = embedder

    def set_embedder(self, embedder: LocalOnnxEmbedder | None) -> None:
        """Attach or detach an optional local ONNX embedder for hybrid user_memories recall."""
        self._embedder = embedder

    async def __aenter__(self) -> AsyncSQLiteMemoryStore:
        await self.initialize()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    def _require_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("AsyncSQLiteMemoryStore is not initialized; call initialize() first")
        return self._conn

    @property
    def is_initialized(self) -> bool:
        """Return True if the SQLite connection has been initialized."""
        return self._conn is not None

    async def initialize(self) -> None:
        """Open SQLite connection in WAL mode and create required schema tables."""
        async with self._lock:
            if self._conn is not None:
                return
            if self._db_path is not None:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = await aiosqlite.connect(self._db_path_str)
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA journal_mode=WAL;")
            await conn.execute("PRAGMA synchronous=NORMAL;")
            await conn.execute("PRAGMA foreign_keys=ON;")
            await conn.execute("PRAGMA busy_timeout=5000;")
            async with conn.execute("PRAGMA user_version;") as cursor:
                ver_row = await cursor.fetchone()
                current_version = int(ver_row[0]) if ver_row is not None else 0

            if current_version < 1:
                await self._apply_migration_v1(conn)
                await conn.execute("PRAGMA user_version = 1;")
                await conn.commit()
                current_version = 1

            if current_version < 2:
                await self._apply_migration_v2(conn)
                await conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
                await conn.commit()

            self._conn = conn

    async def _apply_migration_v1(self, conn: aiosqlite.Connection) -> None:
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS session_resumption (
                session_id TEXT PRIMARY KEY,
                handle TEXT NOT NULL,
                model_name TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS recent_turns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                quarantined_text TEXT NOT NULL,
                created_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_recent_turns_session_id
            ON recent_turns (session_id, id DESC);
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ephemeral_tokens (
                token_id TEXT PRIMARY KEY,
                expires_at_epoch_ms INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cached_briefings (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                expires_at_epoch_ms INTEGER NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_memories (
                memory_key TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                value_text TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_user_memories_category
            ON user_memories (category, updated_utc DESC);
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS operator_settings (
                setting_key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS voice_routines (
                routine_id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                trigger_phrases_json TEXT NOT NULL,
                description TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                run_count INTEGER NOT NULL DEFAULT 0,
                last_run_utc TEXT,
                created_utc TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_voice_routines_enabled
            ON voice_routines (enabled, updated_utc DESC);
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scheduled_reminders (
                reminder_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                due_epoch_ms INTEGER NOT NULL,
                local_time_hhmm TEXT,
                tz_name TEXT NOT NULL DEFAULT 'UTC',
                rrule TEXT,
                status TEXT NOT NULL DEFAULT 'scheduled',
                target_device TEXT NOT NULL DEFAULT 'host',
                routine_id TEXT,
                snooze_count INTEGER NOT NULL DEFAULT 0,
                created_utc TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scheduled_reminders_status_due
            ON scheduled_reminders (status, due_epoch_ms);
            """
        )
        await conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS user_memories_fts USING fts5(
                memory_key UNINDEXED,
                category,
                value_text
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_memory_vectors (
                memory_key TEXT PRIMARY KEY,
                embedding_blob BLOB NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            INSERT INTO user_memories_fts (memory_key, category, value_text)
            SELECT um.memory_key, um.category, um.value_text
            FROM user_memories um
            WHERE NOT EXISTS (
                SELECT 1 FROM user_memories_fts f WHERE f.memory_key = um.memory_key
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS knowledge_sources (
                source_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                root_rel_path TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                last_indexed_utc TEXT,
                created_utc TEXT NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS knowledge_chunks (
                chunk_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                content_text TEXT NOT NULL,
                embedding_blob BLOB,
                FOREIGN KEY (source_id) REFERENCES knowledge_sources(source_id)
                    ON DELETE CASCADE
            );
            """
        )
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_source_file
            ON knowledge_chunks (source_id, rel_path, chunk_index);
            """
        )
        await conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts USING fts5(
                chunk_id UNINDEXED,
                rel_path,
                content_text
            );
            """
        )

    async def _apply_migration_v2(self, conn: aiosqlite.Connection) -> None:
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_ephemeral_tokens_expires
            ON ephemeral_tokens (expires_at_epoch_ms);
            """
        )
        await conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_cached_briefings_expires
            ON cached_briefings (expires_at_epoch_ms);
            """
        )
        await conn.execute(
            """
            INSERT INTO knowledge_chunks_fts (chunk_id, rel_path, content_text)
            SELECT kc.chunk_id, kc.rel_path, kc.content_text
            FROM knowledge_chunks kc
            WHERE NOT EXISTS (
                SELECT 1 FROM knowledge_chunks_fts f WHERE f.chunk_id = kc.chunk_id
            );
            """
        )

    async def get_schema_version(self) -> int:
        """Return the current SQLite PRAGMA user_version schema version."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute("PRAGMA user_version;") as cursor:
                row = await cursor.fetchone()
                return int(row[0]) if row is not None else 0

    async def get_table_row_counts(self) -> dict[str, int]:
        """Return exact row counts for all canonical non-virtual tables."""
        async with self._lock:
            conn = self._require_conn()
            sql = (
                "SELECT 'session_resumption', COUNT(*) FROM session_resumption "
                "UNION ALL SELECT 'recent_turns', COUNT(*) FROM recent_turns "
                "UNION ALL SELECT 'ephemeral_tokens', COUNT(*) FROM ephemeral_tokens "
                "UNION ALL SELECT 'cached_briefings', COUNT(*) FROM cached_briefings "
                "UNION ALL SELECT 'user_memories', COUNT(*) FROM user_memories "
                "UNION ALL SELECT 'user_memory_vectors', COUNT(*) FROM user_memory_vectors "
                "UNION ALL SELECT 'operator_settings', COUNT(*) FROM operator_settings "
                "UNION ALL SELECT 'voice_routines', COUNT(*) FROM voice_routines "
                "UNION ALL SELECT 'scheduled_reminders', COUNT(*) FROM scheduled_reminders "
                "UNION ALL SELECT 'knowledge_sources', COUNT(*) FROM knowledge_sources "
                "UNION ALL SELECT 'knowledge_chunks', COUNT(*) FROM knowledge_chunks;"
            )
            counts: dict[str, int] = {}
            async with conn.execute(sql) as cursor:
                rows = await cursor.fetchall()
                for row in rows:
                    counts[str(row[0])] = int(row[1])
            return counts

    async def prune_stale_records(
        self,
        *,
        max_recent_turns: int = 1000,
        now_epoch_ms: int | None = None,
        checkpoint_wal: bool = True,
    ) -> dict[str, int]:
        """Evict expired tokens/briefings, cap recent_turns, and optionally checkpoint WAL."""
        cutoff_ms = _epoch_ms_now() if now_epoch_ms is None else int(now_epoch_ms)
        keep_turns = max(0, int(max_recent_turns))
        async with self._lock:
            conn = self._require_conn()
            cur_tok = await conn.execute(
                "DELETE FROM ephemeral_tokens WHERE expires_at_epoch_ms < ?;",
                (cutoff_ms,),
            )
            tokens_deleted = max(0, int(cur_tok.rowcount or 0))
            cur_brief = await conn.execute(
                "DELETE FROM cached_briefings WHERE expires_at_epoch_ms < ?;",
                (cutoff_ms,),
            )
            briefings_deleted = max(0, int(cur_brief.rowcount or 0))
            cur_turns = await conn.execute(
                """
                DELETE FROM recent_turns
                WHERE id NOT IN (
                    SELECT id FROM recent_turns ORDER BY id DESC LIMIT ?
                );
                """,
                (keep_turns,),
            )
            turns_deleted = max(0, int(cur_turns.rowcount or 0))
            await conn.commit()

            if checkpoint_wal and self._db_path is not None:
                await conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        return {
            "ephemeral_tokens_deleted": tokens_deleted,
            "cached_briefings_deleted": briefings_deleted,
            "recent_turns_deleted": turns_deleted,
        }

    async def get_journal_mode(self) -> str:
        """Query the active SQLite PRAGMA journal_mode."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute("PRAGMA journal_mode;") as cursor:
                row = await cursor.fetchone()
                return str(row[0]) if row is not None else ""

    async def save_resumption_handle(
        self,
        session_id: str,
        handle: str,
        model_name: str,
    ) -> None:
        """Persist or update the latest resumable Live session handle."""
        if not session_id.strip():
            raise ValueError("session_id must not be empty")
        if not handle.strip():
            raise ValueError("handle must not be empty")
        conn = self._require_conn()
        now_utc = _utc_iso_now()
        async with self._lock:
            await conn.execute(
                """
                INSERT INTO session_resumption (session_id, handle, model_name, updated_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    handle = excluded.handle,
                    model_name = excluded.model_name,
                    updated_utc = excluded.updated_utc;
                """,
                (session_id, handle, model_name, now_utc),
            )
            await conn.commit()

    async def clear_resumption_handle(self, session_id: str) -> None:
        """Delete a stored resumption handle after server-side session expiry."""
        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                "DELETE FROM session_resumption WHERE session_id = ?;",
                (session_id,),
            )
            await conn.commit()

    async def load_resumption_handle(self, session_id: str) -> SessionResumptionRecord | None:
        """Load the stored Live resumption handle record for a session, if present."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT session_id, handle, model_name, updated_utc
                FROM session_resumption
                WHERE session_id = ?;
                """,
                (session_id,),
            ) as cursor:
                row = await cursor.fetchone()
                if row is None:
                    return None
                return SessionResumptionRecord(
                    session_id=str(row["session_id"]),
                    handle=str(row["handle"]),
                    model_name=str(row["model_name"]),
                    updated_utc=str(row["updated_utc"]),
                )

    async def append_turn(
        self,
        session_id: str,
        role: str,
        raw_text: str,
        *,
        quarantine: bool = True,
    ) -> TurnRecord:
        """Append a conversation or context turn, quarantining untrusted payloads by default."""
        conn = self._require_conn()
        stored_text = (
            quarantine_untrusted_text(f"turn:{role}", raw_text) if quarantine else raw_text
        )
        created_utc = _utc_iso_now()
        async with self._lock:
            cursor = await conn.execute(
                """
                INSERT INTO recent_turns (session_id, role, quarantined_text, created_utc)
                VALUES (?, ?, ?, ?);
                """,
                (session_id, role, stored_text, created_utc),
            )
            row_id = int(cursor.lastrowid or 0)
            await conn.commit()
        return TurnRecord(
            id=row_id,
            session_id=session_id,
            role=role,
            quarantined_text=stored_text,
            created_utc=created_utc,
        )

    async def recent_turns(self, session_id: str, limit: int = 20) -> list[TurnRecord]:
        """Return the latest up-to-`limit` turns for a session in chronological order."""
        if limit <= 0:
            return []
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT id, session_id, role, quarantined_text, created_utc
                FROM recent_turns
                WHERE session_id = ?
                ORDER BY id DESC
                LIMIT ?;
                """,
                (session_id, limit),
            ) as cursor:
                rows = await cursor.fetchall()
        records = [
            TurnRecord(
                id=int(row["id"]),
                session_id=str(row["session_id"]),
                role=str(row["role"]),
                quarantined_text=str(row["quarantined_text"]),
                created_utc=str(row["created_utc"]),
            )
            for row in rows
        ]
        records.reverse()
        return records

    async def issue_ephemeral_token(
        self,
        token_id: str | None = None,
        *,
        ttl_seconds: int = 1800,
        now_epoch_ms: int | None = None,
    ) -> EphemeralTokenRecord:
        """Issue and store a new ephemeral auth token with explicit TTL."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        conn = self._require_conn()
        tok = token_id or f"eph_{secrets.token_urlsafe(20)}"
        base_ms = now_epoch_ms if now_epoch_ms is not None else _epoch_ms_now()
        expires_ms = base_ms + ttl_seconds * 1000
        async with self._lock:
            await conn.execute(
                """
                INSERT INTO ephemeral_tokens (token_id, expires_at_epoch_ms, revoked)
                VALUES (?, ?, 0)
                ON CONFLICT(token_id) DO UPDATE SET
                    expires_at_epoch_ms = excluded.expires_at_epoch_ms,
                    revoked = 0;
                """,
                (tok, expires_ms),
            )
            await conn.commit()
        return EphemeralTokenRecord(
            token_id=tok,
            expires_at_epoch_ms=expires_ms,
            revoked=False,
        )

    async def validate_ephemeral_token(
        self,
        token_id: str,
        *,
        now_epoch_ms: int | None = None,
    ) -> bool:
        """Return True iff the ephemeral token exists, is unrevoked, and has not expired."""
        if not token_id:
            return False
        check_ms = now_epoch_ms if now_epoch_ms is not None else _epoch_ms_now()
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT expires_at_epoch_ms, revoked
                FROM ephemeral_tokens
                WHERE token_id = ?;
                """,
                (token_id,),
            ) as cursor:
                row = await cursor.fetchone()
        if row is None:
            return False
        if int(row["revoked"]) != 0:
            return False
        return check_ms < int(row["expires_at_epoch_ms"])

    async def revoke_ephemeral_token(self, token_id: str) -> None:
        """Revoke an existing ephemeral token immediately."""
        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                "UPDATE ephemeral_tokens SET revoked = 1 WHERE token_id = ?;",
                (token_id,),
            )
            await conn.commit()

    async def upsert_memory(
        self,
        key: str,
        value: str,
        *,
        category: str = "preference",
        quarantine: bool = True,
    ) -> UserMemoryRecord:
        """Create or update a persistent user memory entry in SQLite."""
        redacted_key_raw = redact_secrets(key)
        redacted_val_raw = redact_secrets(value)
        clean_key = _sanitize_clean_memory_text(
            redacted_key_raw, source="memory_key", max_chars=80
        ).strip()
        if not clean_key:
            raise ValueError("Memory key must not be blank")
        clean_cat = (
            _sanitize_clean_memory_text(category, source="memory_category", max_chars=40).strip()
            or "preference"
        )
        clean_val = redact_secrets(
            _sanitize_clean_memory_text(
                redacted_val_raw, source=f"memory:{clean_key}", max_chars=500
            )
        )
        if not clean_val:
            raise ValueError("Memory value must not be blank")

        updated_utc = _utc_iso_now()
        async with self._lock:
            conn = self._require_conn()
            await conn.execute(
                """
                INSERT INTO user_memories (memory_key, category, value_text, updated_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(memory_key) DO UPDATE SET
                    category = excluded.category,
                    value_text = excluded.value_text,
                    updated_utc = excluded.updated_utc;
                """,
                (clean_key, clean_cat, clean_val, updated_utc),
            )
            await conn.execute(
                "DELETE FROM user_memories_fts WHERE memory_key = ?;",
                (clean_key,),
            )
            await conn.execute(
                """
                INSERT INTO user_memories_fts (memory_key, category, value_text)
                VALUES (?, ?, ?);
                """,
                (clean_key, clean_cat, clean_val),
            )
            await conn.commit()

        embedder = self._embedder
        if embedder is not None and embedder.available():
            try:
                vec = await embedder.aembed_text(f"{clean_key} ({clean_cat}): {clean_val}")
                blob = encode_vector_blob(vec)
                async with self._lock:
                    conn = self._require_conn()
                    async with conn.execute(
                        "SELECT 1 FROM user_memories WHERE memory_key = ?;",
                        (clean_key,),
                    ) as cursor:
                        exists = await cursor.fetchone()
                    if exists is not None:
                        await conn.execute(
                            """
                            INSERT INTO user_memory_vectors (
                                memory_key, embedding_blob, updated_utc
                            )
                            VALUES (?, ?, ?)
                            ON CONFLICT(memory_key) DO UPDATE SET
                                embedding_blob = excluded.embedding_blob,
                                updated_utc = excluded.updated_utc;
                            """,
                            (clean_key, blob, updated_utc),
                        )
                        await conn.commit()
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("memory_vector_upsert_failed", key=clean_key, error=str(exc))

        return UserMemoryRecord(
            memory_key=clean_key,
            category=clean_cat,
            value_text=clean_val,
            updated_utc=updated_utc,
        )

    @staticmethod
    def _escape_like(needle: str) -> str:
        return needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    async def recall_memories(
        self,
        query: str = "",
        *,
        category: str | None = None,
        limit: int = 20,
    ) -> list[UserMemoryRecord]:
        """Hybrid search across user_memories using LIKE + FTS5 BM25 + optional vector cosine."""
        if limit <= 0:
            return []
        clean_query = query.strip()
        clean_cat = category.strip() if category else ""
        if not clean_query:
            async with self._lock:
                conn = self._require_conn()
                if clean_cat:
                    async with conn.execute(
                        """
                        SELECT memory_key, category, value_text, updated_utc
                        FROM user_memories
                        WHERE LOWER(category) = LOWER(?)
                        ORDER BY updated_utc DESC
                        LIMIT ?;
                        """,
                        (clean_cat, limit),
                    ) as cursor:
                        rows = await cursor.fetchall()
                else:
                    async with conn.execute(
                        """
                        SELECT memory_key, category, value_text, updated_utc
                        FROM user_memories
                        ORDER BY updated_utc DESC
                        LIMIT ?;
                        """,
                        (limit,),
                    ) as cursor:
                        rows = await cursor.fetchall()
            return [
                UserMemoryRecord(
                    memory_key=str(row["memory_key"]),
                    category=str(row["category"]),
                    value_text=str(row["value_text"]),
                    updated_utc=str(row["updated_utc"]),
                )
                for row in rows
            ]

        like = f"%{self._escape_like(clean_query)}%"
        fts_expr = build_fts5_match_query(clean_query)
        candidate_cap = max(limit * 3, 25)

        async with self._lock:
            conn = self._require_conn()
            if clean_cat:
                async with conn.execute(
                    """
                    SELECT memory_key, category, value_text, updated_utc
                    FROM user_memories
                    WHERE (
                        LOWER(memory_key) LIKE LOWER(?) ESCAPE '\\'
                        OR LOWER(value_text) LIKE LOWER(?) ESCAPE '\\'
                    )
                      AND LOWER(category) = LOWER(?)
                    ORDER BY updated_utc DESC
                    LIMIT ?;
                    """,
                    (like, like, clean_cat, candidate_cap),
                ) as cursor:
                    like_rows = await cursor.fetchall()
            else:
                async with conn.execute(
                    """
                    SELECT memory_key, category, value_text, updated_utc
                    FROM user_memories
                    WHERE LOWER(memory_key) LIKE LOWER(?) ESCAPE '\\'
                       OR LOWER(value_text) LIKE LOWER(?) ESCAPE '\\'
                    ORDER BY updated_utc DESC
                    LIMIT ?;
                    """,
                    (like, like, candidate_cap),
                ) as cursor:
                    like_rows = await cursor.fetchall()

            fts_rows: list[aiosqlite.Row] = []
            if fts_expr:
                if clean_cat:
                    async with conn.execute(
                        """
                        SELECT um.memory_key, um.category, um.value_text, um.updated_utc
                        FROM user_memories_fts
                        JOIN user_memories um ON um.memory_key = user_memories_fts.memory_key
                        WHERE user_memories_fts MATCH ?
                          AND LOWER(um.category) = LOWER(?)
                        ORDER BY bm25(user_memories_fts) ASC
                        LIMIT ?;
                        """,
                        (fts_expr, clean_cat, candidate_cap),
                    ) as cursor:
                        fts_rows = list(await cursor.fetchall())
                else:
                    async with conn.execute(
                        """
                        SELECT um.memory_key, um.category, um.value_text, um.updated_utc
                        FROM user_memories_fts
                        JOIN user_memories um ON um.memory_key = user_memories_fts.memory_key
                        WHERE user_memories_fts MATCH ?
                        ORDER BY bm25(user_memories_fts) ASC
                        LIMIT ?;
                        """,
                        (fts_expr, candidate_cap),
                    ) as cursor:
                        fts_rows = list(await cursor.fetchall())

            vec_db_rows: list[aiosqlite.Row] = []
            embedder = self._embedder
            if embedder is not None and embedder.available():
                if clean_cat:
                    async with conn.execute(
                        """
                        SELECT um.memory_key, um.category, um.value_text, um.updated_utc,
                               v.embedding_blob
                        FROM user_memory_vectors v
                        JOIN user_memories um ON um.memory_key = v.memory_key
                        WHERE LOWER(um.category) = LOWER(?);
                        """,
                        (clean_cat,),
                    ) as cursor:
                        vec_db_rows = list(await cursor.fetchall())
                else:
                    async with conn.execute(
                        """
                        SELECT um.memory_key, um.category, um.value_text, um.updated_utc,
                               v.embedding_blob
                        FROM user_memory_vectors v
                        JOIN user_memories um ON um.memory_key = v.memory_key;
                        """
                    ) as cursor:
                        vec_db_rows = list(await cursor.fetchall())

        records_by_key: dict[str, UserMemoryRecord] = {}
        like_keys: list[str] = []
        for row in like_rows:
            rec = UserMemoryRecord(
                memory_key=str(row["memory_key"]),
                category=str(row["category"]),
                value_text=str(row["value_text"]),
                updated_utc=str(row["updated_utc"]),
            )
            records_by_key[rec.memory_key] = rec
            like_keys.append(rec.memory_key)

        fts_keys: list[str] = []
        for row in fts_rows:
            k = str(row["memory_key"])
            if k not in records_by_key:
                records_by_key[k] = UserMemoryRecord(
                    memory_key=k,
                    category=str(row["category"]),
                    value_text=str(row["value_text"]),
                    updated_utc=str(row["updated_utc"]),
                )
            fts_keys.append(k)

        vec_keys: list[str] = []
        if vec_db_rows and embedder is not None and embedder.available():
            try:
                query_vec = await embedder.aembed_text(clean_query)
                expected_dim = int(query_vec.shape[0])
                cand_ids: list[str] = []
                cand_mats: list[NDArray[np.float32]] = []
                for row in vec_db_rows:
                    try:
                        decoded = decode_vector_blob(bytes(row["embedding_blob"]))
                    except (ValueError, TypeError):
                        continue
                    if decoded.shape[0] != expected_dim:
                        continue
                    k = str(row["memory_key"])
                    if k not in records_by_key:
                        records_by_key[k] = UserMemoryRecord(
                            memory_key=k,
                            category=str(row["category"]),
                            value_text=str(row["value_text"]),
                            updated_utc=str(row["updated_utc"]),
                        )
                    cand_ids.append(k)
                    cand_mats.append(decoded)
                if cand_ids:
                    mat = np.stack(cand_mats, axis=0)
                    top_vec = cosine_top_k(query_vec, cand_ids, mat, top_k=15)
                    vec_keys = [cid for cid, score in top_vec if score > 0.15]
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("memory_vector_search_failed", error=str(exc))

        # Preserve lexical priority cleanly while fusing semantic vector hits.
        combined_text_ranks = list(dict.fromkeys([*like_keys, *fts_keys]))
        fused = reciprocal_rank_fusion(combined_text_ranks, vec_keys, k=60)
        return [records_by_key[k] for k, _ in fused[:limit] if k in records_by_key]

    async def list_memories(self, *, limit: int = 100) -> list[UserMemoryRecord]:
        """Return all stored user_memories ordered by most recently updated."""
        return await self.recall_memories("", category=None, limit=limit)

    async def delete_memory(self, key: str) -> bool:
        """Delete a single user memory by key; return True if a row was removed."""
        clean_key = key.strip()
        if not clean_key:
            return False
        conn = self._require_conn()
        async with self._lock:
            cursor = await conn.execute(
                "DELETE FROM user_memories WHERE memory_key = ?;",
                (clean_key,),
            )
            await conn.execute(
                "DELETE FROM user_memories_fts WHERE memory_key = ?;",
                (clean_key,),
            )
            await conn.execute(
                "DELETE FROM user_memory_vectors WHERE memory_key = ?;",
                (clean_key,),
            )
            await conn.commit()
            return cursor.rowcount > 0

    async def clear_memories(self) -> int:
        """Delete all stored user_memories; return number of deleted entries."""
        conn = self._require_conn()
        async with self._lock:
            cursor = await conn.execute("DELETE FROM user_memories;")
            await conn.execute("DELETE FROM user_memories_fts;")
            await conn.execute("DELETE FROM user_memory_vectors;")
            await conn.commit()
            return int(cursor.rowcount)

    async def get_operator_settings(self) -> OperatorSettingsSnapshot:
        """Load persisted weather, custom RSS, allowlist, and privacy settings."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                "SELECT setting_key, value_json, updated_utc FROM operator_settings;"
            ) as cursor:
                rows = await cursor.fetchall()

        by_key: dict[str, tuple[str, str]] = {
            str(r["setting_key"]): (str(r["value_json"]), str(r["updated_utc"])) for r in rows
        }
        latest_ts = max((ts for _, ts in by_key.values()), default="")

        weather_rec: WeatherSettingsRecord | None = None
        if "weather" in by_key:
            raw_json, w_ts = by_key["weather"]
            try:
                payload = json.loads(raw_json)
                if isinstance(payload, dict):
                    u_val: WeatherUnit = (
                        "fahrenheit" if payload.get("units") == "fahrenheit" else "celsius"
                    )
                    weather_rec = WeatherSettingsRecord(
                        city=str(payload.get("city") or ""),
                        latitude=float(payload["latitude"]),
                        longitude=float(payload["longitude"]),
                        units=u_val,
                        updated_utc=w_ts,
                    )
            except (KeyError, TypeError, ValueError):
                weather_rec = None

        rss_list: list[CustomRssFeedRecord] = []
        if "rss_feeds" in by_key:
            raw_rss, _ = by_key["rss_feeds"]
            try:
                parsed_rss = json.loads(raw_rss)
                if isinstance(parsed_rss, list):
                    for item in parsed_rss:
                        if not isinstance(item, dict):
                            continue
                        rss_list.append(
                            CustomRssFeedRecord(
                                id=str(item.get("id") or ""),
                                name=str(item.get("name") or ""),
                                url=str(item.get("url") or ""),
                                category=str(item.get("category") or "world"),
                                enabled=bool(item.get("enabled", True)),
                            )
                        )
            except ValueError:
                rss_list = []

        allowlist: list[str] = []
        if "custom_tier1_apps" in by_key:
            raw_apps, _ = by_key["custom_tier1_apps"]
            try:
                parsed_apps = json.loads(raw_apps)
                if isinstance(parsed_apps, list):
                    allowlist = [str(a) for a in parsed_apps if isinstance(a, str) and a.strip()]
            except ValueError:
                allowlist = []

        privacy_list: list[CustomPrivacyRuleRecord] = []
        if "custom_privacy_rules" in by_key:
            raw_priv, _ = by_key["custom_privacy_rules"]
            try:
                parsed_priv = json.loads(raw_priv)
                if isinstance(parsed_priv, list):
                    for item in parsed_priv:
                        if not isinstance(item, dict):
                            continue
                        kind_raw = str(item.get("kind") or "title")
                        kind_val: PrivacyRuleKind = (
                            "process"
                            if kind_raw == "process"
                            else ("domain" if kind_raw == "domain" else "title")
                        )
                        privacy_list.append(
                            CustomPrivacyRuleRecord(
                                id=str(item.get("id") or ""),
                                pattern=str(item.get("pattern") or ""),
                                kind=kind_val,
                            )
                        )
            except ValueError:
                privacy_list = []

        a11y_rec = AccessibilitySettingsRecord()
        if "accessibility" in by_key:
            raw_a11y, _ = by_key["accessibility"]
            try:
                parsed_a11y = json.loads(raw_a11y)
                if isinstance(parsed_a11y, dict):
                    raw_scale = int(parsed_a11y.get("fontScale", 100))
                    scale_val = raw_scale if raw_scale in {100, 115, 130} else 100
                    raw_hk = parsed_a11y.get("hotkeys")
                    hk_clean = dict(HOTKEY_ACTION_DEFAULTS)
                    if isinstance(raw_hk, dict):
                        with_str = {str(k): str(v) for k, v in raw_hk.items()}
                        try:
                            hk_clean = validate_hotkey_map(with_str)
                        except ValueError:
                            hk_clean = dict(HOTKEY_ACTION_DEFAULTS)
                    a11y_rec = AccessibilitySettingsRecord(
                        high_contrast=bool(parsed_a11y.get("highContrast", False)),
                        font_scale=scale_val,
                        verbose_audio_readback=bool(
                            parsed_a11y.get("verboseAudioReadback", False)
                        ),
                        hotkeys=hk_clean,
                    )
            except (TypeError, ValueError):
                a11y_rec = AccessibilitySettingsRecord()

        audio_def_rec = AudioDefaultsRecord()
        if "audio_defaults" in by_key:
            raw_aud, _ = by_key["audio_defaults"]
            try:
                parsed_aud = json.loads(raw_aud)
                if isinstance(parsed_aud, dict):
                    raw_in = parsed_aud.get("inputDevice")
                    raw_out = parsed_aud.get("outputDevice")
                    in_val = (
                        sanitize_plain_text(str(raw_in), max_chars=160).strip()
                        if isinstance(raw_in, str) and raw_in.strip()
                        else None
                    )
                    out_val = (
                        sanitize_plain_text(str(raw_out), max_chars=160).strip()
                        if isinstance(raw_out, str) and raw_out.strip()
                        else None
                    )
                    raw_pol = parsed_aud.get("autoSwitchPolicy")
                    pol_val: Literal["auto", "ask"] | None = None
                    if raw_pol == "auto":
                        pol_val = "auto"
                    elif raw_pol == "ask":
                        pol_val = "ask"
                    audio_def_rec = AudioDefaultsRecord(
                        input_device=in_val,
                        output_device=out_val,
                        auto_switch_policy=pol_val,
                    )
            except ValueError:
                audio_def_rec = AudioDefaultsRecord()

        return OperatorSettingsSnapshot(
            weather=weather_rec,
            rss_feeds=rss_list,
            custom_tier1_apps=allowlist,
            custom_privacy_rules=privacy_list,
            updated_utc=latest_ts,
            accessibility=a11y_rec,
            audio_defaults=audio_def_rec,
        )

    async def _upsert_setting_json(self, setting_key: str, value: Any) -> str:
        now_utc = _utc_iso_now()
        encoded = json.dumps(value, separators=(",", ":"))
        async with self._lock:
            conn = self._require_conn()
            await conn.execute(
                """
                INSERT INTO operator_settings (setting_key, value_json, updated_utc)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_utc = excluded.updated_utc;
                """,
                (setting_key, encoded, now_utc),
            )
            await conn.commit()
        return now_utc

    async def update_weather_settings(
        self,
        *,
        city: str,
        latitude: float,
        longitude: float,
        units: WeatherUnit = "celsius",
    ) -> WeatherSettingsRecord:
        """Validate and persist custom weather city, coordinates, and temperature units."""
        clean_city = sanitize_plain_text(city, max_chars=80).strip()
        if not clean_city:
            raise ValueError("City name must not be empty")
        if not math.isfinite(latitude) or not (-90.0 <= latitude <= 90.0):
            raise ValueError("Latitude must be between -90.0 and 90.0")
        if not math.isfinite(longitude) or not (-180.0 <= longitude <= 180.0):
            raise ValueError("Longitude must be between -180.0 and 180.0")
        if units not in {"celsius", "fahrenheit"}:
            raise ValueError("Units must be 'celsius' or 'fahrenheit'")
        lat_rounded = round(float(latitude), 4)
        lon_rounded = round(float(longitude), 4)
        payload = {
            "city": clean_city,
            "latitude": lat_rounded,
            "longitude": lon_rounded,
            "units": units,
        }
        updated_utc = await self._upsert_setting_json("weather", payload)
        return WeatherSettingsRecord(
            city=clean_city,
            latitude=lat_rounded,
            longitude=lon_rounded,
            units=units,
            updated_utc=updated_utc,
        )

    async def set_custom_rss_feeds(
        self,
        feeds: list[CustomRssFeedRecord],
    ) -> list[CustomRssFeedRecord]:
        """Validate (HTTPS + SSRF-proof) and persist user-configured RSS feeds."""
        if len(feeds) > 20:
            raise ValueError("Maximum 20 custom RSS feeds supported")
        cleaned: list[CustomRssFeedRecord] = []
        seen_ids: set[str] = set()
        seen_urls: set[str] = set()
        for item in feeds:
            valid_url = validate_custom_rss_feed_url(item.url)
            if valid_url in seen_urls:
                raise ValueError(f"Duplicate RSS feed URL: {valid_url}")
            seen_urls.add(valid_url)
            clean_name = sanitize_plain_text(item.name, max_chars=60).strip()
            if not clean_name:
                raise ValueError("RSS feed name must not be empty")
            cat_lower = item.category.strip().lower()
            try:
                cat_enum = NewsCategory(cat_lower)
            except ValueError:
                cat_enum = NewsCategory.WORLD
            if cat_enum == NewsCategory.WEATHER:
                cat_enum = NewsCategory.WORLD
            feed_id = (
                sanitize_plain_text(item.id, max_chars=48).strip()
                or f"rss_{secrets.token_hex(4)}"
            )
            if feed_id in seen_ids:
                feed_id = f"{feed_id}_{secrets.token_hex(2)}"
            seen_ids.add(feed_id)
            cleaned.append(
                CustomRssFeedRecord(
                    id=feed_id,
                    name=clean_name,
                    url=valid_url,
                    category=cat_enum.value,
                    enabled=bool(item.enabled),
                )
            )
        await self._upsert_setting_json("rss_feeds", [asdict(f) for f in cleaned])
        return cleaned

    async def set_custom_tier1_apps(self, apps: list[str]) -> list[str]:
        """Validate against Tier-3 hard-blocks and persist user custom Tier-1 apps."""
        if len(apps) > 100:
            raise ValueError("Maximum 100 custom allowlisted applications supported")
        validated: list[str] = []
        seen: set[str] = set()
        for app in apps:
            stem = validate_custom_tier1_app_name(app)
            if stem not in seen:
                seen.add(stem)
                validated.append(stem)
        await self._upsert_setting_json("custom_tier1_apps", validated)
        return validated

    async def set_custom_privacy_rules(
        self,
        rules: list[CustomPrivacyRuleRecord],
    ) -> list[CustomPrivacyRuleRecord]:
        """Validate additive privacy rules and persist them without touching core rules."""
        if len(rules) > 100:
            raise ValueError("Maximum 100 custom privacy rules supported")
        cleaned: list[CustomPrivacyRuleRecord] = []
        seen_pairs: set[tuple[str, str]] = set()
        seen_ids: set[str] = set()
        for rule in rules:
            pat, kind = validate_custom_privacy_rule(rule.pattern, rule.kind)
            pair = (kind, pat.lower())
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            rid = (
                sanitize_plain_text(rule.id, max_chars=48).strip()
                or f"priv_{secrets.token_hex(4)}"
            )
            if rid in seen_ids:
                rid = f"{rid}_{secrets.token_hex(2)}"
            seen_ids.add(rid)
            cleaned.append(CustomPrivacyRuleRecord(id=rid, pattern=pat, kind=kind))
        await self._upsert_setting_json("custom_privacy_rules", [asdict(r) for r in cleaned])
        return cleaned

    async def update_accessibility_settings(
        self,
        *,
        high_contrast: bool,
        font_scale: int,
        verbose_audio_readback: bool,
        hotkeys: Mapping[str, str],
    ) -> AccessibilitySettingsRecord:
        """Validate and persist accessibility UI scale, contrast, readback, and hotkeys."""
        if font_scale not in {100, 115, 130}:
            raise ValueError("fontScale must be one of 100, 115, or 130")
        validated_hotkeys = validate_hotkey_map(hotkeys)
        payload = {
            "highContrast": bool(high_contrast),
            "fontScale": int(font_scale),
            "verboseAudioReadback": bool(verbose_audio_readback),
            "hotkeys": validated_hotkeys,
        }
        await self._upsert_setting_json("accessibility", payload)
        return AccessibilitySettingsRecord(
            high_contrast=bool(high_contrast),
            font_scale=int(font_scale),
            verbose_audio_readback=bool(verbose_audio_readback),
            hotkeys=validated_hotkeys,
        )

    async def update_audio_defaults(
        self,
        *,
        input_device: str | None = None,
        output_device: str | None = None,
        auto_switch_policy: Literal["auto", "ask"] | None = None,
    ) -> AudioDefaultsRecord:
        """Persist preferred input microphone, output speaker, and hot-plug policy."""
        clean_in = (
            sanitize_plain_text(input_device, max_chars=160).strip()
            if input_device is not None and input_device.strip()
            else None
        )
        clean_out = (
            sanitize_plain_text(output_device, max_chars=160).strip()
            if output_device is not None and output_device.strip()
            else None
        )
        clean_pol: Literal["auto", "ask"] | None = None
        if auto_switch_policy is not None:
            if auto_switch_policy not in {"auto", "ask"}:
                raise ValueError("auto_switch_policy must be 'auto' or 'ask'")
            clean_pol = auto_switch_policy
        await self._upsert_setting_json(
            "audio_defaults",
            {
                "inputDevice": clean_in,
                "outputDevice": clean_out,
                "autoSwitchPolicy": clean_pol,
            },
        )
        return AudioDefaultsRecord(
            input_device=clean_in,
            output_device=clean_out,
            auto_switch_policy=clean_pol,
        )

    async def reset_operator_settings(
        self,
        section: SettingsResetSection = "all",
    ) -> OperatorSettingsSnapshot:
        """Reset one or all persisted operator_settings sections back to clean defaults."""
        key_section_map: dict[SettingsResetSection, tuple[str, ...]] = {
            "weather": ("weather",),
            "rss": ("rss_feeds",),
            "allowlist": ("custom_tier1_apps",),
            "privacy": ("custom_privacy_rules",),
            "accessibility": ("accessibility",),
            "audio": ("audio_defaults",),
            "all": (
                "weather",
                "rss_feeds",
                "custom_tier1_apps",
                "custom_privacy_rules",
                "accessibility",
                "audio_defaults",
            ),
        }
        if section not in key_section_map:
            raise ValueError(f"Unknown settings reset section: {section!r}")
        conn = self._require_conn()
        async with self._lock:
            if section == "weather":
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key = ?;",
                    ("weather",),
                )
            elif section == "rss":
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key = ?;",
                    ("rss_feeds",),
                )
            elif section == "allowlist":
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key = ?;",
                    ("custom_tier1_apps",),
                )
            elif section == "privacy":
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key = ?;",
                    ("custom_privacy_rules",),
                )
            elif section == "accessibility":
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key = ?;",
                    ("accessibility",),
                )
            elif section == "audio":
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key = ?;",
                    ("audio_defaults",),
                )
            else:
                await conn.execute(
                    "DELETE FROM operator_settings WHERE setting_key IN (?, ?, ?, ?, ?, ?);",
                    (
                        "weather",
                        "rss_feeds",
                        "custom_tier1_apps",
                        "custom_privacy_rules",
                        "accessibility",
                        "audio_defaults",
                    ),
                )
            await conn.commit()
        return await self.get_operator_settings()

    @staticmethod
    def _slugify_routine_name(name: str) -> str:
        raw = "".join(ch.lower() if ch.isalnum() else "_" for ch in name.strip())
        parts = [p for p in raw.split("_") if p]
        slug = "_".join(parts)[:64]
        return slug or f"routine_{secrets.token_hex(4)}"

    @staticmethod
    def _row_to_routine_record(row: aiosqlite.Row) -> VoiceRoutineRecord:
        triggers_raw = json.loads(str(row["trigger_phrases_json"]))
        triggers = tuple(
            sanitize_plain_text(str(item), max_chars=120)
            for item in triggers_raw
            if isinstance(item, str) and sanitize_plain_text(item, max_chars=120)
        )
        steps_raw = json.loads(str(row["steps_json"]))
        steps: list[VoiceRoutineStepData] = []
        if isinstance(steps_raw, list):
            for st in steps_raw:
                if not isinstance(st, Mapping):
                    continue
                on_err_raw = str(st.get("onError") or st.get("on_error") or "continue")
                on_err: Literal["stop", "continue"] = (
                    "stop" if on_err_raw == "stop" else "continue"
                )
                raw_args = st.get("arguments")
                args_dict = dict(raw_args) if isinstance(raw_args, Mapping) else {}
                raw_label = st.get("label")
                clean_label = (
                    sanitize_plain_text(str(raw_label), max_chars=120) or None
                    if isinstance(raw_label, str) and raw_label.strip()
                    else None
                )
                target_plat = _normalize_step_target_platform(
                    st.get("targetPlatform") or st.get("target_platform")
                )
                steps.append(
                    VoiceRoutineStepData(
                        tool_name=str(st.get("toolName") or st.get("tool_name") or ""),
                        arguments=args_dict,
                        delay_ms=max(
                            0, min(10_000, int(st.get("delayMs", st.get("delay_ms", 0)) or 0))
                        ),
                        on_error=on_err,
                        label=clean_label,
                        target_platform=target_plat,
                    )
                )
        return VoiceRoutineRecord(
            routine_id=str(row["routine_id"]),
            slug=str(row["slug"]),
            name=str(row["name"]),
            trigger_phrases=triggers,
            description=str(row["description"]),
            steps=tuple(steps),
            enabled=bool(int(row["enabled"])),
            is_builtin=bool(int(row["is_builtin"])),
            run_count=int(row["run_count"]),
            last_run_utc=str(row["last_run_utc"]) if row["last_run_utc"] is not None else None,
            created_utc=str(row["created_utc"]),
            updated_utc=str(row["updated_utc"]),
        )

    async def list_routines(self, *, enabled_only: bool = False) -> list[VoiceRoutineRecord]:
        """List saved voice routines ordered by built-in/recent order."""
        async with self._lock:
            conn = self._require_conn()
            if enabled_only:
                async with conn.execute(
                    """
                    SELECT routine_id, slug, name, trigger_phrases_json, description, steps_json,
                           enabled, is_builtin, run_count, last_run_utc, created_utc, updated_utc
                    FROM voice_routines
                    WHERE enabled = 1
                    ORDER BY updated_utc DESC, name ASC;
                    """
                ) as cursor:
                    rows = await cursor.fetchall()
            else:
                async with conn.execute(
                    """
                    SELECT routine_id, slug, name, trigger_phrases_json, description, steps_json,
                           enabled, is_builtin, run_count, last_run_utc, created_utc, updated_utc
                    FROM voice_routines
                    ORDER BY updated_utc DESC, name ASC;
                    """
                ) as cursor:
                    rows = await cursor.fetchall()
        return [self._row_to_routine_record(row) for row in rows]

    async def get_routine(self, routine_id_or_slug: str) -> VoiceRoutineRecord | None:
        """Fetch a saved voice routine by routine_id or slug."""
        key = routine_id_or_slug.strip()
        if not key:
            return None
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT routine_id, slug, name, trigger_phrases_json, description, steps_json,
                       enabled, is_builtin, run_count, last_run_utc, created_utc, updated_utc
                FROM voice_routines
                WHERE routine_id = ? OR LOWER(slug) = LOWER(?)
                LIMIT 1;
                """,
                (key, key),
            ) as cursor:
                row = await cursor.fetchone()
        return self._row_to_routine_record(row) if row is not None else None

    async def upsert_routine(
        self,
        *,
        name: str,
        trigger_phrases: tuple[str, ...] | list[str],
        steps: tuple[VoiceRoutineStepData, ...] | list[VoiceRoutineStepData],
        description: str = "",
        enabled: bool = True,
        routine_id: str | None = None,
        is_builtin: bool = False,
    ) -> VoiceRoutineRecord:
        """Create or update a persisted voice routine in SQLite WAL."""
        clean_name = sanitize_plain_text(name, max_chars=80)
        if not clean_name:
            raise ValueError("Routine name must not be empty")
        clean_desc = sanitize_plain_text(description, max_chars=240)
        clean_triggers: list[str] = []
        seen_t: set[str] = set()
        for raw_t in trigger_phrases:
            ct = sanitize_plain_text(raw_t, max_chars=120)
            if ct and ct.lower() not in seen_t:
                seen_t.add(ct.lower())
                clean_triggers.append(ct)
        if not clean_triggers:
            clean_triggers.append(clean_name.lower())
        if not steps:
            raise ValueError("Routine must contain at least one step")

        base_slug = self._slugify_routine_name(clean_name)
        steps_payload = [
            {
                "toolName": st.tool_name,
                "arguments": dict(st.arguments),
                "delayMs": int(st.delay_ms),
                "onError": st.on_error,
                **({"label": sanitize_plain_text(st.label, max_chars=120)} if st.label else {}),
                **(
                    {"targetPlatform": _normalize_step_target_platform(st.target_platform)}
                    if _normalize_step_target_platform(st.target_platform) != "host"
                    else {}
                ),
            }
            for st in steps
        ]
        triggers_json = json.dumps(clean_triggers, ensure_ascii=True)
        steps_json = json.dumps(steps_payload, ensure_ascii=True)
        now_utc = _utc_iso_now()

        conn = self._require_conn()
        async with self._lock:
            existing_row: aiosqlite.Row | None = None
            target_id = (routine_id or "").strip()
            if target_id:
                async with conn.execute(
                    "SELECT * FROM voice_routines WHERE routine_id = ? LIMIT 1;",
                    (target_id,),
                ) as cursor:
                    existing_row = await cursor.fetchone()
            else:
                async with conn.execute(
                    "SELECT * FROM voice_routines WHERE LOWER(slug) = LOWER(?) LIMIT 1;",
                    (base_slug,),
                ) as cursor:
                    existing_row = await cursor.fetchone()

            if existing_row is not None:
                final_id = str(existing_row["routine_id"])
                final_slug = str(existing_row["slug"])
                created_utc = str(existing_row["created_utc"])
                run_count = int(existing_row["run_count"])
                last_run_utc = (
                    str(existing_row["last_run_utc"])
                    if existing_row["last_run_utc"] is not None
                    else None
                )
                await conn.execute(
                    """
                    UPDATE voice_routines
                    SET name = ?, trigger_phrases_json = ?, description = ?, steps_json = ?,
                        enabled = ?, is_builtin = ?, updated_utc = ?
                    WHERE routine_id = ?;
                    """,
                    (
                        clean_name,
                        triggers_json,
                        clean_desc,
                        steps_json,
                        1 if enabled else 0,
                        1 if is_builtin else int(existing_row["is_builtin"]),
                        now_utc,
                        final_id,
                    ),
                )
            else:
                final_id = target_id or f"rtn_{secrets.token_hex(6)}"
                final_slug = base_slug
                async with conn.execute(
                    "SELECT 1 FROM voice_routines WHERE LOWER(slug) = LOWER(?) LIMIT 1;",
                    (final_slug,),
                ) as cursor:
                    if await cursor.fetchone() is not None:
                        final_slug = f"{base_slug[:55]}_{secrets.token_hex(3)}"
                created_utc = now_utc
                run_count = 0
                last_run_utc = None
                await conn.execute(
                    """
                    INSERT INTO voice_routines (
                        routine_id, slug, name, trigger_phrases_json, description, steps_json,
                        enabled, is_builtin, run_count, last_run_utc, created_utc, updated_utc
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?);
                    """,
                    (
                        final_id,
                        final_slug,
                        clean_name,
                        triggers_json,
                        clean_desc,
                        steps_json,
                        1 if enabled else 0,
                        1 if is_builtin else 0,
                        created_utc,
                        now_utc,
                    ),
                )
            await conn.commit()

        return VoiceRoutineRecord(
            routine_id=final_id,
            slug=final_slug,
            name=clean_name,
            trigger_phrases=tuple(clean_triggers),
            description=clean_desc,
            steps=tuple(steps),
            enabled=enabled,
            is_builtin=is_builtin,
            run_count=run_count,
            last_run_utc=last_run_utc,
            created_utc=created_utc,
            updated_utc=now_utc,
        )

    async def set_routine_enabled(
        self, routine_id: str, enabled: bool
    ) -> VoiceRoutineRecord | None:
        """Toggle a saved routine's enabled flag."""
        clean_id = routine_id.strip()
        if not clean_id:
            return None
        now_utc = _utc_iso_now()
        conn = self._require_conn()
        async with self._lock:
            cur = await conn.execute(
                """
                UPDATE voice_routines
                SET enabled = ?, updated_utc = ?
                WHERE routine_id = ? OR LOWER(slug) = LOWER(?);
                """,
                (1 if enabled else 0, now_utc, clean_id, clean_id),
            )
            await conn.commit()
            if (cur.rowcount or 0) <= 0:
                return None
        return await self.get_routine(clean_id)

    async def record_routine_run(self, routine_id: str) -> VoiceRoutineRecord | None:
        """Increment execution counter and timestamp for a routine."""
        clean_id = routine_id.strip()
        if not clean_id:
            return None
        now_utc = _utc_iso_now()
        conn = self._require_conn()
        async with self._lock:
            cur = await conn.execute(
                """
                UPDATE voice_routines
                SET run_count = run_count + 1, last_run_utc = ?
                WHERE routine_id = ?;
                """,
                (now_utc, clean_id),
            )
            await conn.commit()
            if (cur.rowcount or 0) <= 0:
                return None
        return await self.get_routine(clean_id)

    async def delete_routine(self, routine_id: str) -> bool:
        """Delete a saved routine by routine_id or slug."""
        clean_id = routine_id.strip()
        if not clean_id:
            return False
        conn = self._require_conn()
        async with self._lock:
            cur = await conn.execute(
                "DELETE FROM voice_routines WHERE routine_id = ? OR LOWER(slug) = LOWER(?);",
                (clean_id, clean_id),
            )
            await conn.commit()
            return (cur.rowcount or 0) > 0

    async def get_onboarding_tour_state(self) -> dict[str, Any] | None:
        """Return persisted Guided Tour state JSON from operator_settings, if present."""
        conn = self._require_conn()
        async with (
            self._lock,
            conn.execute(
                "SELECT value_json FROM operator_settings WHERE setting_key = ?;",
                ("onboarding_tour_state",),
            ) as cursor,
        ):
            row = await cursor.fetchone()
        if row is None or row[0] is None:
            return None
        try:
            decoded = json.loads(str(row[0]))
        except json.JSONDecodeError:
            return None
        return decoded if isinstance(decoded, dict) else None

    async def save_onboarding_tour_state(
        self,
        state_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Persist validated Guided Tour state JSON inside operator_settings."""
        conn = self._require_conn()
        clean_payload = dict(state_payload)
        now_utc = _utc_iso_now()
        async with self._lock:
            await conn.execute(
                """
                INSERT INTO operator_settings (setting_key, value_json, updated_utc)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_utc = excluded.updated_utc;
                """,
                ("onboarding_tour_state", json.dumps(clean_payload), now_utc),
            )
            await conn.commit()
        return clean_payload

    async def seed_default_routines_if_unseeded(
        self,
        starters: tuple[dict[str, Any], ...] | list[dict[str, Any]],
    ) -> bool:
        """Seed starter voice routines once cleanly without resurrecting user-deleted routines."""
        conn = self._require_conn()
        async with self._lock:
            async with conn.execute(
                "SELECT value_json FROM operator_settings WHERE setting_key = ?;",
                ("routines_seeded_v1",),
            ) as cursor:
                if await cursor.fetchone() is not None:
                    return False
            async with conn.execute("SELECT COUNT(*) FROM voice_routines;") as cursor:
                row = await cursor.fetchone()
                existing_count = int(row[0]) if row is not None else 0
            now_utc = _utc_iso_now()
            await conn.execute(
                """
                INSERT INTO operator_settings (setting_key, value_json, updated_utc)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO NOTHING;
                """,
                ("routines_seeded_v1", json.dumps({"seeded": True}), now_utc),
            )
            await conn.commit()

        if existing_count > 0:
            return False
        for item in starters:
            raw_steps = [
                VoiceRoutineStepData(
                    tool_name=str(s["toolName"]),
                    arguments=dict(s.get("arguments") or {}),
                    delay_ms=int(s.get("delayMs") or 0),
                    on_error=(
                        "stop" if str(s.get("onError") or "continue") == "stop" else "continue"
                    ),
                    label=str(s["label"]) if s.get("label") else None,
                )
                for s in item.get("steps", ())
            ]
            await self.upsert_routine(
                name=str(item["name"]),
                trigger_phrases=list(item.get("triggerPhrases") or ()),
                description=str(item.get("description") or ""),
                steps=raw_steps,
                enabled=bool(item.get("enabled", True)),
                routine_id=str(item.get("routineId") or "") or None,
                is_builtin=True,
            )
        return True

    @staticmethod
    def _row_to_reminder(row: aiosqlite.Row) -> ScheduledReminderRecord:
        return ScheduledReminderRecord(
            reminder_id=str(row["reminder_id"]),
            kind=str(row["kind"]),
            title=str(row["title"]),
            due_epoch_ms=int(row["due_epoch_ms"]),
            local_time_hhmm=str(row["local_time_hhmm"]) if row["local_time_hhmm"] else None,
            tz_name=str(row["tz_name"] or "UTC"),
            rrule=str(row["rrule"]) if row["rrule"] else None,
            status=str(row["status"]),
            target_device=str(row["target_device"] or "host"),
            routine_id=str(row["routine_id"]) if row["routine_id"] else None,
            snooze_count=int(row["snooze_count"] or 0),
            created_utc=str(row["created_utc"] or ""),
            updated_utc=str(row["updated_utc"] or ""),
        )

    async def create_reminder(
        self,
        *,
        kind: str,
        title: str,
        due_epoch_ms: int,
        local_time_hhmm: str | None = None,
        tz_name: str = "UTC",
        rrule: str | None = None,
        target_device: str = "host",
        routine_id: str | None = None,
        reminder_id: str | None = None,
    ) -> ScheduledReminderRecord:
        """Create and persist a scheduled alarm, timer, or reminder in SQLite."""
        kind_norm = kind.strip().lower()
        if kind_norm not in {"timer", "alarm", "reminder"}:
            raise ValueError(f"Unsupported reminder kind: {kind!r}")
        clean_title = _sanitize_clean_memory_text(title, source="reminder", max_chars=160)
        if not clean_title:
            raise ValueError("Reminder title must not be empty")
        dev_norm = target_device.strip().lower()
        if dev_norm not in {"host", "android", "both"}:
            dev_norm = "host"
        rid = (reminder_id or f"rem_{secrets.token_urlsafe(8)}").strip()
        clean_hhmm = (
            local_time_hhmm.strip()
            if isinstance(local_time_hhmm, str) and local_time_hhmm.strip()
            else None
        )
        clean_tz = tz_name.strip() or "UTC"
        clean_rrule = rrule.strip().upper() if isinstance(rrule, str) and rrule.strip() else None
        clean_rtn = (
            routine_id.strip() if isinstance(routine_id, str) and routine_id.strip() else None
        )
        now_utc = _utc_iso_now()

        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                """
                INSERT INTO scheduled_reminders (
                    reminder_id, kind, title, due_epoch_ms, local_time_hhmm, tz_name,
                    rrule, status, target_device, routine_id, snooze_count, created_utc, updated_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, ?, 0, ?, ?);
                """,
                (
                    rid,
                    kind_norm,
                    clean_title,
                    int(due_epoch_ms),
                    clean_hhmm,
                    clean_tz,
                    clean_rrule,
                    dev_norm,
                    clean_rtn,
                    now_utc,
                    now_utc,
                ),
            )
            await conn.commit()
        return ScheduledReminderRecord(
            reminder_id=rid,
            kind=kind_norm,
            title=clean_title,
            due_epoch_ms=int(due_epoch_ms),
            local_time_hhmm=clean_hhmm,
            tz_name=clean_tz,
            rrule=clean_rrule,
            status="scheduled",
            target_device=dev_norm,
            routine_id=clean_rtn,
            snooze_count=0,
            created_utc=now_utc,
            updated_utc=now_utc,
        )

    async def get_reminder(self, reminder_id: str) -> ScheduledReminderRecord | None:
        """Fetch a single reminder record by ID, or None if not found."""
        clean_id = reminder_id.strip()
        if not clean_id:
            return None
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT reminder_id, kind, title, due_epoch_ms, local_time_hhmm, tz_name,
                       rrule, status, target_device, routine_id, snooze_count, created_utc,
                       updated_utc
                FROM scheduled_reminders
                WHERE reminder_id = ?;
                """,
                (clean_id,),
            ) as cursor:
                row = await cursor.fetchone()
        return self._row_to_reminder(row) if row is not None else None

    async def list_reminders(
        self,
        *,
        statuses: Sequence[str] | None = None,
        limit: int = 100,
    ) -> list[ScheduledReminderRecord]:
        """List reminders filtered by optional statuses ordered by due_epoch_ms ascending."""
        if limit <= 0:
            return []
        clean_statuses = [str(s).strip().lower() for s in (statuses or ()) if str(s).strip()]
        async with self._lock:
            conn = self._require_conn()
            if clean_statuses:
                padded = list(clean_statuses[:5])
                while len(padded) < 5:
                    padded.append(padded[0])
                async with conn.execute(
                    """
                    SELECT reminder_id, kind, title, due_epoch_ms, local_time_hhmm, tz_name,
                           rrule, status, target_device, routine_id, snooze_count, created_utc,
                           updated_utc
                    FROM scheduled_reminders
                    WHERE status IN (?, ?, ?, ?, ?)
                    ORDER BY due_epoch_ms ASC, created_utc ASC
                    LIMIT ?;
                    """,
                    (*padded, int(limit)),
                ) as cursor:
                    rows = await cursor.fetchall()
            else:
                async with conn.execute(
                    """
                    SELECT reminder_id, kind, title, due_epoch_ms, local_time_hhmm, tz_name,
                           rrule, status, target_device, routine_id, snooze_count, created_utc,
                           updated_utc
                    FROM scheduled_reminders
                    ORDER BY due_epoch_ms ASC, created_utc ASC
                    LIMIT ?;
                    """,
                    (int(limit),),
                ) as cursor:
                    rows = await cursor.fetchall()
        return [self._row_to_reminder(r) for r in rows]

    async def list_due_reminders(self, now_epoch_ms: int) -> list[ScheduledReminderRecord]:
        """Return scheduled/snoozed reminders whose due_epoch_ms <= now_epoch_ms."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT reminder_id, kind, title, due_epoch_ms, local_time_hhmm, tz_name,
                       rrule, status, target_device, routine_id, snooze_count, created_utc,
                       updated_utc
                FROM scheduled_reminders
                WHERE status IN ('scheduled', 'snoozed')
                  AND due_epoch_ms <= ?
                ORDER BY due_epoch_ms ASC, created_utc ASC;
                """,
                (int(now_epoch_ms),),
            ) as cursor:
                rows = await cursor.fetchall()
        return [self._row_to_reminder(r) for r in rows]

    async def update_reminder_state(
        self,
        reminder_id: str,
        *,
        status: str,
        due_epoch_ms: int | None = None,
        snooze_count: int | None = None,
    ) -> ScheduledReminderRecord | None:
        """Update reminder status and optional next due timestamp or snooze count."""
        clean_id = reminder_id.strip()
        if not clean_id:
            return None
        status_norm = status.strip().lower()
        if status_norm not in {"scheduled", "ringing", "snoozed", "dismissed", "paused"}:
            raise ValueError(f"Unsupported reminder status: {status!r}")
        now_utc = _utc_iso_now()
        due_val = int(due_epoch_ms) if due_epoch_ms is not None else None
        snooze_val = max(0, int(snooze_count)) if snooze_count is not None else None

        conn = self._require_conn()
        async with self._lock:
            cur = await conn.execute(
                """
                UPDATE scheduled_reminders
                SET status = ?,
                    updated_utc = ?,
                    due_epoch_ms = COALESCE(?, due_epoch_ms),
                    snooze_count = COALESCE(?, snooze_count)
                WHERE reminder_id = ?;
                """,
                (status_norm, now_utc, due_val, snooze_val, clean_id),
            )
            await conn.commit()
            if (cur.rowcount or 0) <= 0:
                return None
        return await self.get_reminder(clean_id)

    async def delete_reminder(self, reminder_id: str) -> bool:
        """Delete a scheduled reminder by ID; return True if removed."""
        clean_id = reminder_id.strip()
        if not clean_id:
            return False
        conn = self._require_conn()
        async with self._lock:
            cur = await conn.execute(
                "DELETE FROM scheduled_reminders WHERE reminder_id = ?;",
                (clean_id,),
            )
            await conn.commit()
            return (cur.rowcount or 0) > 0

    @staticmethod
    def _row_to_knowledge_source(row: aiosqlite.Row) -> KnowledgeSourceRecord:
        return KnowledgeSourceRecord(
            source_id=str(row["source_id"]),
            scope=str(row["scope"]),
            root_rel_path=str(row["root_rel_path"] or ""),
            enabled=bool(int(row["enabled"])),
            last_indexed_utc=str(row["last_indexed_utc"]) if row["last_indexed_utc"] else None,
            created_utc=str(row["created_utc"] or ""),
        )

    @staticmethod
    def _row_to_knowledge_chunk(row: aiosqlite.Row) -> KnowledgeChunkRecord:
        return KnowledgeChunkRecord(
            chunk_id=str(row["chunk_id"]),
            source_id=str(row["source_id"]),
            scope=str(row["scope"]),
            rel_path=str(row["rel_path"]),
            chunk_index=int(row["chunk_index"]),
            mtime_ns=int(row["mtime_ns"]),
            sha256=str(row["sha256"]),
            content_text=str(row["content_text"]),
        )

    async def upsert_knowledge_source(
        self,
        *,
        source_id: str,
        scope: str,
        root_rel_path: str = "",
        enabled: bool = True,
    ) -> KnowledgeSourceRecord:
        """Register or update an opted-in directory source in knowledge_sources."""
        now_utc = _utc_iso_now()
        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                """
                INSERT INTO knowledge_sources (
                    source_id, scope, root_rel_path, enabled, last_indexed_utc, created_utc
                )
                VALUES (?, ?, ?, ?, NULL, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    scope = excluded.scope,
                    root_rel_path = excluded.root_rel_path,
                    enabled = excluded.enabled;
                """,
                (source_id, scope, root_rel_path, 1 if enabled else 0, now_utc),
            )
            await conn.commit()
            async with conn.execute(
                """
                SELECT source_id, scope, root_rel_path, enabled, last_indexed_utc, created_utc
                FROM knowledge_sources
                WHERE source_id = ?;
                """,
                (source_id,),
            ) as cursor:
                row = await cursor.fetchone()
        if row is None:
            return KnowledgeSourceRecord(
                source_id=source_id,
                scope=scope,
                root_rel_path=root_rel_path,
                enabled=enabled,
                created_utc=now_utc,
            )
        return self._row_to_knowledge_source(row)

    async def list_knowledge_sources(self) -> list[KnowledgeSourceRecord]:
        """List all persisted knowledge_sources ordered by creation time."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT source_id, scope, root_rel_path, enabled, last_indexed_utc, created_utc
                FROM knowledge_sources
                ORDER BY created_utc ASC, source_id ASC;
                """
            ) as cursor:
                rows = await cursor.fetchall()
        return [self._row_to_knowledge_source(r) for r in rows]

    async def remove_knowledge_source(self, source_id: str) -> bool:
        """Delete a registered knowledge source and all associated chunks and FTS entries."""
        clean_id = source_id.strip()
        if not clean_id:
            return False
        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                """
                DELETE FROM knowledge_chunks_fts
                WHERE chunk_id IN (
                    SELECT chunk_id FROM knowledge_chunks WHERE source_id = ?
                );
                """,
                (clean_id,),
            )
            cur = await conn.execute(
                "DELETE FROM knowledge_sources WHERE source_id = ?;",
                (clean_id,),
            )
            await conn.commit()
            return (cur.rowcount or 0) > 0

    async def get_source_chunk_hashes(self, source_id: str) -> dict[str, tuple[int, str]]:
        """Return persisted (mtime_ns, sha256) keyed by rel_path for incremental skipping."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute(
                """
                SELECT DISTINCT rel_path, mtime_ns, sha256
                FROM knowledge_chunks
                WHERE source_id = ?;
                """,
                (source_id,),
            ) as cursor:
                rows = await cursor.fetchall()
        return {
            str(r["rel_path"]): (int(r["mtime_ns"]), str(r["sha256"]))
            for r in rows
        }

    async def replace_file_chunks(
        self,
        *,
        source_id: str,
        scope: str,
        rel_path: str,
        mtime_ns: int,
        sha256: str,
        chunks: Sequence[str],
        embedding_blobs: Sequence[bytes | None],
    ) -> None:
        """Atomically replace all FTS5 and vector chunks for one source file."""
        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                """
                DELETE FROM knowledge_chunks_fts
                WHERE chunk_id IN (
                    SELECT chunk_id FROM knowledge_chunks WHERE source_id = ? AND rel_path = ?
                );
                """,
                (source_id, rel_path),
            )
            await conn.execute(
                "DELETE FROM knowledge_chunks WHERE source_id = ? AND rel_path = ?;",
                (source_id, rel_path),
            )
            for idx, chunk_text_val in enumerate(chunks):
                chunk_id = hashlib.sha256(
                    f"{source_id}:{rel_path}:{idx}".encode()
                ).hexdigest()[:24]
                blob = embedding_blobs[idx] if idx < len(embedding_blobs) else None
                await conn.execute(
                    """
                    INSERT INTO knowledge_chunks (
                        chunk_id, source_id, scope, rel_path, chunk_index,
                        mtime_ns, sha256, content_text, embedding_blob
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        chunk_id,
                        source_id,
                        scope,
                        rel_path,
                        idx,
                        int(mtime_ns),
                        sha256,
                        chunk_text_val,
                        blob,
                    ),
                )
                await conn.execute(
                    """
                    INSERT INTO knowledge_chunks_fts (chunk_id, rel_path, content_text)
                    VALUES (?, ?, ?);
                    """,
                    (chunk_id, rel_path, chunk_text_val),
                )
            await conn.commit()

    async def prune_missing_files(
        self,
        source_id: str,
        seen_rel_paths: set[str] | frozenset[str],
    ) -> int:
        """Remove chunks belonging to deleted files no longer seen under source_id."""
        conn = self._require_conn()
        async with self._lock:
            async with conn.execute(
                "SELECT DISTINCT rel_path FROM knowledge_chunks WHERE source_id = ?;",
                (source_id,),
            ) as cursor:
                rows = await cursor.fetchall()
            missing = [str(r["rel_path"]) for r in rows if str(r["rel_path"]) not in seen_rel_paths]
            for rel_p in missing:
                await conn.execute(
                    """
                    DELETE FROM knowledge_chunks_fts
                    WHERE chunk_id IN (
                        SELECT chunk_id FROM knowledge_chunks
                        WHERE source_id = ? AND rel_path = ?
                    );
                    """,
                    (source_id, rel_p),
                )
                await conn.execute(
                    "DELETE FROM knowledge_chunks WHERE source_id = ? AND rel_path = ?;",
                    (source_id, rel_p),
                )
            if missing:
                await conn.commit()
        return len(missing)

    async def mark_knowledge_source_indexed(self, source_id: str) -> None:
        """Update last_indexed_utc for source_id after a successful scan."""
        now_utc = _utc_iso_now()
        conn = self._require_conn()
        async with self._lock:
            await conn.execute(
                "UPDATE knowledge_sources SET last_indexed_utc = ? WHERE source_id = ?;",
                (now_utc, source_id),
            )
            await conn.commit()

    async def search_knowledge_fts(
        self,
        query: str,
        *,
        scope: str = "all",
        limit: int = 15,
    ) -> list[KnowledgeChunkRecord]:
        """Execute an injection-safe FTS5 BM25 query over enabled knowledge chunks."""
        fts_expr = build_fts5_match_query(query)
        if not fts_expr or limit <= 0:
            return []
        norm_scope = scope.strip().lower() or "all"
        async with self._lock:
            conn = self._require_conn()
            if norm_scope == "all":
                async with conn.execute(
                    """
                    SELECT c.chunk_id, c.source_id, c.scope, c.rel_path, c.chunk_index,
                           c.mtime_ns, c.sha256, c.content_text
                    FROM knowledge_chunks_fts
                    JOIN knowledge_chunks c ON c.chunk_id = knowledge_chunks_fts.chunk_id
                    JOIN knowledge_sources s ON s.source_id = c.source_id
                    WHERE knowledge_chunks_fts MATCH ?
                      AND s.enabled = 1
                    ORDER BY bm25(knowledge_chunks_fts) ASC
                    LIMIT ?;
                    """,
                    (fts_expr, int(limit)),
                ) as cursor:
                    rows = await cursor.fetchall()
            else:
                async with conn.execute(
                    """
                    SELECT c.chunk_id, c.source_id, c.scope, c.rel_path, c.chunk_index,
                           c.mtime_ns, c.sha256, c.content_text
                    FROM knowledge_chunks_fts
                    JOIN knowledge_chunks c ON c.chunk_id = knowledge_chunks_fts.chunk_id
                    JOIN knowledge_sources s ON s.source_id = c.source_id
                    WHERE knowledge_chunks_fts MATCH ?
                      AND s.enabled = 1
                      AND c.scope = ?
                    ORDER BY bm25(knowledge_chunks_fts) ASC
                    LIMIT ?;
                    """,
                    (fts_expr, norm_scope, int(limit)),
                ) as cursor:
                    rows = await cursor.fetchall()
        return [self._row_to_knowledge_chunk(r) for r in rows]

    async def load_knowledge_vectors(
        self,
        *,
        scope: str = "all",
    ) -> list[tuple[KnowledgeChunkRecord, bytes]]:
        """Load float32 embedding BLOBs and chunk metadata for enabled knowledge sources."""
        norm_scope = scope.strip().lower() or "all"
        async with self._lock:
            conn = self._require_conn()
            if norm_scope == "all":
                async with conn.execute(
                    """
                    SELECT c.chunk_id, c.source_id, c.scope, c.rel_path, c.chunk_index,
                           c.mtime_ns, c.sha256, c.content_text, c.embedding_blob
                    FROM knowledge_chunks c
                    JOIN knowledge_sources s ON s.source_id = c.source_id
                    WHERE s.enabled = 1
                      AND c.embedding_blob IS NOT NULL;
                    """
                ) as cursor:
                    rows = await cursor.fetchall()
            else:
                async with conn.execute(
                    """
                    SELECT c.chunk_id, c.source_id, c.scope, c.rel_path, c.chunk_index,
                           c.mtime_ns, c.sha256, c.content_text, c.embedding_blob
                    FROM knowledge_chunks c
                    JOIN knowledge_sources s ON s.source_id = c.source_id
                    WHERE s.enabled = 1
                      AND c.scope = ?
                      AND c.embedding_blob IS NOT NULL;
                    """,
                    (norm_scope,),
                ) as cursor:
                    rows = await cursor.fetchall()
        return [
            (self._row_to_knowledge_chunk(r), bytes(r["embedding_blob"]))
            for r in rows
            if r["embedding_blob"] is not None
        ]

    async def get_knowledge_counts(self) -> dict[str, int]:
        """Return aggregate source, document, chunk, and vector counts for status reporting."""
        async with self._lock:
            conn = self._require_conn()
            async with conn.execute("SELECT COUNT(*) FROM knowledge_sources;") as cur:
                src_row = await cur.fetchone()
            async with conn.execute(
                """
                SELECT COUNT(DISTINCT source_id || ':' || rel_path),
                       COUNT(*),
                       SUM(CASE WHEN embedding_blob IS NOT NULL THEN 1 ELSE 0 END)
                FROM knowledge_chunks;
                """
            ) as cur:
                chk_row = await cur.fetchone()
        return {
            "sources": int(src_row[0]) if src_row is not None else 0,
            "documents": int(chk_row[0] or 0) if chk_row is not None else 0,
            "chunks": int(chk_row[1] or 0) if chk_row is not None else 0,
            "vectors": int(chk_row[2] or 0) if chk_row is not None else 0,
        }

    async def close(self) -> None:
        """Close the SQLite connection cleanly."""
        async with self._lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None
