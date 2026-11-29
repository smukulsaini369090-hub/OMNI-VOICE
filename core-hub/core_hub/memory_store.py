"""Async SQLite WAL memory store for resumption handles, quarantined turns, and tokens."""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType

import aiosqlite
from security_policy.sanitizer import quarantine_untrusted_text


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

    def __init__(self, db_path: Path | str = Path("data/omni_voice.db")) -> None:
        self._db_path_str: str = str(db_path)
        self._db_path: Path | None = None if self._db_path_str == ":memory:" else Path(db_path)
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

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
            await conn.commit()
            self._conn = conn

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
        clean_key = _sanitize_clean_memory_text(key, source="memory_key", max_chars=80).strip()
        if not clean_key:
            raise ValueError("Memory key must not be blank")
        clean_cat = (
            _sanitize_clean_memory_text(category, source="memory_category", max_chars=40).strip()
            or "preference"
        )
        clean_val = _sanitize_clean_memory_text(
            value, source=f"memory:{clean_key}", max_chars=500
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
            await conn.commit()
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
        """Search user_memories by substring match on key or value (and optional category)."""
        if limit <= 0:
            return []
        clean_query = query.strip()
        clean_cat = category.strip() if category else ""
        async with self._lock:
            conn = self._require_conn()
            if clean_query and clean_cat:
                like = f"%{self._escape_like(clean_query)}%"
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
                    (like, like, clean_cat, limit),
                ) as cursor:
                    rows = await cursor.fetchall()
            elif clean_query:
                like = f"%{self._escape_like(clean_query)}%"
                async with conn.execute(
                    """
                    SELECT memory_key, category, value_text, updated_utc
                    FROM user_memories
                    WHERE LOWER(memory_key) LIKE LOWER(?) ESCAPE '\\'
                       OR LOWER(value_text) LIKE LOWER(?) ESCAPE '\\'
                    ORDER BY updated_utc DESC
                    LIMIT ?;
                    """,
                    (like, like, limit),
                ) as cursor:
                    rows = await cursor.fetchall()
            elif clean_cat:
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
            await conn.commit()
            return cursor.rowcount > 0

    async def clear_memories(self) -> int:
        """Delete all stored user_memories; return number of deleted entries."""
        conn = self._require_conn()
        async with self._lock:
            cursor = await conn.execute("DELETE FROM user_memories;")
            await conn.commit()
            return int(cursor.rowcount)

    async def close(self) -> None:
        """Close the SQLite connection cleanly."""
        async with self._lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None
