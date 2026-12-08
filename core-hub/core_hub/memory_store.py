"""Async SQLite WAL memory store for resumption handles, quarantined turns, and tokens."""

from __future__ import annotations

import asyncio
import json
import math
import secrets
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal

import aiosqlite
from audio_pipeline.hotkeys import HOTKEY_ACTION_DEFAULTS, validate_hotkey_map
from security_policy.engine import validate_custom_tier1_app_name
from security_policy.privacy_filter import PrivacyRuleKind, validate_custom_privacy_rule
from security_policy.sanitizer import quarantine_untrusted_text, sanitize_plain_text
from shared_contracts.tool_schemas import NewsCategory
from workers.news_briefing import WeatherUnit, validate_custom_rss_feed_url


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
    """Persisted preferred desktop microphone and speaker device names."""

    input_device: str | None = None
    output_device: str | None = None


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
                    audio_def_rec = AudioDefaultsRecord(
                        input_device=in_val,
                        output_device=out_val,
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
    ) -> AudioDefaultsRecord:
        """Persist preferred input microphone and output speaker device names."""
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
        await self._upsert_setting_json(
            "audio_defaults",
            {"inputDevice": clean_in, "outputDevice": clean_out},
        )
        return AudioDefaultsRecord(input_device=clean_in, output_device=clean_out)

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

    async def close(self) -> None:
        """Close the SQLite connection cleanly."""
        async with self._lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None
