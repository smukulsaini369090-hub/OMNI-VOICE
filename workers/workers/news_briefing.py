"""Async SQLite-cached RSS/Atom + Open-Meteo briefing worker with SSRF & XXE defenses."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import socket
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import aiosqlite
import defusedxml.ElementTree as DefusedET  # type: ignore[import-untyped]
import httpx
import structlog
from defusedxml.common import DefusedXmlException  # type: ignore[import-untyped]
from security_policy import quarantine_untrusted_text, sanitize_plain_text
from shared_contracts.tool_schemas import NewsBriefingOutput, NewsCategory, NewsItem

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element

_LOGGER = structlog.get_logger(__name__)

HttpFetcher = Callable[[str], Awaitable[str]]
_MAX_FEED_RESPONSE_BYTES = 1_048_576
_PER_REQUEST_TIMEOUT_S = 2.0
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")


class SsrfBlockedError(ValueError):
    """Raised when a feed or weather URL targets a forbidden scheme or private/local host."""


@dataclass(frozen=True)
class FeedConfig:
    """Subscription descriptor for an RSS or Atom news feed."""

    source: str
    category: NewsCategory
    url: str


DEFAULT_FEEDS: tuple[FeedConfig, ...] = (
    FeedConfig(
        source="bbc-world",
        category=NewsCategory.WORLD,
        url="https://feeds.bbci.co.uk/news/world/rss.xml",
    ),
    FeedConfig(
        source="ars-tech",
        category=NewsCategory.TECH,
        url="https://feeds.arstechnica.com/arstechnica/technology-lab",
    ),
    FeedConfig(
        source="bbc-sport",
        category=NewsCategory.SPORTS,
        url="https://feeds.bbci.co.uk/sport/rss.xml",
    ),
)

DEFAULT_WEATHER_URL = (
    "https://api.open-meteo.com/v1/forecast"
    "?latitude=37.7749&longitude=-122.4194&current_weather=true"
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
    }
)
_BLOCKED_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal", ".arpa")

_WEATHER_CODES: dict[int, str] = {
    0: "Clear sky",
    1: "Mainly clear",
    2: "Partly cloudy",
    3: "Overcast",
    45: "Fog",
    48: "Depositing rime fog",
    51: "Light drizzle",
    61: "Slight rain",
    63: "Moderate rain",
    65: "Heavy rain",
    71: "Slight snow",
    80: "Rain showers",
    95: "Thunderstorm",
}


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_forbidden_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and _is_forbidden_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None and any(_is_forbidden_ip(ep) for ep in ip_obj.teredo):
            return True
        if ip_obj in _NAT64_WELL_KNOWN or ip_obj in _NAT64_LOCAL:
            embedded = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_forbidden_ip(embedded)
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _try_parse_nonstandard_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Reject single/dotted decimal, octal, hex, and shorthand IPv4 (e.g. 2130706433, 127.1).
    try:
        packed = socket.inet_aton(host)
        return ipaddress.IPv4Address(packed)
    except OSError:
        pass
    if host.isdigit():
        val = int(host)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    return None


def validate_public_url(url: str) -> str:
    """Validate that a URL uses HTTP(S) and does not point to local, link-local, or private IPs."""
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise SsrfBlockedError("Empty or control-character URL rejected")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"https", "http"}:
        raise SsrfBlockedError(f"Forbidden URL scheme: {scheme!r}")

    if parsed.username or parsed.password:
        raise SsrfBlockedError("Embedded URL credentials are forbidden")

    netloc = parsed.netloc
    if "%" in netloc:
        raise SsrfBlockedError("IPv6 zone identifiers are forbidden in URLs")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SsrfBlockedError("URL missing hostname")
    if "%" in host:
        raise SsrfBlockedError("IPv6 zone identifiers are forbidden in URLs")

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        raise SsrfBlockedError(f"Blocked internal/local hostname: {host!r}")

    ip_obj = _try_parse_nonstandard_ip(host)
    if ip_obj is not None and _is_forbidden_ip(ip_obj):
        raise SsrfBlockedError(f"Blocked non-public IP address: {host!r}")

    return cleaned


async def _resolve_public_ips(hostname: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        addr_info = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SsrfBlockedError(f"DNS resolution failed for {hostname!r}: {exc}") from exc

    resolved_ips: list[str] = []
    for item in addr_info:
        sockaddr = item[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SsrfBlockedError(f"DNS returned invalid IP {ip_str!r} for {hostname!r}") from exc
        if _is_forbidden_ip(ip_obj):
            raise SsrfBlockedError(f"DNS resolved {hostname!r} to forbidden IP {ip_str!r}")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SsrfBlockedError(f"DNS returned no usable public IPs for {hostname!r}")
    return resolved_ips


async def _default_http_fetcher(url: str) -> str:
    validated = validate_public_url(url)
    parsed = urlparse(validated)
    hostname = parsed.hostname
    if not hostname:
        raise SsrfBlockedError("URL missing hostname")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    ip_literal = _try_parse_nonstandard_ip(hostname.strip().lower().rstrip("."))
    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise SsrfBlockedError(f"Blocked non-public IP address: {hostname!r}")
        pinned_ip = str(ip_literal)
    else:
        pinned_ips = await _resolve_public_ips(hostname, port)
        pinned_ip = pinned_ips[0]

    pinned_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    pinned_netloc = (
        pinned_host if parsed.port is None and port == default_port else f"{pinned_host}:{port}"
    )
    pinned_url = parsed._replace(netloc=pinned_netloc).geturl()

    headers = {
        "User-Agent": "OMNI-VOICE/1.0",
        "Host": parsed.netloc,
    }
    extensions = {"sni_hostname": hostname} if parsed.scheme.lower() == "https" else {}

    async with (
        httpx.AsyncClient(
            timeout=_PER_REQUEST_TIMEOUT_S,
            follow_redirects=False,
            trust_env=False,
        ) as client,
        client.stream(
            "GET",
            pinned_url,
            headers=headers,
            extensions=extensions,
        ) as resp,
    ):
        resp.raise_for_status()
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            total += len(chunk)
            if total > _MAX_FEED_RESPONSE_BYTES:
                raise ValueError(
                    f"Response from {hostname!r} exceeded {_MAX_FEED_RESPONSE_BYTES} bytes"
                )
            chunks.append(chunk)
        encoding = resp.charset_encoding or "utf-8"
        return b"".join(chunks).decode(encoding, errors="replace")


def _utc_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts, tz=UTC) if ts is not None else datetime.now(UTC)
    return dt.isoformat().replace("+00:00", "Z")


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(element: Element, names: tuple[str, ...]) -> str:
    for child in element:
        if _local_tag(child.tag) in names and child.text:
            return child.text.strip()
    return ""


def _parse_feed_xml(xml_text: str, source: str, category: NewsCategory) -> list[NewsItem]:
    try:
        root = DefusedET.fromstring(xml_text)
    except (DefusedXmlException, DefusedET.ParseError, ValueError) as exc:
        _LOGGER.warning("news_briefing_xml_rejected", source=source, error=str(exc))
        return []

    items: list[NewsItem] = []
    root_name = _local_tag(root.tag)
    if root_name == "rss":
        candidates = root.findall(".//item")
    elif root_name == "feed":
        candidates = [el for el in root if _local_tag(el.tag) == "entry"]
    else:
        candidates = [el for el in root.iter() if _local_tag(el.tag) in {"item", "entry"}]

    for node in candidates:
        title = _child_text(node, ("title",))
        if not title:
            continue
        raw_published = _child_text(node, ("pubdate", "published", "updated")) or _utc_iso()
        published = sanitize_plain_text(raw_published, max_chars=128).strip() or _utc_iso()
        items.append(
            NewsItem(
                source=source,
                category=category.value,
                published_utc=published,
                quarantined_headline=quarantine_untrusted_text(f"rss:{source}", title),
            )
        )
    return items


def _parse_weather_json(json_text: str) -> str | None:
    try:
        payload: dict[str, Any] = json.loads(json_text)
    except ValueError as exc:
        _LOGGER.warning("news_briefing_weather_json_error", error=str(exc))
        return None

    current = payload.get("current_weather") or payload.get("current")
    if not isinstance(current, dict):
        return None

    temp = current.get("temperature", current.get("temperature_2m"))
    wind = current.get("windspeed", current.get("wind_speed_10m"))
    code_raw = current.get("weathercode", current.get("weather_code"))
    condition = "Current conditions"
    if code_raw is not None:
        try:
            condition = _WEATHER_CODES.get(int(code_raw), "Current conditions")
        except (TypeError, ValueError):
            condition = "Current conditions"
    summary = f"{condition}: {temp} C, wind {wind} km/h"
    return quarantine_untrusted_text("weather:open-meteo", summary)


def _normalize_feeds(
    feeds: Sequence[FeedConfig | tuple[str, NewsCategory | str, str]] | None,
) -> tuple[FeedConfig, ...]:
    if feeds is None:
        return DEFAULT_FEEDS
    normalized: list[FeedConfig] = []
    for entry in feeds:
        if isinstance(entry, FeedConfig):
            normalized.append(entry)
        else:
            src, cat, url = entry
            cat_enum = cat if isinstance(cat, NewsCategory) else NewsCategory(cat)
            normalized.append(FeedConfig(source=src, category=cat_enum, url=url))
    return tuple(normalized)


class NewsBriefingWorker:
    """Async SQLite TTL-cached RSS/Atom news & Open-Meteo weather briefing worker."""

    def __init__(
        self,
        *,
        db_path: Path | str = Path("logs") / "briefings_cache.db",
        ttl_seconds: int = 300,
        feeds: Sequence[FeedConfig | tuple[str, NewsCategory | str, str]] | None = None,
        weather_url: str | None = DEFAULT_WEATHER_URL,
        http_fetcher: HttpFetcher | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db_path = Path(db_path)
        self._ttl_seconds = max(1, int(ttl_seconds))
        self._feeds = _normalize_feeds(feeds)
        self._weather_url = weather_url
        self._http_fetcher = http_fetcher or _default_http_fetcher
        self._clock = clock
        self._conn: aiosqlite.Connection | None = None
        self._conn_lock = asyncio.Lock()
        key_material = json.dumps(
            {
                "feeds": [(f.source, f.category.value, f.url) for f in self._feeds],
                "weather": self._weather_url,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        self._cache_key = hashlib.sha256(key_material.encode("utf-8")).hexdigest()

    async def initialize(self) -> None:
        """Open SQLite WAL connection and ensure briefing_cache table exists."""
        async with self._conn_lock:
            if self._conn is not None:
                return
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = await aiosqlite.connect(self._db_path)
            await conn.execute("PRAGMA busy_timeout=5000;")
            await conn.execute("PRAGMA journal_mode=WAL;")
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS briefing_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    fetched_epoch_s REAL NOT NULL,
                    generated_at_utc TEXT NOT NULL
                )
                """
            )
            await conn.commit()
            self._conn = conn

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        async with self._conn_lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None

    async def _validate_all_urls(self) -> None:
        for feed in self._feeds:
            validate_public_url(feed.url)
        if self._weather_url is not None:
            validate_public_url(self._weather_url)

    async def _load_cached(self) -> tuple[str, str | None, list[NewsItem]] | None:
        async with self._conn_lock:
            conn = self._conn
            if conn is None:
                raise RuntimeError("NewsBriefingWorker database connection is not initialized")
            async with conn.execute(
                "SELECT payload_json, fetched_epoch_s, generated_at_utc "
                "FROM briefing_cache WHERE cache_key = ?",
                (self._cache_key,),
            ) as cursor:
                row = await cursor.fetchone()
        if row is None:
            return None
        payload_json, fetched_epoch_s, generated_at_utc = row
        age = self._clock() - float(fetched_epoch_s)
        if age > float(self._ttl_seconds):
            return None
        parsed = json.loads(str(payload_json))
        items = [NewsItem.model_validate(entry) for entry in parsed.get("items", [])]
        weather_summary = parsed.get("weatherSummary")
        return str(generated_at_utc), weather_summary, items

    async def _save_cached(
        self, generated_at_utc: str, weather_summary: str | None, items: list[NewsItem]
    ) -> None:
        payload = {
            "weatherSummary": weather_summary,
            "items": [item.model_dump(by_alias=True) for item in items],
        }
        async with self._conn_lock:
            conn = self._conn
            if conn is None:
                raise RuntimeError("NewsBriefingWorker database connection is not initialized")
            await conn.execute(
                """
                INSERT INTO briefing_cache
                    (cache_key, payload_json, fetched_epoch_s, generated_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    fetched_epoch_s = excluded.fetched_epoch_s,
                    generated_at_utc = excluded.generated_at_utc
                """,
                (self._cache_key, json.dumps(payload), float(self._clock()), generated_at_utc),
            )
            await conn.commit()

    async def _fetch_fresh(self) -> tuple[str, str | None, list[NewsItem]]:
        await self._validate_all_urls()
        all_items: list[NewsItem] = []
        weather_summary: str | None = None

        async def _fetch_feed(feed: FeedConfig) -> list[NewsItem]:
            raw_xml = await self._http_fetcher(feed.url)
            return _parse_feed_xml(raw_xml, feed.source, feed.category)

        feed_tasks = [_fetch_feed(feed) for feed in self._feeds]
        if self._weather_url is not None:
            combined_results = await asyncio.gather(
                *feed_tasks, self._http_fetcher(self._weather_url), return_exceptions=True
            )
            feed_results = combined_results[:-1]
            weather_result: Any = combined_results[-1]
        else:
            feed_results = list(await asyncio.gather(*feed_tasks, return_exceptions=True))
            weather_result = None

        for feed, res in zip(self._feeds, feed_results, strict=True):
            if isinstance(res, SsrfBlockedError):
                raise res
            if isinstance(res, BaseException):
                _LOGGER.warning("news_briefing_feed_error", source=feed.source, error=str(res))
            elif isinstance(res, list):
                all_items.extend(res)

        if self._weather_url is not None:
            if isinstance(weather_result, SsrfBlockedError):
                raise weather_result
            if isinstance(weather_result, BaseException):
                _LOGGER.warning("news_briefing_weather_error", error=str(weather_result))
            elif isinstance(weather_result, str):
                weather_summary = _parse_weather_json(weather_result)

        generated_at_utc = _utc_iso(self._clock())
        await self._save_cached(generated_at_utc, weather_summary, all_items)
        return generated_at_utc, weather_summary, all_items

    async def get_briefing(
        self,
        *,
        category: NewsCategory | str = NewsCategory.ALL,
        max_items: int = 5,
        force_refresh: bool = False,
    ) -> NewsBriefingOutput:
        """Return cached or freshly fetched quarantined news items and weather summary."""
        await self.initialize()
        await self._validate_all_urls()
        parsed_cat = category if isinstance(category, NewsCategory) else NewsCategory(category)

        cache_hit = False
        cached = None if force_refresh else await self._load_cached()
        if cached is not None:
            generated_at_utc, weather_summary, all_items = cached
            cache_hit = True
        else:
            generated_at_utc, weather_summary, all_items = await self._fetch_fresh()

        if parsed_cat == NewsCategory.WEATHER:
            filtered_items: list[NewsItem] = []
        elif parsed_cat == NewsCategory.ALL:
            filtered_items = all_items[:max_items]
        else:
            filtered_items = [
                item for item in all_items if item.category == parsed_cat.value
            ][:max_items]

        return NewsBriefingOutput(
            cache_hit=cache_hit,
            generated_at_utc=generated_at_utc,
            weather_summary=weather_summary,
            items=filtered_items,
        )
