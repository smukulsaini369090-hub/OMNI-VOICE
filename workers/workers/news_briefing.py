"""Async SQLite-cached RSS/Atom + Open-Meteo briefing worker with SSRF & XXE defenses."""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from xml.etree.ElementTree import Element

import aiosqlite
import defusedxml.ElementTree as DefusedET  # type: ignore[import-untyped]
import httpx
import structlog
from defusedxml.common import DefusedXmlException  # type: ignore[import-untyped]
from security_policy import quarantine_untrusted_text
from shared_contracts.tool_schemas import NewsBriefingOutput, NewsCategory, NewsItem

_LOGGER = structlog.get_logger(__name__)

HttpFetcher = Callable[[str], Awaitable[str]]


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
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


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

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SsrfBlockedError("URL missing hostname")

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        raise SsrfBlockedError(f"Blocked internal/local hostname: {host!r}")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None and _is_forbidden_ip(ip_obj):
        raise SsrfBlockedError(f"Blocked non-public IP address: {host!r}")

    return cleaned


def _verify_dns_public(hostname: str, port: int) -> None:
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        return
    for item in addr_info:
        sockaddr = item[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_forbidden_ip(ip_obj):
            raise SsrfBlockedError(f"DNS resolved {hostname!r} to forbidden IP {ip_str!r}")


async def _default_http_fetcher(url: str) -> str:
    validated = validate_public_url(url)
    parsed = urlparse(validated)
    if parsed.hostname:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        _verify_dns_public(parsed.hostname, port)

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        resp = await client.get(validated, headers={"User-Agent": "OMNI-VOICE/1.0"})
        resp.raise_for_status()
        return resp.text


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
        published = _child_text(node, ("pubdate", "published", "updated")) or _utc_iso()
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
    condition = (
        _WEATHER_CODES.get(int(code_raw), "Current conditions")
        if code_raw is not None
        else "Current conditions"
    )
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

    async def initialize(self) -> None:
        """Open SQLite WAL connection and ensure briefing_cache table exists."""
        if self._conn is not None:
            return
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self._db_path)
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS briefing_cache (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                fetched_epoch_s REAL NOT NULL,
                generated_at_utc TEXT NOT NULL
            )
            """
        )
        await self._conn.commit()

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def _validate_all_urls(self) -> None:
        for feed in self._feeds:
            validate_public_url(feed.url)
        if self._weather_url is not None:
            validate_public_url(self._weather_url)

    async def _load_cached(self) -> tuple[str, str | None, list[NewsItem]] | None:
        assert self._conn is not None
        async with self._conn.execute(
            "SELECT payload_json, fetched_epoch_s, generated_at_utc "
            "FROM briefing_cache WHERE cache_key = ?",
            ("global",),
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
        assert self._conn is not None
        payload = {
            "weatherSummary": weather_summary,
            "items": [item.model_dump(by_alias=True) for item in items],
        }
        await self._conn.execute(
            """
            INSERT INTO briefing_cache (cache_key, payload_json, fetched_epoch_s, generated_at_utc)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                payload_json = excluded.payload_json,
                fetched_epoch_s = excluded.fetched_epoch_s,
                generated_at_utc = excluded.generated_at_utc
            """,
            ("global", json.dumps(payload), float(self._clock()), generated_at_utc),
        )
        await self._conn.commit()

    async def _fetch_fresh(self) -> tuple[str, str | None, list[NewsItem]]:
        await self._validate_all_urls()
        all_items: list[NewsItem] = []
        weather_summary: str | None = None

        for feed in self._feeds:
            try:
                raw_xml = await self._http_fetcher(feed.url)
                all_items.extend(_parse_feed_xml(raw_xml, feed.source, feed.category))
            except SsrfBlockedError:
                raise
            except Exception as exc:
                _LOGGER.warning("news_briefing_feed_error", source=feed.source, error=str(exc))

        if self._weather_url is not None:
            try:
                raw_weather = await self._http_fetcher(self._weather_url)
                weather_summary = _parse_weather_json(raw_weather)
            except SsrfBlockedError:
                raise
            except Exception as exc:
                _LOGGER.warning("news_briefing_weather_error", error=str(exc))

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
