"""Deterministic bilingual (Hinglish/English) time, duration, and RRULE parser."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, tzinfo
from typing import Any, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MAX_DURATION_SECONDS: Final[int] = 604_800  # 7 days

CANONICAL_WEEKDAYS: Final[tuple[str, ...]] = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")
_WEEKDAY_TO_INDEX: Final[dict[str, int]] = {
    day: idx for idx, day in enumerate(CANONICAL_WEEKDAYS)
}

_DAY_TOKEN_ALIASES: Final[dict[str, str]] = {
    "mon": "MON",
    "mo": "MON",
    "monday": "MON",
    "mondays": "MON",
    "som": "MON",
    "somwar": "MON",
    "somvaar": "MON",
    "tue": "TUE",
    "tu": "TUE",
    "tues": "TUE",
    "tuesday": "TUE",
    "tuesdays": "TUE",
    "mangal": "TUE",
    "mangalwar": "TUE",
    "mangalvaar": "TUE",
    "wed": "WED",
    "we": "WED",
    "wednesday": "WED",
    "wednesdays": "WED",
    "budh": "WED",
    "budhwar": "WED",
    "budhvaar": "WED",
    "thu": "THU",
    "th": "THU",
    "thur": "THU",
    "thurs": "THU",
    "thursday": "THU",
    "thursdays": "THU",
    "guru": "THU",
    "guruwar": "THU",
    "guruvaar": "THU",
    "brihaspatiwar": "THU",
    "veerwar": "THU",
    "veervaar": "THU",
    "fri": "FRI",
    "fr": "FRI",
    "friday": "FRI",
    "fridays": "FRI",
    "shukra": "FRI",
    "shukrawar": "FRI",
    "shukravaar": "FRI",
    "sat": "SAT",
    "sa": "SAT",
    "saturday": "SAT",
    "saturdays": "SAT",
    "shani": "SAT",
    "shaniwar": "SAT",
    "shanivaar": "SAT",
    "sun": "SUN",
    "su": "SUN",
    "sunday": "SUN",
    "sundays": "SUN",
    "ravi": "SUN",
    "raviwar": "SUN",
    "ravivaar": "SUN",
    "itwar": "SUN",
    "aitwar": "SUN",
    "etwar": "SUN",
}

_WINDOWS_TZ_TO_IANA: Final[dict[str, str]] = {
    "utc": "UTC",
    "coordinated universal time": "UTC",
    "gmt standard time": "Europe/London",
    "greenwich standard time": "Atlantic/Reykjavik",
    "india standard time": "Asia/Kolkata",
    "eastern standard time": "America/New_York",
    "eastern daylight time": "America/New_York",
    "central standard time": "America/Chicago",
    "central daylight time": "America/Chicago",
    "mountain standard time": "America/Denver",
    "mountain daylight time": "America/Denver",
    "pacific standard time": "America/Los_Angeles",
    "pacific daylight time": "America/Los_Angeles",
    "central european standard time": "Europe/Berlin",
    "w. europe standard time": "Europe/Berlin",
    "tokyo standard time": "Asia/Tokyo",
    "singapore standard time": "Asia/Singapore",
    "aus eastern standard time": "Australia/Sydney",
}

_HINDI_NUMBER_WORDS: Final[dict[str, int]] = {
    "ek": 1,
    "one": 1,
    "do": 2,
    "two": 2,
    "teen": 3,
    "three": 3,
    "char": 4,
    "chaar": 4,
    "four": 4,
    "panch": 5,
    "paanch": 5,
    "five": 5,
    "che": 6,
    "chhe": 6,
    "chhah": 6,
    "six": 6,
    "sat": 7,
    "saat": 7,
    "seven": 7,
    "ath": 8,
    "aath": 8,
    "eight": 8,
    "no": 9,
    "nau": 9,
    "nine": 9,
    "das": 10,
    "ten": 10,
    "gyarah": 11,
    "eleven": 11,
    "barah": 12,
    "twelve": 12,
}

_HOUR_EXPR_PATTERN: Final[str] = (
    r"(?:\d{1,2}|ek|one|do|two|teen|three|cha?ar|four|paa?nch|five|"
    r"chh?e|chhah|six|saa?t|seven|aa?th|eight|nau|no|nine|das|ten|gyarah|eleven|barah|twelve)"
)

_DAILY_RRULE_ALIASES: Final[frozenset[str]] = frozenset(
    {
        "daily",
        "freq=daily",
        "every day",
        "everyday",
        "each day",
        "roz",
        "rozana",
        "har din",
        "har roz",
        "har subah",
        "har shaam",
        "har sham",
        "har raat",
        "har dopahar",
        "pratidin",
    }
)
_WEEKDAYS_RRULE_ALIASES: Final[frozenset[str]] = frozenset(
    {
        "weekday",
        "weekdays",
        "every weekday",
        "mon-fri",
        "mon to fri",
        "monday-friday",
        "monday to friday",
        "workdays",
        "working days",
        "office days",
        "kaam ke din",
    }
)
_WEEKENDS_RRULE_ALIASES: Final[frozenset[str]] = frozenset(
    {
        "weekend",
        "weekends",
        "every weekend",
        "sat-sun",
        "sat,sun",
        "sat and sun",
        "saturday and sunday",
        "chutti ke din",
    }
)

_STRICT_INT_STR_RE: Final[re.Pattern[str]] = re.compile(r"[+-]?[0-9]+")
_HHMM_RE: Final[re.Pattern[str]] = re.compile(r"^([0-9]{1,2}):([0-9]{2})$")

_DURATION_PART_RE: Final[re.Pattern[str]] = re.compile(
    r"(\d+(?:\.\d+)?)\s*"
    r"(seconds?|secs?|sec|s|minutes?|mins?|min|m|hours?|hrs?|hr|h|ghanta|ghante|days?|din)\b"
)
_NAMED_DURATION_PATTERNS: Final[tuple[tuple[re.Pattern[str], int], ...]] = (
    (re.compile(r"\b(?:aadha|aadhe)\s+ghant(?:a|e)\b"), 1800),
    (re.compile(r"\bhalf\s+(?:an\s+)?hour\b"), 1800),
    (re.compile(r"\bdedh\s+ghant(?:a|e)\b"), 5400),
    (re.compile(r"\bdhai\s+ghant(?:a|e)\b"), 9000),
    (re.compile(r"\b(?:ek|an|one)\s+(?:ghant(?:a|e)|hour)\b"), 3600),
)

_CLOCK_COLON_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(\d{1,2}):(\d{2})(?:\s*(a\.?m\.?|p\.?m\.?))?(?=\s|$|,)"
)
_CLOCK_AMPM_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(\d{1,2})\s*(a\.?m\.?|p\.?m\.?)(?=\s|$|,)"
)
_HINGLISH_FRAC_RE: Final[re.Pattern[str]] = re.compile(
    rf"\b(saade|sadhe|sade|sawa|sava|paune)\s+({_HOUR_EXPR_PATTERN})(?:\s+baje)?\b"
)
_HINGLISH_NAMED_CLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(dedh|dhai)\s+baje\b"
)
_CLOCK_BAJE_RE: Final[re.Pattern[str]] = re.compile(
    rf"\b({_HOUR_EXPR_PATTERN})\s*(?:baje|bajke|bajkar)"
    r"(?:\s+(\d{1,2})\s*(?:min(?:ute)?s?)?)?\b"
)
_CLOCK_BARE_RE: Final[re.Pattern[str]] = re.compile(rf"\b({_HOUR_EXPR_PATTERN})\b")


@dataclass(frozen=True, slots=True)
class ParsedSchedule:
    """Normalized schedule metadata returned by deterministic time parsing."""

    due_epoch_ms: int
    local_time_hhmm: str | None
    tz_name: str
    rrule: str | None
    normalized_summary: str


def coerce_strict_int(value: Any, *, field_name: str = "value") -> int | None:
    """Coerce an integer-like value while rejecting booleans, NaN, inf, and fractional floats."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an integer, not bool")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return int(value)
        raise ValueError(f"{field_name} must be a finite whole integer, got {value!r}")
    if isinstance(value, str):
        stripped = value.strip()
        if _STRICT_INT_STR_RE.fullmatch(stripped):
            return int(stripped)
        raise ValueError(f"{field_name} must be an integer string, got {value!r}")
    raise ValueError(f"{field_name} must be an integer, got {type(value).__name__}")


def _try_zoneinfo(key: str) -> ZoneInfo | None:
    try:
        return ZoneInfo(key)
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        return None


def _utc_zone_or_tzinfo() -> ZoneInfo | tzinfo:
    zi = _try_zoneinfo("UTC")
    return zi if zi is not None else UTC


def resolve_local_timezone(tz_name: str | None = None) -> ZoneInfo | tzinfo:
    """Resolve an IANA or Windows timezone safely without crashing on missing tzdata."""
    if tz_name is not None:
        candidate = tz_name.strip()
        if candidate:
            lowered = candidate.lower()
            if lowered in {"utc", "etc/utc", "z"}:
                return _utc_zone_or_tzinfo()
            mapped = _WINDOWS_TZ_TO_IANA.get(lowered, candidate)
            zi = _try_zoneinfo(mapped)
            if zi is not None:
                return zi

    local_tz = datetime.now().astimezone().tzinfo
    if local_tz is not None:
        local_label = local_tz.tzname(None)
        if local_label:
            mapped_local = _WINDOWS_TZ_TO_IANA.get(local_label.lower())
            if mapped_local is not None:
                zi_local = _try_zoneinfo(mapped_local)
                if zi_local is not None:
                    return zi_local
        return local_tz

    return _utc_zone_or_tzinfo()


def _timezone_label(tz: ZoneInfo | tzinfo, ref_utc: datetime) -> str:
    if isinstance(tz, ZoneInfo):
        return tz.key
    if tz is UTC:
        return "UTC"
    name = tz.tzname(ref_utc.astimezone(tz))
    return name if name else "UTC"


def normalize_rrule(raw: str | None) -> str | None:
    """Normalize English/Hinglish recurrence text into canonical RRULE string."""
    if raw is None:
        return None
    cleaned = re.sub(r"\s+", " ", raw.strip().lower())
    if not cleaned:
        return None

    if cleaned in _DAILY_RRULE_ALIASES:
        return "DAILY"
    if cleaned in _WEEKDAYS_RRULE_ALIASES:
        return "WEEKDAYS"
    if cleaned in _WEEKENDS_RRULE_ALIASES:
        return "WEEKENDS"

    days_expr = cleaned
    if days_expr.startswith("freq=weekly;byday="):
        days_expr = days_expr[len("freq=weekly;byday=") :]
    elif days_expr.startswith("weekly:"):
        days_expr = days_expr[len("weekly:") :]
    else:
        days_expr = re.sub(r"^(?:every|each|har|weekly|on)\s+", "", days_expr)
        days_expr = re.sub(r"^(?:on)\s+", "", days_expr)

    tokens = [tok for tok in re.split(r"[\s,&/]+|\b(?:and|aur|or|ya)\b", days_expr) if tok]
    if not tokens:
        raise ValueError(f"Invalid RRULE: {raw!r}")

    resolved_days: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        canonical = _DAY_TOKEN_ALIASES.get(token)
        if canonical is None:
            raise ValueError(f"Unsupported RRULE token {token!r} in {raw!r}")
        if canonical not in seen:
            seen.add(canonical)
            resolved_days.append(canonical)

    resolved_days.sort(key=lambda d: _WEEKDAY_TO_INDEX[d])
    return f"WEEKLY:{','.join(resolved_days)}"


def _allowed_weekdays_for_rrule(canonical_rrule: str | None) -> set[int] | None:
    if canonical_rrule is None:
        return None
    if canonical_rrule == "DAILY":
        return {0, 1, 2, 3, 4, 5, 6}
    if canonical_rrule == "WEEKDAYS":
        return {0, 1, 2, 3, 4}
    if canonical_rrule == "WEEKENDS":
        return {5, 6}
    if canonical_rrule.startswith("WEEKLY:"):
        parts = canonical_rrule[len("WEEKLY:") :].split(",")
        return {_WEEKDAY_TO_INDEX[part] for part in parts if part in _WEEKDAY_TO_INDEX}
    raise ValueError(f"Unsupported canonical RRULE: {canonical_rrule!r}")


def _extract_rrule_from_when_text(text: str) -> tuple[str | None, str]:
    """Extract an optional recurrence clause from when_text, keeping time-of-day hints."""
    working = re.sub(r"\s+", " ", text.strip().lower())

    period_daily_match = re.match(
        r"^(?:har|every)\s+(subah|shaam|sham|raat|dopahar)\b(?:\s+(?:at|ko))?\s*(.*)$",
        working,
    )
    if period_daily_match:
        period_word = period_daily_match.group(1)
        rest = period_daily_match.group(2).strip()
        return "DAILY", f"{period_word} {rest}".strip()

    daily_prefix = re.match(
        r"^(?:every\s+day|everyday|each\s+day|daily|har\s+din|har\s+roz|rozana|roz|pratidin)"
        r"(?:\s+(?:at|ko))?\s*(.*)$",
        working,
    )
    if daily_prefix:
        return "DAILY", daily_prefix.group(1).strip()

    daily_suffix = re.match(
        r"^(.*?)\s+(?:every\s+day|everyday|each\s+day|daily|har\s+din|har\s+roz|rozana|roz)\s*$",
        working,
    )
    if daily_suffix:
        return "DAILY", daily_suffix.group(1).strip()

    weekdays_prefix = re.match(
        r"^(?:every\s+weekday|weekdays?|mon\s*(?:-|to)\s*fri|monday\s*(?:-|to)\s*friday)"
        r"(?:\s+(?:at|ko))?\s*(.*)$",
        working,
    )
    if weekdays_prefix:
        return "WEEKDAYS", weekdays_prefix.group(1).strip()

    weekdays_suffix = re.match(
        r"^(.*?)\s+(?:every\s+weekday|weekdays?|mon\s*(?:-|to)\s*fri)\s*$",
        working,
    )
    if weekdays_suffix:
        return "WEEKDAYS", weekdays_suffix.group(1).strip()

    weekends_prefix = re.match(
        r"^(?:every\s+weekend|weekends?|sat\s*(?:-|to|&|and)\s*sun)"
        r"(?:\s+(?:at|ko))?\s*(.*)$",
        working,
    )
    if weekends_prefix:
        return "WEEKENDS", weekends_prefix.group(1).strip()

    day_alt = "|".join(sorted(_DAY_TOKEN_ALIASES.keys(), key=len, reverse=True))
    weekly_prefix = re.match(
        rf"^(?:every|each|har|on)\s+((?:{day_alt})(?:\s*(?:,|&|/|\band\b|\baur\b)\s*(?:{day_alt}))*)"
        r"(?:\s+(?:at|ko))?\s*(.*)$",
        working,
    )
    if weekly_prefix:
        days_raw = weekly_prefix.group(1)
        rest = weekly_prefix.group(2).strip()
        return normalize_rrule(f"every {days_raw}"), rest

    return None, working


def _parse_relative_duration_seconds(text: str) -> int | None:
    """Parse English/Hinglish relative durations like 'in 15 minutes' or 'aadha ghanta'."""
    working = re.sub(r"\s+", " ", text.strip().lower())
    if not working:
        return None

    total_seconds = 0.0
    matched_any = False

    for pattern, secs in _NAMED_DURATION_PATTERNS:
        found = pattern.findall(working)
        if found:
            total_seconds += secs * len(found)
            matched_any = True
            working = pattern.sub(" ", working)

    def _consume_numeric(match: re.Match[str]) -> str:
        nonlocal total_seconds, matched_any
        amount = float(match.group(1))
        unit = match.group(2)
        if unit in {"s", "sec", "secs", "second", "seconds"}:
            multiplier = 1
        elif unit in {"m", "min", "mins", "minute", "minutes"}:
            multiplier = 60
        elif unit in {"h", "hr", "hrs", "hour", "hours", "ghanta", "ghante"}:
            multiplier = 3600
        elif unit in {"day", "days", "din"}:
            multiplier = 86_400
        else:
            raise ValueError(f"Unsupported duration unit: {unit!r}")
        total_seconds += amount * multiplier
        matched_any = True
        return " "

    if _DURATION_PART_RE.search(working):
        working = _DURATION_PART_RE.sub(_consume_numeric, working)

    if not matched_any:
        return None

    leftover = re.sub(
        r"\b(?:in|after|baad|mein|me|ke|from|now|and|aur)\b|[,]",
        " ",
        working,
    ).strip()
    if leftover:
        return None

    rounded = round(total_seconds)
    if rounded < 1 or rounded > MAX_DURATION_SECONDS:
        raise ValueError(
            f"Relative duration must be between 1 and {MAX_DURATION_SECONDS} seconds, got {rounded}"
        )
    return rounded


def _parse_hour_token(token: str) -> int:
    if token.isdigit():
        val = int(token)
        if 0 <= val <= 23:
            return val
        raise ValueError(f"Hour out of range: {val}")
    mapped = _HINDI_NUMBER_WORDS.get(token)
    if mapped is not None:
        return mapped
    raise ValueError(f"Invalid hour token: {token!r}")


def _resolve_hour_with_period(
    hour: int,
    *,
    ampm: str | None,
    period: str | None,
) -> int:
    if ampm is not None:
        if hour < 1 or hour > 12:
            raise ValueError(f"12-hour clock value out of range: {hour}")
        normalized_ampm = ampm.replace(".", "").lower()
        if normalized_ampm == "am":
            return 0 if hour == 12 else hour
        return 12 if hour == 12 else hour + 12

    if hour >= 13 or hour == 0:
        if hour > 23:
            raise ValueError(f"24-hour clock value out of range: {hour}")
        return hour

    if period == "morning":
        return 0 if hour == 12 else hour
    if period == "afternoon":
        return 12 if hour == 12 else (hour + 12 if 1 <= hour <= 6 else hour)
    if period == "evening":
        return 12 if hour == 12 else hour + 12
    if period == "night":
        if hour == 12:
            return 0
        return hour + 12 if 4 <= hour <= 11 else hour
    if period == "noon":
        return 12
    if period == "midnight":
        return 0

    return hour


def _parse_local_clock_text(
    text: str,
    *,
    now_local: datetime,
    tz: ZoneInfo | tzinfo,
    tz_label: str,
    normalized_rrule: str | None,
) -> ParsedSchedule:
    working = re.sub(r"\s+", " ", text.strip().lower())
    if not working:
        raise ValueError("Empty time expression")

    day_offset: int | None = None
    explicit_day = False
    period: str | None = None

    if re.search(r"\b(?:day\s+after\s+tomorrow|parso)\b", working):
        day_offset = 2
        explicit_day = True
        working = re.sub(r"\b(?:day\s+after\s+tomorrow|parso)\b", " ", working)
    elif re.search(r"\b(?:tomorrow|kal)\b", working):
        day_offset = 1
        explicit_day = True
        working = re.sub(r"\b(?:tomorrow|kal)\b", " ", working)
    elif re.search(r"\b(?:today|aaj)\b", working):
        day_offset = 0
        explicit_day = True
        working = re.sub(r"\b(?:today|aaj)\b", " ", working)
    elif re.search(r"\btonight\b", working):
        day_offset = 0
        explicit_day = True
        period = "night"
        working = re.sub(r"\btonight\b", " ", working)

    period_rules: tuple[tuple[str, str], ...] = (
        (r"\b(?:subah|savere|morning)\b", "morning"),
        (r"\b(?:dopahar|afternoon)\b", "afternoon"),
        (r"\b(?:shaam|sham|evening)\b", "evening"),
        (r"\b(?:raat|night)\b", "night"),
        (r"\b(?:noon|midday)\b", "noon"),
        (r"\bmidnight\b", "midnight"),
    )
    for pattern_str, period_name in period_rules:
        if re.search(pattern_str, working):
            if period is None:
                period = period_name
            working = re.sub(pattern_str, " ", working)

    working = re.sub(r"\s+", " ", working).strip()

    raw_hour: int | None = None
    minute = 0
    ampm: str | None = None

    colon_match = _CLOCK_COLON_RE.search(working)
    if colon_match:
        raw_hour = int(colon_match.group(1))
        minute = int(colon_match.group(2))
        ampm = colon_match.group(3)
    else:
        frac_match = _HINGLISH_FRAC_RE.search(working)
        if frac_match:
            modifier = frac_match.group(1)
            base_hour = _parse_hour_token(frac_match.group(2))
            if base_hour < 1 or base_hour > 12:
                raise ValueError(f"Hinglish fractional hour must be 1..12, got {base_hour}")
            if modifier in {"saade", "sadhe", "sade"}:
                raw_hour, minute = base_hour, 30
            elif modifier in {"sawa", "sava"}:
                raw_hour, minute = base_hour, 15
            else:
                raw_hour = 12 if base_hour == 1 else base_hour - 1
                minute = 45
        else:
            named_clock_match = _HINGLISH_NAMED_CLOCK_RE.search(working)
            if named_clock_match:
                raw_hour = 1 if named_clock_match.group(1) == "dedh" else 2
                minute = 30
            else:
                ampm_match = _CLOCK_AMPM_RE.search(working)
                if ampm_match:
                    raw_hour = int(ampm_match.group(1))
                    ampm = ampm_match.group(2)
                else:
                    baje_match = _CLOCK_BAJE_RE.search(working)
                    if baje_match:
                        raw_hour = _parse_hour_token(baje_match.group(1))
                        if baje_match.group(2) is not None:
                            minute = int(baje_match.group(2))
                    else:
                        bare_match = _CLOCK_BARE_RE.search(working)
                        if bare_match and (
                            period is not None
                            or explicit_day
                            or normalized_rrule is not None
                            or re.search(r"\bat\b", working)
                        ):
                            raw_hour = _parse_hour_token(bare_match.group(1))
                        elif period == "noon":
                            raw_hour, minute = 12, 0
                        elif period == "midnight":
                            raw_hour, minute = 0, 0

    if raw_hour is None:
        raise ValueError(f"Could not parse schedule time from {text!r}")
    if minute < 0 or minute > 59:
        raise ValueError(f"Minute out of range: {minute}")

    hour_24 = _resolve_hour_with_period(raw_hour, ampm=ampm, period=period)
    target_date: date = now_local.date() + timedelta(days=day_offset or 0)
    target_local = datetime(
        target_date.year,
        target_date.month,
        target_date.day,
        hour_24,
        minute,
        0,
        tzinfo=tz,
    )

    if explicit_day and day_offset == 0:
        if target_local <= now_local:
            raise ValueError(
                f"Requested time today ({hour_24:02d}:{minute:02d}) has already passed"
            )
    elif not explicit_day and target_local <= now_local:
        target_date = target_date + timedelta(days=1)

    allowed_weekdays = _allowed_weekdays_for_rrule(normalized_rrule)
    if allowed_weekdays is not None:
        for _ in range(8):
            candidate_dt = datetime(
                target_date.year,
                target_date.month,
                target_date.day,
                hour_24,
                minute,
                0,
                tzinfo=tz,
            )
            if target_date.weekday() in allowed_weekdays and candidate_dt > now_local:
                target_local = candidate_dt
                break
            target_date = target_date + timedelta(days=1)
        else:
            raise ValueError(f"Unable to find matching weekday for RRULE {normalized_rrule!r}")
    else:
        target_local = datetime(
            target_date.year,
            target_date.month,
            target_date.day,
            hour_24,
            minute,
            0,
            tzinfo=tz,
        )

    due_epoch_ms = int(target_local.astimezone(UTC).timestamp() * 1000)
    local_time_hhmm = f"{hour_24:02d}:{minute:02d}"
    if normalized_rrule is not None:
        summary = f"{normalized_rrule} at {local_time_hhmm} ({tz_label})"
    else:
        summary = f"{target_local.strftime('%Y-%m-%d %H:%M')} ({tz_label})"

    return ParsedSchedule(
        due_epoch_ms=due_epoch_ms,
        local_time_hhmm=local_time_hhmm,
        tz_name=tz_label,
        rrule=normalized_rrule,
        normalized_summary=summary,
    )


def _format_duration_summary(seconds: int) -> str:
    if seconds % 3600 == 0 and seconds >= 3600:
        hours = seconds // 3600
        return f"in {hours} hour" if hours == 1 else f"in {hours} hours"
    if seconds % 60 == 0 and seconds >= 60:
        minutes = seconds // 60
        return f"in {minutes} minute" if minutes == 1 else f"in {minutes} minutes"
    return f"in {seconds} second" if seconds == 1 else f"in {seconds} seconds"


def parse_reminder_schedule(
    *,
    now_utc: datetime | None = None,
    tz_name: str | None = None,
    duration_seconds: int | None = None,
    trigger_at_iso: str | None = None,
    when_text: str | None = None,
    rrule: str | None = None,
) -> ParsedSchedule:
    """Parse duration, ISO-8601 timestamp, or bilingual when_text into a ParsedSchedule."""
    if now_utc is None:
        ref_utc = datetime.now(UTC)
    elif now_utc.tzinfo is None:
        ref_utc = now_utc.replace(tzinfo=UTC)
    else:
        ref_utc = now_utc.astimezone(UTC)

    tz = resolve_local_timezone(tz_name)
    tz_label = _timezone_label(tz, ref_utc)
    now_local = ref_utc.astimezone(tz)
    normalized_rrule = normalize_rrule(rrule)

    if duration_seconds is not None:
        coerced = coerce_strict_int(duration_seconds, field_name="duration_seconds")
        if coerced is None or coerced < 1 or coerced > MAX_DURATION_SECONDS:
            raise ValueError(
                f"duration_seconds must be between 1 and {MAX_DURATION_SECONDS}, got {coerced!r}"
            )
        due_utc = ref_utc + timedelta(seconds=coerced)
        return ParsedSchedule(
            due_epoch_ms=int(due_utc.timestamp() * 1000),
            local_time_hhmm=None,
            tz_name=tz_label,
            rrule=normalized_rrule,
            normalized_summary=_format_duration_summary(coerced),
        )

    if trigger_at_iso is not None and trigger_at_iso.strip():
        raw_iso = trigger_at_iso.strip()
        try:
            parsed_dt = datetime.fromisoformat(raw_iso)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {trigger_at_iso!r}") from exc
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=tz)
        local_dt = parsed_dt.astimezone(tz)
        due_utc = parsed_dt.astimezone(UTC)
        local_hhmm = local_dt.strftime("%H:%M")
        return ParsedSchedule(
            due_epoch_ms=int(due_utc.timestamp() * 1000),
            local_time_hhmm=local_hhmm,
            tz_name=tz_label,
            rrule=normalized_rrule,
            normalized_summary=f"{local_dt.strftime('%Y-%m-%d %H:%M')} ({tz_label})",
        )

    if when_text is not None and when_text.strip():
        extracted_rrule, remaining_text = _extract_rrule_from_when_text(when_text)
        effective_rrule = normalized_rrule if normalized_rrule is not None else extracted_rrule

        rel_seconds = _parse_relative_duration_seconds(remaining_text)
        if rel_seconds is not None:
            due_utc = ref_utc + timedelta(seconds=rel_seconds)
            return ParsedSchedule(
                due_epoch_ms=int(due_utc.timestamp() * 1000),
                local_time_hhmm=None,
                tz_name=tz_label,
                rrule=effective_rrule,
                normalized_summary=_format_duration_summary(rel_seconds),
            )

        return _parse_local_clock_text(
            remaining_text,
            now_local=now_local,
            tz=tz,
            tz_label=tz_label,
            normalized_rrule=effective_rrule,
        )

    raise ValueError("Must provide duration_seconds, trigger_at_iso, or when_text")


def compute_next_occurrence_epoch_ms(
    previous_due_epoch_ms: int,
    rrule: str,
    *,
    local_time_hhmm: str | None = None,
    tz_name: str = "UTC",
    now_epoch_ms: int | None = None,
) -> int | None:
    """Compute next DST-safe occurrence epoch ms for a recurring schedule."""
    canonical_rrule = normalize_rrule(rrule)
    if canonical_rrule is None:
        return None
    allowed_weekdays = _allowed_weekdays_for_rrule(canonical_rrule)
    if not allowed_weekdays:
        return None

    tz = resolve_local_timezone(tz_name)
    prev_utc = datetime.fromtimestamp(previous_due_epoch_ms / 1000.0, tz=UTC)
    prev_local = prev_utc.astimezone(tz)

    if local_time_hhmm is not None:
        hhmm_match = _HHMM_RE.fullmatch(local_time_hhmm.strip())
        if not hhmm_match:
            raise ValueError(f"Invalid local_time_hhmm format: {local_time_hhmm!r}")
        target_hour = int(hhmm_match.group(1))
        target_minute = int(hhmm_match.group(2))
        if target_hour > 23 or target_minute > 59:
            raise ValueError(f"local_time_hhmm out of range: {local_time_hhmm!r}")
        target_second = 0
    else:
        target_hour = prev_local.hour
        target_minute = prev_local.minute
        target_second = prev_local.second

    threshold_ms = (
        max(previous_due_epoch_ms, now_epoch_ms)
        if now_epoch_ms is not None
        else previous_due_epoch_ms
    )

    start_date = prev_local.date() + timedelta(days=1)
    if now_epoch_ms is not None and now_epoch_ms > previous_due_epoch_ms:
        now_local = datetime.fromtimestamp(now_epoch_ms / 1000.0, tz=UTC).astimezone(tz)
        now_anchor = now_local.date() - timedelta(days=1)
        if now_anchor > start_date:
            start_date = now_anchor

    for offset in range(14):
        candidate_date = start_date + timedelta(days=offset)
        if candidate_date.weekday() not in allowed_weekdays:
            continue
        candidate_local = datetime(
            candidate_date.year,
            candidate_date.month,
            candidate_date.day,
            target_hour,
            target_minute,
            target_second,
            tzinfo=tz,
        )
        candidate_ms = int(candidate_local.astimezone(UTC).timestamp() * 1000)
        if candidate_ms > threshold_ms:
            return candidate_ms

    return None
