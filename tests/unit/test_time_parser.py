"""Unit tests for deterministic bilingual Hinglish/English time & RRULE parser."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pytest
from core_hub import time_parser
from core_hub.time_parser import (
    ParsedSchedule,
    coerce_strict_int,
    compute_next_occurrence_epoch_ms,
    normalize_rrule,
    parse_reminder_schedule,
    resolve_local_timezone,
)


class _UsEasternDstTz(tzinfo):
    """Minimal US Eastern tzinfo (EST -05:00 / EDT -04:00) when tzdata is absent."""

    @staticmethod
    def _nth_sunday(year: int, month: int, nth: int) -> datetime:
        first_day = datetime(year, month, 1, 2, 0)
        days_until_sunday = (6 - first_day.weekday()) % 7
        return first_day + timedelta(days=days_until_sunday + 7 * (nth - 1))

    def _is_dst(self, dt: datetime) -> bool:
        naive = dt.replace(tzinfo=None)
        dst_start = self._nth_sunday(dt.year, 3, 2)
        dst_end = self._nth_sunday(dt.year, 11, 1)
        return dst_start <= naive < dst_end

    def utcoffset(self, dt: datetime | None) -> timedelta:
        if dt is None:
            return timedelta(hours=-5)
        return timedelta(hours=-4 if self._is_dst(dt) else -5)

    def dst(self, dt: datetime | None) -> timedelta:
        if dt is None:
            return timedelta(0)
        return timedelta(hours=1 if self._is_dst(dt) else 0)

    def tzname(self, dt: datetime | None) -> str:
        if dt is None:
            return "EST"
        return "EDT" if self._is_dst(dt) else "EST"


def _ist_fixed_tz() -> tzinfo:
    from datetime import timezone

    return timezone(timedelta(hours=5, minutes=30), "IST")


def _ensure_ny_tz(monkeypatch: pytest.MonkeyPatch) -> tzinfo:
    try:
        return ZoneInfo("America/New_York")
    except ZoneInfoNotFoundError:
        ny_tz = _UsEasternDstTz()
        monkeypatch.setattr(
            time_parser,
            "resolve_local_timezone",
            lambda tz_name=None: ny_tz if tz_name == "America/New_York" else UTC,
        )
        return ny_tz


def _ensure_ist_tz(monkeypatch: pytest.MonkeyPatch) -> tzinfo:
    try:
        return ZoneInfo("Asia/Kolkata")
    except ZoneInfoNotFoundError:
        ist_tz = _ist_fixed_tz()
        monkeypatch.setattr(
            time_parser,
            "resolve_local_timezone",
            lambda tz_name=None: (
                ist_tz if tz_name in {"Asia/Kolkata", "India Standard Time"} else UTC
            ),
        )
        return ist_tz


def test_coerce_strict_int_valid_and_invalid() -> None:
    assert coerce_strict_int(None) is None
    assert coerce_strict_int(0) == 0
    assert coerce_strict_int(42) == 42
    assert coerce_strict_int(-7) == -7
    assert coerce_strict_int(15.0) == 15
    assert coerce_strict_int(" 120 ") == 120
    assert coerce_strict_int("-5") == -5

    for invalid in (
        True,
        False,
        float("nan"),
        float("inf"),
        float("-inf"),
        1.5,
        "1.5",
        "nan",
        "",
        "   ",
        "abc",
        [],
        {},
    ):
        with pytest.raises(ValueError):
            coerce_strict_int(invalid, field_name="durationSeconds")

    assert math.isfinite(15.0)


def test_resolve_local_timezone_never_crashes() -> None:
    utc_tz = resolve_local_timezone("UTC")
    assert utc_tz.utcoffset(datetime.now(UTC)) == timedelta(0)

    fallback = resolve_local_timezone("Invalid/Nonexistent_Zone")
    assert fallback is not None

    win_ist = resolve_local_timezone("India Standard Time")
    assert win_ist is not None

    auto_tz = resolve_local_timezone(None)
    assert auto_tz is not None


def test_normalize_rrule_canonical_and_invalid() -> None:
    assert normalize_rrule(None) is None
    assert normalize_rrule("   ") is None

    assert normalize_rrule("daily") == "DAILY"
    assert normalize_rrule("ROZ") == "DAILY"
    assert normalize_rrule("har din") == "DAILY"
    assert normalize_rrule("every day") == "DAILY"

    assert normalize_rrule("weekdays") == "WEEKDAYS"
    assert normalize_rrule("mon-fri") == "WEEKDAYS"
    assert normalize_rrule("weekends") == "WEEKENDS"

    assert normalize_rrule("weekly:wed,mon") == "WEEKLY:MON,WED"
    assert normalize_rrule("every monday and wednesday") == "WEEKLY:MON,WED"
    assert normalize_rrule("har somwar") == "WEEKLY:MON"
    assert normalize_rrule("har somwar aur budhwar") == "WEEKLY:MON,WED"
    assert normalize_rrule("FREQ=WEEKLY;BYDAY=FR,MO") == "WEEKLY:MON,FRI"

    for bad in ("weekly", "weekly:", "weekly:xyz", "every banana", "hourly"):
        with pytest.raises(ValueError):
            normalize_rrule(bad)


def test_parse_duration_seconds_and_bounds() -> None:
    now = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    sched = parse_reminder_schedule(now_utc=now, tz_name="UTC", duration_seconds=900)
    assert isinstance(sched, ParsedSchedule)
    assert sched.due_epoch_ms == int((now + timedelta(minutes=15)).timestamp() * 1000)
    assert sched.local_time_hhmm is None
    assert sched.rrule is None

    for bad_duration in (0, -10, 604_801):
        with pytest.raises(ValueError):
            parse_reminder_schedule(now_utc=now, tz_name="UTC", duration_seconds=bad_duration)


def test_parse_trigger_at_iso_with_and_without_offset(monkeypatch: pytest.MonkeyPatch) -> None:
    ist_tz = _ensure_ist_tz(monkeypatch)
    now = datetime(2026, 6, 1, 5, 0, 0, tzinfo=UTC)

    with_z = parse_reminder_schedule(
        now_utc=now,
        tz_name="Asia/Kolkata",
        trigger_at_iso="2026-06-01T12:30:00Z",
    )
    expected_z_ms = int(datetime(2026, 6, 1, 12, 30, 0, tzinfo=UTC).timestamp() * 1000)
    assert with_z.due_epoch_ms == expected_z_ms
    assert with_z.local_time_hhmm == "18:00"

    naive = parse_reminder_schedule(
        now_utc=now,
        tz_name="Asia/Kolkata",
        trigger_at_iso="2026-06-01T09:15:00",
    )
    expected_naive = datetime(2026, 6, 1, 9, 15, 0, tzinfo=ist_tz)
    assert naive.due_epoch_ms == int(expected_naive.astimezone(UTC).timestamp() * 1000)
    assert naive.local_time_hhmm == "09:15"

    with pytest.raises(ValueError):
        parse_reminder_schedule(now_utc=now, tz_name="UTC", trigger_at_iso="not-an-iso")


@pytest.mark.parametrize(
    ("when_text", "expected_delta"),
    [
        ("in 15 minutes", timedelta(minutes=15)),
        ("10 mins", timedelta(minutes=10)),
        ("15 min baad", timedelta(minutes=15)),
        ("2 ghante", timedelta(hours=2)),
        ("30 seconds", timedelta(seconds=30)),
        ("aadha ghanta", timedelta(minutes=30)),
        ("1.5 hours", timedelta(minutes=90)),
        ("1 hour 30 minutes", timedelta(minutes=90)),
    ],
)
def test_parse_bilingual_relative_durations(when_text: str, expected_delta: timedelta) -> None:
    now = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    sched = parse_reminder_schedule(now_utc=now, tz_name="UTC", when_text=when_text)
    assert sched.due_epoch_ms == int((now + expected_delta).timestamp() * 1000)
    assert sched.local_time_hhmm is None


def test_parse_bilingual_local_clocks_and_rollover(monkeypatch: pytest.MonkeyPatch) -> None:
    ist_tz = _ensure_ist_tz(monkeypatch)
    # 2026-06-01 10:00:00 IST (Monday) -> 04:30:00 UTC
    now_local = datetime(2026, 6, 1, 10, 0, 0, tzinfo=ist_tz)
    now_utc = now_local.astimezone(UTC)

    # 7 am already passed today -> rolls to 2026-06-02 07:00 IST
    s_7am = parse_reminder_schedule(now_utc=now_utc, tz_name="Asia/Kolkata", when_text="7 am")
    assert s_7am.local_time_hhmm == "07:00"
    assert s_7am.due_epoch_ms == int(
        datetime(2026, 6, 2, 7, 0, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    s_subah = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="subah 7 baje"
    )
    assert s_subah.due_epoch_ms == s_7am.due_epoch_ms
    assert s_subah.local_time_hhmm == "07:00"

    # 7:30 pm today is still in the future
    s_730pm = parse_reminder_schedule(now_utc=now_utc, tz_name="Asia/Kolkata", when_text="7:30 pm")
    assert s_730pm.local_time_hhmm == "19:30"
    assert s_730pm.due_epoch_ms == int(
        datetime(2026, 6, 1, 19, 30, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    s_730_dots = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="7:30 p.m."
    )
    assert s_730_dots.due_epoch_ms == s_730pm.due_epoch_ms

    s_shaam = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="shaam 6 baje"
    )
    assert s_shaam.local_time_hhmm == "18:00"
    assert s_shaam.due_epoch_ms == int(
        datetime(2026, 6, 1, 18, 0, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    s_raat = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="raat 10 baje"
    )
    assert s_raat.local_time_hhmm == "22:00"

    s_dopahar = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="dopahar 2 baje"
    )
    assert s_dopahar.local_time_hhmm == "14:00"

    s_saade = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="saade saat"
    )
    assert s_saade.local_time_hhmm == "07:30"
    assert s_saade.due_epoch_ms == int(
        datetime(2026, 6, 2, 7, 30, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    s_24h = parse_reminder_schedule(now_utc=now_utc, tz_name="Asia/Kolkata", when_text="19:45")
    assert s_24h.local_time_hhmm == "19:45"

    s_kal = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="kal subah 8 baje"
    )
    assert s_kal.local_time_hhmm == "08:00"
    assert s_kal.due_epoch_ms == int(
        datetime(2026, 6, 2, 8, 0, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    s_aaj = parse_reminder_schedule(
        now_utc=now_utc, tz_name="Asia/Kolkata", when_text="aaj raat 9 baje"
    )
    assert s_aaj.local_time_hhmm == "21:00"
    assert s_aaj.due_epoch_ms == int(
        datetime(2026, 6, 1, 21, 0, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    # Explicit "aaj" for an already-passed time today raises ValueError
    with pytest.raises(ValueError):
        parse_reminder_schedule(
            now_utc=now_utc, tz_name="Asia/Kolkata", when_text="aaj subah 7 baje"
        )


def test_parse_recurrence_hints_inside_when_text(monkeypatch: pytest.MonkeyPatch) -> None:
    ist_tz = _ensure_ist_tz(monkeypatch)
    # Saturday 2026-06-06 10:00 IST
    saturday_now = datetime(2026, 6, 6, 10, 0, 0, tzinfo=ist_tz).astimezone(UTC)

    daily = parse_reminder_schedule(
        now_utc=saturday_now, tz_name="Asia/Kolkata", when_text="every day at 7 am"
    )
    assert daily.rrule == "DAILY"
    assert daily.local_time_hhmm == "07:00"

    har_subah = parse_reminder_schedule(
        now_utc=saturday_now, tz_name="Asia/Kolkata", when_text="har subah 7 baje"
    )
    assert har_subah.rrule == "DAILY"
    assert har_subah.local_time_hhmm == "07:00"

    weekdays = parse_reminder_schedule(
        now_utc=saturday_now, tz_name="Asia/Kolkata", when_text="weekdays 9 am"
    )
    assert weekdays.rrule == "WEEKDAYS"
    assert weekdays.local_time_hhmm == "09:00"
    # Should land on Monday 2026-06-08 09:00 IST
    assert weekdays.due_epoch_ms == int(
        datetime(2026, 6, 8, 9, 0, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )

    monday_10 = parse_reminder_schedule(
        now_utc=saturday_now, tz_name="Asia/Kolkata", when_text="every monday 10 am"
    )
    assert monday_10.rrule == "WEEKLY:MON"
    assert monday_10.local_time_hhmm == "10:00"
    assert monday_10.due_epoch_ms == int(
        datetime(2026, 6, 8, 10, 0, tzinfo=ist_tz).astimezone(UTC).timestamp() * 1000
    )


def test_compute_next_occurrence_dst_spring_forward_and_fall_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ny_tz = _ensure_ny_tz(monkeypatch)

    # 2026-03-08 is US Spring Forward (02:00 EST -> 03:00 EDT)
    prev_spring = datetime(2026, 3, 7, 7, 0, 0, tzinfo=ny_tz)
    next_spring_ms = compute_next_occurrence_epoch_ms(
        int(prev_spring.astimezone(UTC).timestamp() * 1000),
        "DAILY",
        local_time_hhmm="07:00",
        tz_name="America/New_York",
    )
    assert next_spring_ms is not None
    next_spring_local = datetime.fromtimestamp(next_spring_ms / 1000.0, tz=UTC).astimezone(ny_tz)
    assert (next_spring_local.year, next_spring_local.month, next_spring_local.day) == (2026, 3, 8)
    assert (next_spring_local.hour, next_spring_local.minute) == (7, 0)
    # Wall-clock 07:00 across spring-forward is 23 UTC hours later
    assert next_spring_ms - int(prev_spring.astimezone(UTC).timestamp() * 1000) == 23 * 3600 * 1000

    # 2026-11-01 is US Fall Back (02:00 EDT -> 01:00 EST)
    prev_fall = datetime(2026, 10, 31, 7, 0, 0, tzinfo=ny_tz)
    next_fall_ms = compute_next_occurrence_epoch_ms(
        int(prev_fall.astimezone(UTC).timestamp() * 1000),
        "DAILY",
        local_time_hhmm="07:00",
        tz_name="America/New_York",
    )
    assert next_fall_ms is not None
    next_fall_local = datetime.fromtimestamp(next_fall_ms / 1000.0, tz=UTC).astimezone(ny_tz)
    assert (next_fall_local.year, next_fall_local.month, next_fall_local.day) == (2026, 11, 1)
    assert (next_fall_local.hour, next_fall_local.minute) == (7, 0)
    # Wall-clock 07:00 across fall-back is 25 UTC hours later
    assert next_fall_ms - int(prev_fall.astimezone(UTC).timestamp() * 1000) == 25 * 3600 * 1000


def test_compute_next_occurrence_skips_elapsed_periods_and_weekdays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ny_tz = _ensure_ny_tz(monkeypatch)

    # Sleep-wake recovery: missed 3 days -> advance past now_epoch_ms
    prev_dt = datetime(2026, 6, 1, 7, 0, 0, tzinfo=ny_tz)
    now_dt = datetime(2026, 6, 4, 8, 30, 0, tzinfo=ny_tz)
    next_ms = compute_next_occurrence_epoch_ms(
        int(prev_dt.astimezone(UTC).timestamp() * 1000),
        "DAILY",
        local_time_hhmm="07:00",
        tz_name="America/New_York",
        now_epoch_ms=int(now_dt.astimezone(UTC).timestamp() * 1000),
    )
    assert next_ms is not None
    next_local = datetime.fromtimestamp(next_ms / 1000.0, tz=UTC).astimezone(ny_tz)
    expected_ymdhm = (2026, 6, 5, 7, 0)
    actual_ymdhm = (
        next_local.year,
        next_local.month,
        next_local.day,
        next_local.hour,
        next_local.minute,
    )
    assert actual_ymdhm == expected_ymdhm

    # WEEKDAYS: Friday 2026-06-05 -> Monday 2026-06-08
    friday_dt = datetime(2026, 6, 5, 9, 0, 0, tzinfo=ny_tz)
    next_weekday_ms = compute_next_occurrence_epoch_ms(
        int(friday_dt.astimezone(UTC).timestamp() * 1000),
        "WEEKDAYS",
        local_time_hhmm="09:00",
        tz_name="America/New_York",
    )
    assert next_weekday_ms is not None
    next_weekday = datetime.fromtimestamp(next_weekday_ms / 1000.0, tz=UTC).astimezone(ny_tz)
    assert (next_weekday.year, next_weekday.month, next_weekday.day) == (2026, 6, 8)
    assert next_weekday.weekday() == 0
