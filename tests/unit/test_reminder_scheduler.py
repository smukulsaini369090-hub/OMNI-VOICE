"""Unit tests for ReminderSchedulerWorker, Focus Guard deferral, and sleep/wake recovery."""

from __future__ import annotations

import ast
import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from workers import (
    FocusGuard,
    ReminderFireEvent,
    ReminderRecordProtocol,
    ReminderSchedulerWorker,
    ReminderStoreProtocol,
)


@dataclass
class FakeReminderRecord:
    """In-memory reminder record matching ReminderRecordProtocol."""

    reminder_id: str
    kind: str
    title: str
    due_epoch_ms: int
    local_time_hhmm: str | None = None
    tz_name: str = "UTC"
    rrule: str | None = None
    status: str = "scheduled"
    target_device: str = "desktop"
    routine_id: str | None = None
    snooze_count: int = 0


class FakeReminderStore:
    """In-memory async store implementing ReminderStoreProtocol."""

    def __init__(self, initial: Sequence[FakeReminderRecord] = ()) -> None:
        self._records: dict[str, FakeReminderRecord] = {
            item.reminder_id: item for item in initial
        }

    def add(self, record: FakeReminderRecord) -> None:
        self._records[record.reminder_id] = record

    async def list_due_reminders(self, now_epoch_ms: int) -> list[FakeReminderRecord]:
        return sorted(
            [
                rec
                for rec in self._records.values()
                if rec.status in ("scheduled", "snoozed", "ringing")
                and rec.due_epoch_ms <= now_epoch_ms
            ],
            key=lambda rec: (rec.due_epoch_ms, rec.reminder_id),
        )

    async def list_reminders(
        self, *, statuses: Sequence[str] | None = None, limit: int = 100
    ) -> list[FakeReminderRecord]:
        allowed = set(statuses) if statuses is not None else None
        matched = [
            rec
            for rec in self._records.values()
            if allowed is None or rec.status in allowed
        ]
        matched.sort(key=lambda rec: (rec.due_epoch_ms, rec.reminder_id))
        return matched[:limit]

    async def get_reminder(self, reminder_id: str) -> FakeReminderRecord | None:
        return self._records.get(reminder_id)

    async def update_reminder_state(
        self,
        reminder_id: str,
        *,
        status: str,
        due_epoch_ms: int | None = None,
        snooze_count: int | None = None,
    ) -> FakeReminderRecord | None:
        existing = self._records.get(reminder_id)
        if existing is None:
            return None
        updated = replace(
            existing,
            status=status,
            due_epoch_ms=existing.due_epoch_ms if due_epoch_ms is None else due_epoch_ms,
            snooze_count=existing.snooze_count if snooze_count is None else snooze_count,
        )
        self._records[reminder_id] = updated
        return updated


class MutableEpochClock:
    """Deterministic controllable epoch-millisecond clock."""

    def __init__(self, initial_ms: int = 1_700_000_000_000) -> None:
        self.now_ms = initial_ms

    def __call__(self) -> int:
        return self.now_ms

    def advance_ms(self, delta_ms: int) -> int:
        self.now_ms += delta_ms
        return self.now_ms


def _daily_next_occurrence(
    previous_due_epoch_ms: int,
    rrule: str,
    local_time_hhmm: str | None,
    tz_name: str,
    now_epoch_ms: int,
) -> int | None:
    _ = (local_time_hhmm, tz_name)
    if rrule.upper() != "DAILY":
        return None
    day_ms = 86_400_000
    candidate = previous_due_epoch_ms + day_ms
    while candidate <= now_epoch_ms:
        candidate += day_ms
    return candidate


def test_scheduler_protocols_and_no_core_hub_import() -> None:
    record = FakeReminderRecord(
        reminder_id="rem-1",
        kind="reminder",
        title="Check protocols",
        due_epoch_ms=1_000,
    )
    store = FakeReminderStore([record])
    assert isinstance(record, ReminderRecordProtocol)
    assert isinstance(store, ReminderStoreProtocol)

    scheduler_path = (
        Path(__file__).resolve().parents[2] / "workers" / "workers" / "scheduler.py"
    )
    tree = ast.parse(scheduler_path.read_text(encoding="utf-8"))
    imported_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.append(node.module)
    assert not any(mod.startswith("core_hub") for mod in imported_modules)


async def test_startup_recovery_and_sleep_wake_missed_digest_no_chime_storm() -> None:
    clock = MutableEpochClock(1_700_000_000_000)
    one_shot = FakeReminderRecord(
        reminder_id="rem-oneshot",
        kind="reminder",
        title="Take vitamins",
        due_epoch_ms=clock() + 600_000,  # +10m
    )
    recurring = FakeReminderRecord(
        reminder_id="rem-daily",
        kind="alarm",
        title="Morning standup",
        due_epoch_ms=clock() + 1_200_000,  # +20m
        local_time_hhmm="09:00",
        tz_name="UTC",
        rrule="DAILY",
        snooze_count=2,
    )
    future_item = FakeReminderRecord(
        reminder_id="rem-future",
        kind="reminder",
        title="Evening review",
        due_epoch_ms=clock() + 18_000_000,  # +5h
    )
    store = FakeReminderStore([one_shot, recurring, future_item])
    fired: list[ReminderFireEvent] = []

    async def on_due(event: ReminderFireEvent) -> None:
        fired.append(event)

    worker = ReminderSchedulerWorker(
        store=store,
        on_due=on_due,
        compute_next_due_fn=_daily_next_occurrence,
        now_ms_fn=clock,
        overdue_digest_threshold_ms=60_000,
    )

    # Simulate PC sleeping for 2 hours across both due items.
    clock.advance_ms(2 * 3_600_000)
    events = await worker.run_startup_recovery()

    assert len(events) == 1
    assert len(fired) == 1
    digest = fired[0]
    assert digest.missed_count == 2
    assert digest.digest_titles == ("Take vitamins", "Morning standup")
    assert digest.focus_suppressed is False

    updated_oneshot = await store.get_reminder("rem-oneshot")
    assert updated_oneshot is not None
    assert updated_oneshot.status == "dismissed"

    updated_daily = await store.get_reminder("rem-daily")
    assert updated_daily is not None
    assert updated_daily.status == "scheduled"
    assert updated_daily.snooze_count == 0
    assert updated_daily.due_epoch_ms > clock()

    untouched_future = await store.get_reminder("rem-future")
    assert untouched_future is not None
    assert untouched_future.status == "scheduled"

    # Second sleep/wake scenario during active tick_once() also consolidates cleanly.
    late_a = FakeReminderRecord(
        reminder_id="rem-sleep-a",
        kind="reminder",
        title="Call Alex",
        due_epoch_ms=clock() + 300_000,
    )
    late_b = FakeReminderRecord(
        reminder_id="rem-sleep-b",
        kind="timer",
        title="Tea timer",
        due_epoch_ms=clock() + 600_000,
    )
    store.add(late_a)
    store.add(late_b)
    clock.advance_ms(2 * 3_600_000)

    await worker.tick_once()
    assert len(fired) == 2
    wake_digest = fired[1]
    assert wake_digest.missed_count == 2
    assert wake_digest.digest_titles == ("Call Alex", "Tea timer")
    sleep_a_after = await store.get_reminder("rem-sleep-a")
    assert sleep_a_after is not None
    assert sleep_a_after.status == "dismissed"


async def test_alarm_and_timer_bypass_active_focus_guard() -> None:
    clock = MutableEpochClock(1_700_000_000_000)
    guard = FocusGuard(
        foreground_probe=lambda: ("Zoom.exe", "Zoom Meeting", False),
        mic_active_probe=lambda: True,
        dnd_probe=lambda: True,
    )
    alarm = FakeReminderRecord(
        reminder_id="alarm-1",
        kind="alarm",
        title="Flight check-in",
        due_epoch_ms=clock(),
    )
    timer = FakeReminderRecord(
        reminder_id="timer-1",
        kind="timer",
        title="Pasta timer",
        due_epoch_ms=clock(),
    )
    store = FakeReminderStore([alarm, timer])
    fired: list[ReminderFireEvent] = []

    async def on_due(event: ReminderFireEvent) -> None:
        fired.append(event)

    worker = ReminderSchedulerWorker(
        store=store,
        on_due=on_due,
        focus_guard=guard,
        now_ms_fn=clock,
    )

    await worker.tick_once()
    assert len(fired) == 2
    assert all(ev.focus_suppressed is False for ev in fired)
    assert {ev.reminder.reminder_id for ev in fired} == {"alarm-1", "timer-1"}
    assert worker.has_ringing_reminder() is True

    stored_alarm = await store.get_reminder("alarm-1")
    stored_timer = await store.get_reminder("timer-1")
    assert stored_alarm is not None and stored_alarm.status == "ringing"
    assert stored_timer is not None and stored_timer.status == "ringing"

    # Subsequent tick while still ringing must NOT re-fire.
    clock.advance_ms(5_000)
    await worker.tick_once()
    assert len(fired) == 2


async def test_reminder_defers_during_meeting_and_fires_when_meeting_ends() -> None:
    clock = MutableEpochClock(1_700_000_000_000)
    in_meeting = {"active": True}
    guard = FocusGuard(
        foreground_probe=lambda: (
            ("Zoom.exe", "Zoom Meeting", False)
            if in_meeting["active"]
            else ("notepad.exe", "Notes", False)
        ),
        mic_active_probe=lambda: False,
        dnd_probe=lambda: False,
    )
    reminder = FakeReminderRecord(
        reminder_id="rem-meet",
        kind="reminder",
        title="Submit expense report",
        due_epoch_ms=clock(),
    )
    store = FakeReminderStore([reminder])
    fired: list[ReminderFireEvent] = []

    async def on_due(event: ReminderFireEvent) -> None:
        fired.append(event)

    worker = ReminderSchedulerWorker(
        store=store,
        on_due=on_due,
        focus_guard=guard,
        now_ms_fn=clock,
        overdue_digest_threshold_ms=60_000,
    )

    # First tick during meeting: emits single focus_suppressed=True event for silent HUD.
    await worker.tick_once()
    assert len(fired) == 1
    assert fired[0].focus_suppressed is True
    assert fired[0].reminder.reminder_id == "rem-meet"
    assert worker.has_ringing_reminder() is False
    stored = await store.get_reminder("rem-meet")
    assert stored is not None and stored.status == "scheduled"

    # Meeting continues for 10 minutes (> overdue_digest_threshold_ms): must NOT spam or dismiss.
    clock.advance_ms(600_000)
    await worker.tick_once()
    assert len(fired) == 1

    # Meeting ends: deferred reminder fires audibly (focus_suppressed=False).
    in_meeting["active"] = False
    clock.advance_ms(1_000)
    await worker.tick_once()
    assert len(fired) == 2
    assert fired[1].focus_suppressed is False
    assert fired[1].reminder.reminder_id == "rem-meet"
    assert worker.has_ringing_reminder() is True
    active = worker.active_ringing_reminder()
    assert active is not None and active.reminder_id == "rem-meet"
    stored_after = await store.get_reminder("rem-meet")
    assert stored_after is not None and stored_after.status == "ringing"


async def test_snooze_dismiss_and_recurring_reschedule() -> None:
    clock = MutableEpochClock(1_700_000_000_000)
    one_shot = FakeReminderRecord(
        reminder_id="rem-1",
        kind="reminder",
        title="Stretch break",
        due_epoch_ms=clock(),
    )
    recurring = FakeReminderRecord(
        reminder_id="rem-rec",
        kind="alarm",
        title="Daily pill",
        due_epoch_ms=clock() + 10_000,
        local_time_hhmm="08:00",
        tz_name="UTC",
        rrule="DAILY",
        snooze_count=1,
    )
    store = FakeReminderStore([one_shot, recurring])
    fired: list[ReminderFireEvent] = []

    async def on_due(event: ReminderFireEvent) -> None:
        fired.append(event)

    worker = ReminderSchedulerWorker(
        store=store,
        on_due=on_due,
        compute_next_due_fn=_daily_next_occurrence,
        now_ms_fn=clock,
    )

    # Fire one-shot reminder, then snooze for 5 minutes.
    await worker.tick_once()
    assert worker.has_ringing_reminder() is True
    active = worker.active_ringing_reminder()
    assert active is not None and active.reminder_id == "rem-1"

    snoozed = await worker.snooze_active(minutes=5)
    assert snoozed is not None
    assert snoozed.status == "snoozed"
    assert snoozed.snooze_count == 1
    assert snoozed.due_epoch_ms == clock() + 300_000
    assert worker.has_ringing_reminder() is False

    # Advance 10s: recurring alarm fires while snoozed one-shot waits.
    clock.advance_ms(10_000)
    await worker.tick_once()
    assert worker.has_ringing_reminder() is True
    active_rec = worker.active_ringing_reminder()
    assert active_rec is not None and active_rec.reminder_id == "rem-rec"

    # Dismissing recurring alarm advances it to next occurrence and resets snooze_count=0.
    dismissed_rec = await worker.dismiss_active()
    assert dismissed_rec is not None
    assert dismissed_rec.status == "scheduled"
    assert dismissed_rec.snooze_count == 0
    assert dismissed_rec.due_epoch_ms == recurring.due_epoch_ms + 86_400_000
    assert worker.has_ringing_reminder() is False

    # Advance past snoozed due time, re-fire one-shot, then dismiss permanently.
    clock.advance_ms(295_000)
    await worker.tick_once()
    assert worker.has_ringing_reminder() is True
    dismissed_one = await worker.dismiss_active()
    assert dismissed_one is not None
    assert dismissed_one.status == "dismissed"
    assert worker.has_ringing_reminder() is False


async def test_external_store_dismissal_syncs_ringing_state_and_on_due_no_deadlock() -> None:
    clock = MutableEpochClock(1_700_000_000_000)
    item = FakeReminderRecord(
        reminder_id="rem-ext",
        kind="alarm",
        title="Auto-dismiss test",
        due_epoch_ms=clock(),
    )
    store = FakeReminderStore([item])
    worker_holder: list[ReminderSchedulerWorker] = []

    async def on_due_dismiss(event: ReminderFireEvent) -> None:
        # Calling dismiss_active inside on_due must not deadlock on worker lock.
        await worker_holder[0].dismiss_active(event.reminder.reminder_id)

    worker = ReminderSchedulerWorker(
        store=store,
        on_due=on_due_dismiss,
        now_ms_fn=clock,
    )
    worker_holder.append(worker)

    await worker.tick_once()
    assert worker.has_ringing_reminder() is False
    stored = await store.get_reminder("rem-ext")
    assert stored is not None and stored.status == "dismissed"

    # External store transition back to ringing then dismissed syncs on next tick.
    await store.update_reminder_state("rem-ext", status="ringing")
    await worker.tick_once()
    assert worker.has_ringing_reminder() is True
    await store.update_reminder_state("rem-ext", status="dismissed")
    await worker.tick_once()
    assert worker.has_ringing_reminder() is False
    assert worker.active_ringing_reminder() is None


async def test_background_start_stop_loop_fires_due_reminder() -> None:
    clock = MutableEpochClock(1_700_000_000_000)
    item = FakeReminderRecord(
        reminder_id="rem-loop",
        kind="timer",
        title="Loop timer",
        due_epoch_ms=clock(),
    )
    store = FakeReminderStore([item])
    fired_event = asyncio.Event()
    fired: list[ReminderFireEvent] = []

    async def on_due(event: ReminderFireEvent) -> None:
        fired.append(event)
        fired_event.set()

    worker = ReminderSchedulerWorker(
        store=store,
        on_due=on_due,
        now_ms_fn=clock,
        tick_seconds=0.02,
    )

    await worker.start()
    try:
        assert worker.is_running is True
        await asyncio.wait_for(fired_event.wait(), timeout=1.0)
        assert len(fired) == 1
        assert fired[0].reminder.reminder_id == "rem-loop"
    finally:
        await worker.stop()
    assert worker.is_running is False


async def test_invalid_constructor_and_snooze_arguments_raise() -> None:
    store = FakeReminderStore()

    async def noop(_event: ReminderFireEvent) -> None:
        return None

    with pytest.raises(ValueError, match="tick_seconds"):
        ReminderSchedulerWorker(store=store, on_due=noop, tick_seconds=0.0)

    with pytest.raises(ValueError, match="overdue_digest_threshold_ms"):
        ReminderSchedulerWorker(store=store, on_due=noop, overdue_digest_threshold_ms=-1)

    worker = ReminderSchedulerWorker(store=store, on_due=noop)
    with pytest.raises(ValueError, match="minutes"):
        await worker.snooze_active(minutes=0)
