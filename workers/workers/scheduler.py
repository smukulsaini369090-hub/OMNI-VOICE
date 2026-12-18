"""Async reminder, alarm, and timer scheduler worker with Focus Guard and sleep/wake recovery."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

import structlog

from workers.focus_guard import FocusGuard, FocusState

_LOGGER = structlog.get_logger(__name__)

_ALARM_AND_TIMER_KINDS: frozenset[str] = frozenset({"alarm", "timer"})
_ACTIVE_PENDING_STATUSES: frozenset[str] = frozenset({"scheduled", "snoozed"})

NextOccurrenceFn = Callable[[int, str, str | None, str, int], int | None]


@runtime_checkable
class ReminderRecordProtocol(Protocol):
    """Structural protocol for persisted reminder, alarm, and timer records."""

    @property
    def reminder_id(self) -> str: ...

    @property
    def kind(self) -> str: ...

    @property
    def title(self) -> str: ...

    @property
    def due_epoch_ms(self) -> int: ...

    @property
    def local_time_hhmm(self) -> str | None: ...

    @property
    def tz_name(self) -> str: ...

    @property
    def rrule(self) -> str | None: ...

    @property
    def status(self) -> str: ...

    @property
    def target_device(self) -> str: ...

    @property
    def routine_id(self) -> str | None: ...

    @property
    def snooze_count(self) -> int: ...


@runtime_checkable
class ReminderStoreProtocol(Protocol):
    """Structural protocol for async reminder persistence operations."""

    async def list_due_reminders(
        self, now_epoch_ms: int
    ) -> Sequence[ReminderRecordProtocol]: ...

    async def list_reminders(
        self, *, statuses: Sequence[str] | None = None, limit: int = 100
    ) -> Sequence[ReminderRecordProtocol]: ...

    async def get_reminder(self, reminder_id: str) -> ReminderRecordProtocol | None: ...

    async def update_reminder_state(
        self,
        reminder_id: str,
        *,
        status: str,
        due_epoch_ms: int | None = None,
        snooze_count: int | None = None,
    ) -> ReminderRecordProtocol | None: ...


@dataclass(frozen=True)
class ReminderFireEvent:
    """Event emitted to the audio/HUD dispatcher when a reminder fires or is summarized."""

    reminder: ReminderRecordProtocol
    missed_count: int = 0
    digest_titles: tuple[str, ...] = ()
    focus_suppressed: bool = False


class ReminderSchedulerWorker:
    """Wall-clock async scheduler for reminders, alarms, and timers."""

    def __init__(
        self,
        store: ReminderStoreProtocol,
        on_due: Callable[[ReminderFireEvent], Awaitable[None]],
        focus_guard: FocusGuard | None = None,
        compute_next_due_fn: NextOccurrenceFn | None = None,
        now_ms_fn: Callable[[], int] | None = None,
        tick_seconds: float = 1.0,
        overdue_digest_threshold_ms: int = 60_000,
    ) -> None:
        if tick_seconds <= 0:
            raise ValueError("tick_seconds must be greater than 0")
        if overdue_digest_threshold_ms < 0:
            raise ValueError("overdue_digest_threshold_ms must be >= 0")

        self._store = store
        self._on_due = on_due
        self._focus_guard = focus_guard
        self._compute_next_due_fn = compute_next_due_fn
        self._now_ms_fn: Callable[[], int] = now_ms_fn or (lambda: int(time.time() * 1000))
        self._tick_seconds = float(tick_seconds)
        self._overdue_digest_threshold_ms = int(overdue_digest_threshold_ms)

        self._lock = asyncio.Lock()
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._ringing_reminders: dict[str, ReminderRecordProtocol] = {}
        self._deferred_digest_ids: set[str] = set()

    @property
    def is_running(self) -> bool:
        """Return True when the background scheduler loop task is active."""
        return self._task is not None and not self._task.done()

    def has_ringing_reminder(self) -> bool:
        """Return True if at least one reminder/alarm/timer is currently ringing."""
        return bool(self._ringing_reminders)

    def active_ringing_reminder(self) -> ReminderRecordProtocol | None:
        """Return the most recently triggered active ringing reminder, if any."""
        if not self._ringing_reminders:
            return None
        last_record: ReminderRecordProtocol | None = None
        for record in self._ringing_reminders.values():
            last_record = record
        return last_record

    async def start(self) -> None:
        """Run startup overdue recovery and start the 1s wall-clock scheduler loop."""
        if self.is_running:
            return
        self._stop_event.clear()
        await self.run_startup_recovery()
        self._task = asyncio.create_task(self._run_loop(), name="reminder-scheduler")

    async def stop(self) -> None:
        """Stop the background scheduler loop cleanly."""
        self._stop_event.set()
        task = self._task
        self._task = None
        if task is None:
            return
        if not task.done():
            task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self.tick_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOGGER.exception("reminder_scheduler_tick_failed", error=str(exc))

            if self._stop_event.is_set():
                break
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._tick_seconds)
            except TimeoutError:
                continue

    async def _sync_ringing_from_store_locked(self) -> None:
        ringing_in_store = await self._store.list_reminders(statuses=("ringing",), limit=100)
        by_id = {record.reminder_id: record for record in ringing_in_store}
        for existing_id in list(self._ringing_reminders):
            if existing_id not in by_id:
                self._ringing_reminders.pop(existing_id, None)
        for reminder_id, record in by_id.items():
            self._ringing_reminders[reminder_id] = record

    async def _evaluate_focus_guard(self) -> FocusState:
        if self._focus_guard is None:
            return FocusState(active=False)
        return await self._focus_guard.aevaluate()

    async def _transition_overdue_items_locked(
        self,
        overdue_items: Sequence[ReminderRecordProtocol],
        *,
        now_ms: int,
    ) -> ReminderFireEvent | None:
        if not overdue_items:
            return None

        ordered = sorted(overdue_items, key=lambda item: (item.due_epoch_ms, item.reminder_id))
        digest_titles = tuple(item.title for item in ordered)
        representative: ReminderRecordProtocol = ordered[0]
        has_alarm_or_timer = any(
            item.kind.strip().lower() in _ALARM_AND_TIMER_KINDS for item in ordered
        )

        for idx, item in enumerate(ordered):
            self._ringing_reminders.pop(item.reminder_id, None)
            self._deferred_digest_ids.discard(item.reminder_id)
            next_due_ms: int | None = None
            if item.rrule and self._compute_next_due_fn is not None:
                next_due_ms = self._compute_next_due_fn(
                    item.due_epoch_ms,
                    item.rrule,
                    item.local_time_hhmm,
                    item.tz_name,
                    now_ms,
                )
            if next_due_ms is not None:
                updated = await self._store.update_reminder_state(
                    item.reminder_id,
                    status="scheduled",
                    due_epoch_ms=next_due_ms,
                    snooze_count=0,
                )
            else:
                updated = await self._store.update_reminder_state(
                    item.reminder_id,
                    status="dismissed",
                )
            if idx == 0 and updated is not None:
                representative = updated

        focus_suppressed = False
        if not has_alarm_or_timer:
            focus_state = await self._evaluate_focus_guard()
            focus_suppressed = focus_state.active

        _LOGGER.info(
            "reminder_overdue_digest_recovered",
            missed_count=len(ordered),
            focus_suppressed=focus_suppressed,
        )
        return ReminderFireEvent(
            reminder=representative,
            missed_count=len(ordered),
            digest_titles=digest_titles,
            focus_suppressed=focus_suppressed,
        )

    async def run_startup_recovery(self) -> list[ReminderFireEvent]:
        """Consolidate any reminders missed while offline into a single digest event."""
        events: list[ReminderFireEvent] = []
        async with self._lock:
            now_ms = self._now_ms_fn()
            await self._sync_ringing_from_store_locked()
            due_items = await self._store.list_due_reminders(now_ms)
            overdue_items = [
                item
                for item in due_items
                if item.status != "ringing"
                and (now_ms - item.due_epoch_ms) > self._overdue_digest_threshold_ms
            ]
            digest_event = await self._transition_overdue_items_locked(
                overdue_items,
                now_ms=now_ms,
            )
            if digest_event is not None:
                events.append(digest_event)

        for event in events:
            await self._on_due(event)
        return events

    async def tick_once(self) -> list[ReminderFireEvent]:
        """Inspect due and deferred reminders once using the wall-clock timestamp."""
        events: list[ReminderFireEvent] = []
        async with self._lock:
            now_ms = self._now_ms_fn()
            await self._sync_ringing_from_store_locked()
            due_items = list(await self._store.list_due_reminders(now_ms))

            needs_focus_eval = bool(self._deferred_digest_ids) or any(
                item.kind.strip().lower() not in _ALARM_AND_TIMER_KINDS for item in due_items
            )
            focus_state = (
                await self._evaluate_focus_guard() if needs_focus_eval else FocusState(active=False)
            )

            handled_ids: set[str] = set()
            if not focus_state.active and self._deferred_digest_ids:
                for deferred_id in list(self._deferred_digest_ids):
                    self._deferred_digest_ids.discard(deferred_id)
                    record = await self._store.get_reminder(deferred_id)
                    if record is None or record.status not in _ACTIVE_PENDING_STATUSES:
                        continue
                    updated = await self._store.update_reminder_state(
                        deferred_id,
                        status="ringing",
                    )
                    final_record = updated if updated is not None else record
                    self._ringing_reminders[deferred_id] = final_record
                    handled_ids.add(deferred_id)
                    events.append(
                        ReminderFireEvent(
                            reminder=final_record,
                            focus_suppressed=False,
                        )
                    )

            overdue_items: list[ReminderRecordProtocol] = []
            fresh_due_items: list[ReminderRecordProtocol] = []
            for item in due_items:
                if item.reminder_id in handled_ids:
                    continue
                if item.status == "ringing":
                    self._ringing_reminders[item.reminder_id] = item
                    continue
                if item.reminder_id in self._deferred_digest_ids:
                    continue
                if (now_ms - item.due_epoch_ms) > self._overdue_digest_threshold_ms:
                    overdue_items.append(item)
                else:
                    fresh_due_items.append(item)

            if overdue_items:
                digest_event = await self._transition_overdue_items_locked(
                    overdue_items,
                    now_ms=now_ms,
                )
                if digest_event is not None:
                    events.append(digest_event)

            for item in fresh_due_items:
                kind_norm = item.kind.strip().lower()
                if kind_norm in _ALARM_AND_TIMER_KINDS:
                    updated = await self._store.update_reminder_state(
                        item.reminder_id,
                        status="ringing",
                    )
                    final_record = updated if updated is not None else item
                    self._ringing_reminders[item.reminder_id] = final_record
                    events.append(
                        ReminderFireEvent(
                            reminder=final_record,
                            focus_suppressed=False,
                        )
                    )
                elif focus_state.active:
                    self._deferred_digest_ids.add(item.reminder_id)
                    events.append(
                        ReminderFireEvent(
                            reminder=item,
                            focus_suppressed=True,
                        )
                    )
                else:
                    updated = await self._store.update_reminder_state(
                        item.reminder_id,
                        status="ringing",
                    )
                    final_record = updated if updated is not None else item
                    self._ringing_reminders[item.reminder_id] = final_record
                    events.append(
                        ReminderFireEvent(
                            reminder=final_record,
                            focus_suppressed=False,
                        )
                    )

        for event in events:
            await self._on_due(event)
        return events

    async def _resolve_target_record_locked(
        self, reminder_id: str | None
    ) -> ReminderRecordProtocol | None:
        if reminder_id is not None:
            record = await self._store.get_reminder(reminder_id)
            if record is None:
                self._ringing_reminders.pop(reminder_id, None)
                self._deferred_digest_ids.discard(reminder_id)
            return record

        await self._sync_ringing_from_store_locked()
        active = self.active_ringing_reminder()
        if active is None:
            return None
        verified = await self._store.get_reminder(active.reminder_id)
        if verified is None or verified.status != "ringing":
            self._ringing_reminders.pop(active.reminder_id, None)
            return None
        return verified

    async def snooze_active(
        self,
        reminder_id: str | None = None,
        *,
        minutes: int = 5,
    ) -> ReminderRecordProtocol | None:
        """Snooze an active ringing (or specified) reminder by ``minutes``."""
        if minutes < 1:
            raise ValueError("minutes must be >= 1")

        async with self._lock:
            record = await self._resolve_target_record_locked(reminder_id)
            if record is None:
                return None

            now_ms = self._now_ms_fn()
            next_due_ms = now_ms + (minutes * 60_000)
            updated = await self._store.update_reminder_state(
                record.reminder_id,
                status="snoozed",
                due_epoch_ms=next_due_ms,
                snooze_count=record.snooze_count + 1,
            )
            self._ringing_reminders.pop(record.reminder_id, None)
            self._deferred_digest_ids.discard(record.reminder_id)
            return updated

    async def dismiss_active(
        self,
        reminder_id: str | None = None,
    ) -> ReminderRecordProtocol | None:
        """Dismiss an active ringing reminder or advance recurring schedules."""
        async with self._lock:
            record = await self._resolve_target_record_locked(reminder_id)
            if record is None:
                return None

            now_ms = self._now_ms_fn()
            next_due_ms: int | None = None
            if record.rrule and self._compute_next_due_fn is not None:
                next_due_ms = self._compute_next_due_fn(
                    record.due_epoch_ms,
                    record.rrule,
                    record.local_time_hhmm,
                    record.tz_name,
                    now_ms,
                )

            if next_due_ms is not None:
                updated = await self._store.update_reminder_state(
                    record.reminder_id,
                    status="scheduled",
                    due_epoch_ms=next_due_ms,
                    snooze_count=0,
                )
            else:
                updated = await self._store.update_reminder_state(
                    record.reminder_id,
                    status="dismissed",
                )

            self._ringing_reminders.pop(record.reminder_id, None)
            self._deferred_digest_ids.discard(record.reminder_id)
            return updated
