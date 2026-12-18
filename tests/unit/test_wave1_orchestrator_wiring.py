"""Wave 1 integration tests for OmniOrchestrator: reminders, chime AEC, knowledge & prompts."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from audio_pipeline import OUTPUT_FRAME_BYTES, VoiceState, silence_frame
from core_hub.config import HubSettings
from core_hub.memory_store import AsyncSQLiteMemoryStore, ScheduledReminderRecord
from core_hub.offline_fallback import (
    BilingualPiperTtsRouter,
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    OfflineTurnResult,
    PiperTtsBackend,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.vector_index import HybridKnowledgeStore, LocalOnnxEmbedder
from security_policy import HashChainedAuditLogger, PathGuard, PolicyEngine
from shared_contracts import ConfirmationOrigin, FileScope


def _make_settings(tmp_path: Path) -> HubSettings:
    return HubSettings(
        sqlite_db_path=tmp_path / "omni.db",
        audit_log_path=tmp_path / "audit.jsonl",
        secret_vault_path=tmp_path / "secrets.enc",
        local_only_mode=True,
    )


async def test_orchestrator_scheduler_chime_aec_and_sleep_phrase_intercept(
    tmp_path: Path,
) -> None:
    docs_root = tmp_path / "Documents"
    docs_root.mkdir()
    settings = _make_settings(tmp_path)
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    guard = PathGuard(roots={FileScope.DOCUMENTS: docs_root, FileScope.WORKSPACE: tmp_path})
    kb = HybridKnowledgeStore(store, guard, embedder=LocalOnnxEmbedder(embed_fn=None))
    policy = PolicyEngine(audit_logger=HashChainedAuditLogger(settings.audit_log_path))

    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        policy_engine=policy,
        path_guard=guard,
        knowledge_store=kb,
    )
    ui_events: list[dict[str, Any]] = []
    orch.subscribe_ui_events(ui_events.append)

    await orch.start()
    try:
        # Transition FSM into LISTENING so a sleep phrase would otherwise return to IDLE_WAKEWORD
        orch.fsm.transition(VoiceState.LISTENING, reason="test_wake")
        assert orch.fsm.state != VoiceState.IDLE_WAKEWORD

        created = await orch.evaluate_and_dispatch(
            tool_name="reminder.manage",
            args={
                "action": "create",
                "kind": "alarm",
                "title": "Tea break",
                "durationSeconds": 300,
            },
            call_id="call_rem_create_1",
        )
        assert created.ok is True and created.data is not None
        rid = str(created.data["reminder"]["reminderId"])

        snap = orch.build_ui_snapshot()
        assert "activeReminders" in snap
        assert any(r["reminderId"] == rid for r in snap["activeReminders"])
        assert "knowledgeStatus" in snap

        # Due alarm fires via real ReminderSchedulerWorker.tick_once() (5s overdue -> live ringing)
        now_ms = int(time.time() * 1000)
        due_rec = await store.update_reminder_state(
            rid, status="scheduled", due_epoch_ms=now_ms - 5_000
        )
        assert due_rec is not None
        events = await orch.reminder_scheduler.tick_once()
        assert len(events) == 1

        assert orch.ring_buffer.available_bytes() >= OUTPUT_FRAME_BYTES
        ref_frame = orch.consume_playback_reference_frame()
        assert ref_frame != silence_frame(OUTPUT_FRAME_BYTES)
        assert any(ev.get("type") == "reminder_fired" for ev in ui_events)
        assert orch.build_ui_snapshot()["ringingReminder"] is not None

        # Sleep-phrase collision: "stop" / "band karo" dismisses alarm WITHOUT sleeping FSM
        handled = await orch.handle_user_transcript(
            "band karo",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert handled is True
        assert orch.fsm.state != VoiceState.IDLE_WAKEWORD
        after_dismiss = await store.get_reminder(rid)
        assert after_dismiss is not None and after_dismiss.status == "dismissed"
        assert orch.ring_buffer.available_bytes() == 0

        # Snooze via voice transcript while another timer is ringing via tick_once()
        rem2 = await store.create_reminder(
            kind="timer",
            title="Stretch",
            due_epoch_ms=int(time.time() * 1000) - 5_000,
            tz_name="UTC",
        )
        await orch.reminder_scheduler.tick_once()
        snoozed_ok = await orch.handle_user_transcript(
            "snooze 5 minutes",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert snoozed_ok is True
        after_snooze = await store.get_reminder(rem2.reminder_id)
        assert after_snooze is not None
        assert after_snooze.status == "snoozed"
        assert after_snooze.snooze_count == 1
    finally:
        await orch.close()

    assert getattr(orch.reminder_scheduler, "_task", None) is None


async def test_orchestrator_knowledge_and_offline_clock_bilingual_prompt(
    tmp_path: Path,
) -> None:
    docs_root = tmp_path / "Documents"
    docs_root.mkdir()
    (docs_root / "roadmap.md").write_text(
        "OMNI-VOICE Wave 1 ships local knowledge search and bilingual timers.",
        encoding="utf-8",
    )
    hi_model = tmp_path / "hi_IN-rohan-medium.onnx"
    hi_model.write_bytes(b"fake-hi")
    en_model = tmp_path / "en_US-lessac-medium.onnx"
    en_model.write_bytes(b"fake-en")

    captured_prompts: list[str] = []
    captured_kwargs: list[dict[str, Any]] = []

    class _CapturingCircuitBreaker(OfflineCircuitBreaker):
        async def execute_offline_turn(self, **kwargs: Any) -> OfflineTurnResult:
            captured_prompts.append(str(kwargs.get("system_prompt") or ""))
            captured_kwargs.append(dict(kwargs))
            return OfflineTurnResult(
                transcript=str(kwargs.get("transcript_override") or ""),
                decision=OfflineLlmDecision(tool_name=None, spoken_reply="अलार्म सेट कर दिया।"),
                tool_result=None,
                tts_pcm_24khz=b"\x01\x00" * (OUTPUT_FRAME_BYTES // 2),
            )

    settings = HubSettings(
        sqlite_db_path=tmp_path / "omni.db",
        audit_log_path=tmp_path / "audit.jsonl",
        secret_vault_path=tmp_path / "secrets.enc",
        local_only_mode=True,
        piper_model_path=en_model,
        piper_hi_model_path=hi_model,
    )
    router = BilingualPiperTtsRouter(
        en_backend=PiperTtsBackend(model_path=en_model, synthesize_fn=lambda _t: b"\x01\x00" * 480),
        hi_backend=PiperTtsBackend(
            model_path=hi_model,
            synthesize_fn=lambda _t: b"\x02\x00" * 480,
            enable_windows_sapi=False,
        ),
    )
    breaker = _CapturingCircuitBreaker(settings=settings, tts_backend=router)
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    guard = PathGuard(roots={FileScope.DOCUMENTS: docs_root, FileScope.WORKSPACE: tmp_path})
    kb = HybridKnowledgeStore(store, guard, embedder=LocalOnnxEmbedder(embed_fn=None))

    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        circuit_breaker=breaker,
        path_guard=guard,
        knowledge_store=kb,
    )
    await orch.start()
    try:
        reidx = await orch.evaluate_and_dispatch(
            tool_name="knowledge.manage",
            args={"action": "reindex", "scope": "documents"},
            call_id="call_kb_reidx",
        )
        assert reidx.ok is True and reidx.data is not None
        assert int(reidx.data["filesIndexed"]) >= 1

        q_env = await orch.evaluate_and_dispatch(
            tool_name="knowledge.query",
            args={"query": "local knowledge search", "scope": "documents"},
            call_id="call_kb_q",
        )
        assert q_env.ok is True and q_env.data is not None
        assert int(q_env.data["count"]) >= 1
        assert orch.build_ui_snapshot()["knowledgeStatus"]["documents_count"] >= 1

        await orch.handle_offline_voice_turn(
            transcript="5 minute baad chai timer laga do",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert captured_prompts
        prompt = captured_prompts[0]
        assert "Local Time:" in prompt
        assert "देवनागरी" in prompt
        assert captured_kwargs[0].get("knowledge_store") is kb
        assert captured_kwargs[0].get("reminder_scheduler") is orch.reminder_scheduler
        assert isinstance(ScheduledReminderRecord.__name__, str)
    finally:
        await orch.close()
