"""Unit tests for Wave 1 Hub tools: reminder.manage, knowledge.query, and knowledge.manage."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from core_hub.config import HubSettings
from core_hub.hub_tools import (
    HUB_TOOL_SPECS,
    ManageKnowledgeInput,
    ManageReminderInput,
    QueryKnowledgeInput,
    build_hub_ollama_tools,
    build_live_function_declaration,
    compile_hub_live_declarations,
    execute_hub_tool,
)
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.routines import validate_routine_steps
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION, SessionResilienceManager
from core_hub.vector_index import HybridKnowledgeStore, LocalOnnxEmbedder
from google.genai import types
from security_policy import HashChainedAuditLogger, PolicyEngine, verify_chain
from security_policy.path_guard import PathGuard
from shared_contracts import OsPlatform, ToolErrorCode
from shared_contracts.tool_schemas import FileScope


def test_hub_tool_schemas_compile_cleanly_preserving_21_os_tools_and_zero_bare_objects() -> None:
    mgr = SessionResilienceManager(HubSettings())
    live_tools = mgr.compile_live_tools()
    assert len(live_tools[0].function_declarations) == 21  # type: ignore[union-attr]
    assert "reminder.manage" in DEFAULT_SYSTEM_INSTRUCTION
    assert "knowledge.query" in DEFAULT_SYSTEM_INSTRUCTION

    expected = {
        "memory.remember",
        "memory.recall",
        "routine.run",
        "routine.manage",
        "device.list_spokes",
        "reminder.manage",
        "knowledge.query",
        "knowledge.manage",
        "device.handoff",
        "notifications.reply",
    }
    assert set(HUB_TOOL_SPECS.keys()) == expected

    def _assert_clean_schema(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") in {"OBJECT", types.Type.OBJECT}:
                props = node.get("properties")
                assert isinstance(props, dict) and len(props) > 0, f"Bare OBJECT schema: {node}"
            for key in ("$defs", "anyOf", "additionalProperties"):
                assert key not in node
            for v in node.values():
                _assert_clean_schema(v)
        elif isinstance(node, list):
            for item in node:
                _assert_clean_schema(item)

    decls = compile_hub_live_declarations()
    assert {d["name"] for d in decls} == expected
    for d in decls:
        compiled = build_live_function_declaration(
            str(d["name"]),
            str(d["description"]),
            dict(d["parameters"]),
        )
        assert compiled.parameters is not None
        _assert_clean_schema(compiled.parameters.model_dump(exclude_none=True))

    assert {t["function"]["name"] for t in build_hub_ollama_tools()} == expected

    # Strict validation rejects booleans on durationSeconds and accepts integer strings
    with pytest.raises(ValueError):
        ManageReminderInput.model_validate({"action": "create", "durationSeconds": True})
    parsed = ManageReminderInput.model_validate({"action": "create", "durationSeconds": "90"})
    assert parsed.duration_seconds == 90
    assert QueryKnowledgeInput.model_validate({"query": "notes"}).top_k == 3
    assert ManageKnowledgeInput.model_validate({"action": "status"}).scope == "documents"


def test_validate_routine_steps_require_tier1_only_rejects_tier2_steps() -> None:
    policy = PolicyEngine()
    ok_steps = validate_routine_steps(
        [{"toolName": "app.launch", "arguments": {"appIdentifier": "notepad"}}],
        platform=OsPlatform.WINDOWS,
        policy_engine=policy,
        require_tier1_only=True,
    )
    assert len(ok_steps) == 1

    with pytest.raises(ValueError, match="Tier-1|confirmation|unattended"):
        validate_routine_steps(
            [{"toolName": "system.power", "arguments": {"action": "shutdown"}}],
            platform=OsPlatform.WINDOWS,
            policy_engine=policy,
            require_tier1_only=True,
        )


async def test_execute_reminder_and_knowledge_hub_tools_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "hub_tools_w1.db"
    audit_path = tmp_path / "audit.jsonl"
    docs_root = tmp_path / "Documents"
    docs_root.mkdir()
    (docs_root / "plan.md").write_text(
        "OMNI-VOICE Sprint Goal: Launch Wave 1 locally.",
        encoding="utf-8",
    )

    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    audit_logger = HashChainedAuditLogger(audit_path)
    policy = PolicyEngine(audit_logger=audit_logger)
    guard = PathGuard(roots={FileScope.DOCUMENTS: docs_root, FileScope.WORKSPACE: tmp_path})
    kb = HybridKnowledgeStore(store, guard, embedder=LocalOnnxEmbedder(embed_fn=None))

    try:
        from core_hub.memory_store import VoiceRoutineStepData

        # Create bilingual reminder + Tier-2 routine rejection
        await store.upsert_routine(
            name="Shutdown PC",
            trigger_phrases=["shutdown"],
            description="Tier 2 shutdown",
            steps=[
                VoiceRoutineStepData(
                    tool_name="system.power",
                    arguments={"action": "shutdown"},
                )
            ],
            routine_id="rtn_tier2_lock",
        )
        bad_rem = await execute_hub_tool(
            "reminder.manage",
            {
                "action": "create",
                "title": "Lock check",
                "durationSeconds": 60,
                "routineId": "rtn_tier2_lock",
            },
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
            policy_engine=policy,
        )
        assert bad_rem.ok is False

        created = await execute_hub_tool(
            "reminder.manage",
            {
                "action": "create",
                "kind": "alarm",
                "title": "Chai break",
                "whenText": "10 minutes baad",
            },
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
            policy_engine=policy,
        )
        assert created.ok is True and created.data is not None
        rid = str(created.data["reminder"]["reminderId"])
        assert datetime.fromisoformat(created.data["reminder"]["dueIso"]).tzinfo is not None

        listed = await execute_hub_tool(
            "reminder.manage",
            {"action": "list"},
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
        )
        assert listed.ok is True and listed.data is not None and listed.data["count"] == 1

        snoozed = await execute_hub_tool(
            "reminder.manage",
            {"action": "snooze", "reminderId": rid, "snoozeMinutes": 5},
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
        )
        assert snoozed.ok is True and snoozed.data is not None
        assert snoozed.data["reminder"]["snoozeCount"] == 1

        dismissed = await execute_hub_tool(
            "reminder.manage",
            {"action": "dismiss", "reminderId": rid},
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
        )
        assert dismissed.ok is True and dismissed.data is not None
        assert dismissed.data["reminder"]["status"] == "dismissed"

        # Knowledge tools: reindex + query
        reidx = await execute_hub_tool(
            "knowledge.manage",
            {"action": "reindex", "scope": "documents"},
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
            knowledge_store=kb,
        )
        assert reidx.ok is True and reidx.data is not None
        assert reidx.data["filesIndexed"] >= 1

        q_res = await execute_hub_tool(
            "knowledge.query",
            {"query": "Sprint Goal Wave 1", "scope": "documents"},
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
            knowledge_store=kb,
        )
        assert q_res.ok is True and q_res.data is not None
        assert q_res.data["count"] >= 1
        assert "<untrusted_os_data" in q_res.data["matches"][0]["quarantinedSnippet"]

        bad_kb = await execute_hub_tool(
            "knowledge.manage",
            {"action": "add_source", "scope": "documents", "relativeSubdir": "../../etc"},
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            audit_logger=audit_logger,
            knowledge_store=kb,
        )
        assert bad_kb.ok is False and bad_kb.error is not None
        assert bad_kb.error.code == ToolErrorCode.VALIDATION_ERROR

        assert verify_chain(audit_path) is True
        _ = UTC
    finally:
        await store.close()
