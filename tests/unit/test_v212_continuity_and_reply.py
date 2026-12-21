"""Red-Green-Refactor TDD unit tests for OMNI-VOICE v2.12.0 Continuity & Notification Reply."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from core_hub.config import HubSettings
from core_hub.hub_tools import (
    HUB_TOOL_SPECS,
    DeviceHandoffInput,
    NotificationsReplyInput,
    build_hub_ollama_tools,
    compile_hub_live_declarations,
    register_hub_policies,
)
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.offline_fallback import (
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    OllamaLlmBackend,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import SessionResilienceManager
from google.genai import types
from security_policy import (
    PolicyEngine,
    validate_public_https_url,
    verify_chain,
)
from shared_contracts import (
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SecurityTier,
    ToolErrorCode,
    ToolResultEnvelope,
)


def _assert_no_bare_object_nodes(node: Any) -> None:
    if isinstance(node, dict):
        if node.get("type") in {"OBJECT", types.Type.OBJECT}:
            props = node.get("properties")
            assert isinstance(props, dict) and len(props) > 0, f"Bare OBJECT schema: {node}"
        for forbidden in ("$defs", "anyOf", "additionalProperties"):
            assert forbidden not in node, f"Forbidden Gemini schema key {forbidden!r} in {node}"
        for val in node.values():
            _assert_no_bare_object_nodes(val)
    elif isinstance(node, list):
        for item in node:
            _assert_no_bare_object_nodes(item)


def test_d2_hub_tools_expand_to_10_preserving_21_os_tools_and_clean_schemas() -> None:
    # Universal OS MCP registry stays locked at 21 tools
    mgr = SessionResilienceManager(HubSettings())
    live_tools = mgr.compile_live_tools()
    assert len(live_tools[0].function_declarations) == 21  # type: ignore[union-attr]

    # Hub built-ins expand cleanly from 8 -> 10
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
    assert len(HUB_TOOL_SPECS) == 10
    assert set(HUB_TOOL_SPECS.keys()) == expected
    assert {d["name"] for d in compile_hub_live_declarations()} == expected
    assert {t["function"]["name"] for t in build_hub_ollama_tools()} == expected

    for decl in compile_hub_live_declarations():
        _assert_no_bare_object_nodes(decl["parameters"])

    # Strict schema caps matching D4/D3 budgets
    handoff = DeviceHandoffInput.model_validate({"action": "ring_phone"})
    assert handoff.action == "ring_phone"
    reply = NotificationsReplyInput.model_validate(
        {"appName": "WhatsApp", "sender": "Riya", "replyText": "On my way"}
    )
    assert reply.reply_text == "On my way"
    with pytest.raises(ValueError):
        NotificationsReplyInput.model_validate({"replyText": "x" * 321})
    with pytest.raises(ValueError):
        NotificationsReplyInput.model_validate({"appName": "a" * 49, "replyText": "ok"})
    with pytest.raises(ValueError):
        NotificationsReplyInput.model_validate({"sender": "s" * 65, "replyText": "ok"})


def test_d2_policy_engine_hub_rules_and_no_circular_core_hub_import() -> None:
    # security_policy package must stay decoupled from core_hub
    import security_policy.engine as sp_engine

    assert "core_hub" not in sp_engine.__dict__

    policy = PolicyEngine()
    register_hub_policies(policy)

    # Tier-1 instant handoff actions
    dec_ring = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args={"action": "ring_phone"},
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
        )
    )
    assert dec_ring.allowed is True
    assert dec_ring.tier == SecurityTier.TIER_1

    dec_url_ok = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args={"action": "send_url", "url": "https://example.com/docs?q=1"},
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
        )
    )
    assert dec_url_ok.allowed is True
    assert dec_url_ok.tier == SecurityTier.TIER_1

    for bad_url in (
        "http://example.com/insecure",
        "javascript:alert(1)",
        "https://127.0.0.1/admin",
        "https://192.168.1.50/setup",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost.localdomain/secret",
        "https://user:pass@example.com/",
        "https://example.com:8443/custom",
    ):
        with pytest.raises(ValueError):
            validate_public_https_url(bad_url)
        dec_bad = policy.evaluate(
            PolicyEvaluationRequest(
                tool_name="device.handoff",
                args={"action": "send_url", "url": bad_url},
                platform=OsPlatform.ANDROID,
                session_id="d2-pol",
                actor="gemini-3.8-live",
            )
        )
        assert dec_bad.allowed is False
        assert dec_bad.tier == SecurityTier.TIER_3
        assert dec_bad.kind == PolicyDecisionKind.DENY_TIER_3

    # Tier-2 send_clipboard requires 15s single-use nonce and rejects UNTRUSTED_TEXT + replay
    clip_args = {"action": "send_clipboard", "text": "Meet at 5pm"}
    dec_clip_req = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args=clip_args,
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
        )
    )
    assert dec_clip_req.allowed is False
    assert dec_clip_req.kind == PolicyDecisionKind.REQUIRE_NONCE
    assert dec_clip_req.tier == SecurityTier.TIER_2
    assert dec_clip_req.challenge is not None
    assert dec_clip_req.challenge.ttl_seconds == 15

    dec_clip_untrusted = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args=clip_args,
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
            confirmation_nonce=dec_clip_req.challenge.nonce,
            confirmation_origin=ConfirmationOrigin.UNTRUSTED_TEXT,
        )
    )
    assert dec_clip_untrusted.allowed is False

    # Re-issue after tainted attempt rejected; confirm once via USER_MIC, reject replay
    dec_clip_req2 = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args=clip_args,
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
        )
    )
    assert dec_clip_req2.challenge is not None
    dec_clip_ok = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args=clip_args,
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
            confirmation_nonce=dec_clip_req2.challenge.nonce,
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
    )
    assert dec_clip_ok.allowed is True
    assert dec_clip_ok.tier == SecurityTier.TIER_2
    dec_clip_replay = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="device.handoff",
            args=clip_args,
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
            confirmation_nonce=dec_clip_req2.challenge.nonce,
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
    )
    assert dec_clip_replay.allowed is False

    # Tier-2 notifications.reply summary <= 512 chars & strict nonce enforcement
    reply_args = {"appName": "WhatsApp", "sender": "A" * 64, "replyText": "B" * 320}
    dec_reply_req = policy.evaluate(
        PolicyEvaluationRequest(
            tool_name="notifications.reply",
            args=reply_args,
            platform=OsPlatform.ANDROID,
            session_id="d2-pol",
            actor="gemini-3.8-live",
        )
    )
    assert dec_reply_req.kind == PolicyDecisionKind.REQUIRE_NONCE
    assert dec_reply_req.tier == SecurityTier.TIER_2
    assert dec_reply_req.challenge is not None
    assert len(dec_reply_req.challenge.summary) <= 512


@pytest.mark.asyncio
async def test_d2_orchestrator_and_offline_enforce_policy_before_hub_exec_and_redispatch_tier2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "d2_orch.db"
    audit_path = tmp_path / "d2_audit.jsonl"
    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    try:
        settings = HubSettings(
            sqlite_db_path=db_path,
            audit_log_path=audit_path,
            local_only_mode=True,
            enable_mdns_discovery=False,
            auto_register_host_spoke=False,
        )
        orch = OmniOrchestrator(settings=settings, memory_store=store)

        hub_calls: list[dict[str, Any]] = []
        import core_hub.orchestrator as orch_mod

        orig_exec = orch_mod.execute_hub_tool

        async def tracked_exec(tool_name: str, arguments: dict[str, Any], **kwargs: Any) -> Any:
            hub_calls.append({"tool": tool_name, "args": dict(arguments), **kwargs})
            return await orig_exec(tool_name, arguments, **kwargs)

        monkeypatch.setattr(orch_mod, "execute_hub_tool", tracked_exec)
        mcp_dispatch_mock = AsyncMock()
        orch._mcp_router.dispatch = mcp_dispatch_mock  # type: ignore[method-assign]

        # 1. Orchestrator MUST stop at PolicyEngine Tier-2 challenge BEFORE calling execute_hub_tool
        first_res = await orch.evaluate_and_dispatch(
            tool_name="notifications.reply",
            args={"appName": "WhatsApp", "sender": "Riya", "replyText": "On my way"},
            platform=OsPlatform.ANDROID,
            session_id="d2-orch",
            actor="gemini-3.8-live",
        )
        assert first_res.ok is False
        assert first_res.error is not None
        assert first_res.error.code == ToolErrorCode.POLICY_TIER_2_REQUIRED
        assert first_res.confirmation_challenge is not None
        assert hub_calls == [], "Tier-2 Hub tool executed without confirmation!"
        assert orch.pending_challenge is not None

        # 2. Confirming Tier-2 MUST route back into execute_hub_tool (NEVER mcp_router.dispatch)
        approved = await orch.resolve_tier2_from_ui(approved=True)
        # In D2 (pre-D4 Android reply downlink), execute_hub_tool honestly returns TARGET_NOT_FOUND
        assert approved is False
        assert orch.pending_challenge is None
        assert mcp_dispatch_mock.await_count == 0
        assert len(hub_calls) == 1
        assert hub_calls[0]["tool"] == "notifications.reply"
        assert hub_calls[0]["security_tier"] == SecurityTier.TIER_2
        assert hub_calls[0]["nonce_id"] == first_res.confirmation_challenge.nonce

        # Also verify positive confirmed Hub return path returns True end-to-end
        async def ok_hub_exec(tool_name: str, arguments: dict[str, Any], **kwargs: Any) -> Any:
            hub_calls.append({"tool": tool_name, "args": dict(arguments), **kwargs})
            return ToolResultEnvelope(
                ok=True,
                toolName=tool_name,
                platform=OsPlatform.ANDROID.value,
                securityTier=SecurityTier.TIER_2.value,
                scheduling="WHEN_IDLE",
                latencyMs=1.0,
                quarantined=True,
                data={"action": "send_clipboard"},
                error=None,
            )

        monkeypatch.setattr(orch_mod, "execute_hub_tool", ok_hub_exec)
        clip_first = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "send_clipboard", "text": "Gate 42"},
            platform=OsPlatform.ANDROID,
            session_id="d2-orch",
            actor="gemini-3.8-live",
        )
        assert clip_first.confirmation_challenge is not None
        assert await orch.resolve_tier2_from_ui(approved=True) is True
        assert mcp_dispatch_mock.await_count == 0
        assert len(hub_calls) == 2
        assert hub_calls[1]["tool"] == "device.handoff"
        assert hub_calls[1]["security_tier"] == SecurityTier.TIER_2
        assert hub_calls[1]["nonce_id"] == clip_first.confirmation_challenge.nonce

        # Audit ledger must remain hash-chained AND carry Tier-2 nonce_id
        assert verify_chain(audit_path) is True
        audit_entries = [
            json.loads(line)
            for line in audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert any(
            e.get("toolName") == "notifications.reply"
            and e.get("securityTier") == "TIER_2"
            and e.get("nonceId") == first_res.confirmation_challenge.nonce
            for e in audit_entries
        )

        # 3. OfflineCircuitBreaker MUST evaluate PolicyEngine BEFORE calling execute_hub_tool
        import core_hub.offline_fallback as off_mod

        off_hub_calls: list[str] = []
        orig_off_exec = off_mod.execute_hub_tool

        async def tracked_off_exec(tool_name: str, arguments: dict[str, Any], **kwargs: Any) -> Any:
            off_hub_calls.append(tool_name)
            return await orig_off_exec(tool_name, arguments, **kwargs)

        monkeypatch.setattr(off_mod, "execute_hub_tool", tracked_off_exec)

        class _FixedOfflineLlm:
            model_name = "llama3.2"

            def __init__(self, decision: OfflineLlmDecision) -> None:
                self._decision = decision

            async def propose_tool_or_reply(
                self, user_text: str, *, system_prompt: str | None = None
            ) -> OfflineLlmDecision:
                _ = user_text, system_prompt
                return self._decision

        class _NoopTts:
            async def synthesize(self, text: str) -> bytes:
                _ = text
                return b"\x00\x00" * 480

        # Blocked Tier-3 URL on device.handoff must NEVER hit execute_hub_tool
        evil_breaker = OfflineCircuitBreaker(
            settings=settings,
            llm_backend=_FixedOfflineLlm(
                OfflineLlmDecision(
                    tool_name="device.handoff",
                    arguments={"action": "send_url", "url": "http://127.0.0.1/secret"},
                    spoken_reply="",
                )
            ),
            tts_backend=_NoopTts(),
        )
        blocked_turn = await evil_breaker.execute_offline_turn(
            transcript_override="send localhost link to phone",
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            policy_engine=orch.policy_engine,
            mcp_router=orch._mcp_router,
            session_id="d2-off",
        )
        assert blocked_turn.tool_result is not None
        assert blocked_turn.tool_result.ok is False
        assert blocked_turn.tool_result.security_tier == SecurityTier.TIER_3
        assert off_hub_calls == []

        # Tier-2 send_clipboard in offline turn must pause with ConfirmationChallenge BEFORE exec
        t2_breaker = OfflineCircuitBreaker(
            settings=settings,
            llm_backend=_FixedOfflineLlm(
                OfflineLlmDecision(
                    tool_name="device.handoff",
                    arguments={"action": "send_clipboard", "text": "Gate code 4812"},
                    spoken_reply="",
                )
            ),
            tts_backend=_NoopTts(),
        )
        t2_turn = await t2_breaker.execute_offline_turn(
            transcript_override="copy this to my phone",
            platform=OsPlatform.WINDOWS,
            memory_store=store,
            policy_engine=orch.policy_engine,
            mcp_router=orch._mcp_router,
            session_id="d2-off",
        )
        assert t2_turn.tool_result is not None
        assert t2_turn.tool_result.ok is False
        assert t2_turn.tool_result.security_tier == SecurityTier.TIER_2
        assert t2_turn.tool_result.confirmation_challenge is not None
        assert off_hub_calls == []
    finally:
        await store.close()


def test_d2_ollama_narrow_intent_gating_keeps_baseline_and_stays_under_2200_tokens() -> None:
    baseline_tools = OllamaLlmBackend._select_tools_for_utterance("hello how are you today")
    baseline_names = {t["function"]["name"] for t in baseline_tools}
    assert baseline_names == {
        "app.launch",
        "system.volume_brightness",
        "system.control_center",
        "memory.remember",
        "memory.recall",
        "reminder.manage",
    }
    assert "device.handoff" not in baseline_names
    assert "notifications.reply" not in baseline_names

    for prompt, expected_tool in (
        ("ring my phone", "device.handoff"),
        ("mera phone bajao", "device.handoff"),
        ("send this link to my phone", "device.handoff"),
        ("reply to WhatsApp message from Riya", "notifications.reply"),
        ("notification ka jawab bhej do", "notifications.reply"),
    ):
        tools = OllamaLlmBackend._select_tools_for_utterance(prompt)
        names = {t["function"]["name"] for t in tools}
        assert expected_tool in names, f"{expected_tool!r} missing for {prompt!r}"
        approx_tokens = len(json.dumps(tools)) // 4
        assert approx_tokens <= 2_200, (
            f"Ollama schema budget exceeded ({approx_tokens} > 2200) for {prompt!r}"
        )


def test_d2_sys_modules_cleanliness() -> None:
    assert "security_policy" in sys.modules
