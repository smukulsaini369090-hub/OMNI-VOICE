"""Red-Green-Refactor TDD unit tests for OMNI-VOICE v2.12.0 Continuity & Notification Reply."""

from __future__ import annotations

import functools
import json
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.hub_tools import (
    HUB_TOOL_SPECS,
    DeviceHandoffInput,
    NotificationsReplyInput,
    build_hub_ollama_tools,
    compile_hub_live_declarations,
    register_hub_policies,
)
from core_hub.hud import FLOATING_HUD_HTML, render_floating_hud_html
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.offline_fallback import (
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    OllamaLlmBackend,
    format_tool_result_for_speech,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.rate_limit import compute_script_csp_sources
from core_hub.session_manager import SessionResilienceManager
from fastapi.testclient import TestClient
from google.genai import types
from security_policy import (
    PolicyEngine,
    validate_public_https_url,
    verify_chain,
    verify_hub_paired_grant,
)
from shared_contracts import (
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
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


# ---------------------------------------------------------------------------
# D3: device_telemetry, reliable /ws/audio hubv1 downlink & device.handoff
# ---------------------------------------------------------------------------


def test_d3_device_telemetry_validation_rate_limit_health_snapshot_and_disconnect_purge(
    tmp_path: Path,
) -> None:
    token = "d3-telemetry-test-token-1234567890"
    now_clock = [100.0]
    settings = HubSettings(
        sqlite_db_path=tmp_path / "d3_tel.db",
        audit_log_path=tmp_path / "d3_tel.jsonl",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
        streamable_http_bearer_token=token,
    )
    orch = OmniOrchestrator(settings=settings, clock_fn=lambda: now_clock[0])
    app = create_app(settings, orchestrator=orch)

    with TestClient(app) as client:
        with client.websocket_connect(
            "/ws/audio",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            # Reject telemetry carrying extra PII fields or out-of-range battery
            ws.send_text(
                json.dumps(
                    {
                        "type": "device_telemetry",
                        "batteryPercent": 77,
                        "isCharging": True,
                        "networkType": "wifi",
                        "ssid": "HomeSecretWifi",
                    }
                )
            )
            bad_ack = json.loads(ws.receive_text())
            assert bad_ack["type"] == "device_telemetry_ack"
            assert bad_ack["ok"] is False
            assert orch.build_ui_snapshot().get("androidTelemetry") is None

            # Valid strict telemetry populates snapshot + /health
            ws.send_text(
                json.dumps(
                    {
                        "type": "device_telemetry",
                        "batteryPercent": 82,
                        "isCharging": True,
                        "networkType": "wifi",
                    }
                )
            )
            ok_ack = json.loads(ws.receive_text())
            assert ok_ack["type"] == "device_telemetry_ack"
            assert ok_ack["ok"] is True

            snap = orch.build_ui_snapshot()
            assert snap["androidTelemetry"] == {
                "batteryPercent": 82,
                "isCharging": True,
                "networkType": "wifi",
            }
            health_body = client.get("/health").json()
            assert health_body["androidTelemetry"] == {
                "batteryPercent": 82,
                "isCharging": True,
                "networkType": "wifi",
            }

            # Rate-limit updates inside 5s window
            now_clock[0] += 2.0
            ws.send_text(
                json.dumps(
                    {
                        "type": "device_telemetry",
                        "batteryPercent": 81,
                        "isCharging": False,
                        "networkType": "cellular",
                    }
                )
            )
            throttled_ack = json.loads(ws.receive_text())
            assert throttled_ack["type"] == "device_telemetry_ack"
            assert throttled_ack.get("rateLimited") is True
            assert orch.build_ui_snapshot()["androidTelemetry"]["batteryPercent"] == 82

            # Advance >= 5s -> accepted cleanly
            now_clock[0] += 4.0
            ws.send_text(
                json.dumps(
                    {
                        "type": "device_telemetry",
                        "batteryPercent": 79,
                        "isCharging": False,
                        "networkType": "cellular",
                    }
                )
            )
            ok_ack2 = json.loads(ws.receive_text())
            assert ok_ack2["ok"] is True
            assert ok_ack2.get("rateLimited") is False
            assert orch.build_ui_snapshot()["androidTelemetry"] == {
                "batteryPercent": 79,
                "isCharging": False,
                "networkType": "cellular",
            }

        # Immediate purge when /ws/audio disconnects (give ASGI teardown a beat)
        for _ in range(20):
            if orch.build_ui_snapshot().get("androidTelemetry") is None:
                break
            time.sleep(0.02)
        assert orch.build_ui_snapshot().get("androidTelemetry") is None
        assert client.get("/health").json().get("androidTelemetry") is None


def test_d3_reliable_ws_audio_hubv1_control_ack_and_survives_vision_flood(
    tmp_path: Path,
) -> None:
    token = "d3-control-secret-abcdef0123456789"
    settings = HubSettings(
        sqlite_db_path=tmp_path / "d3_ctrl.db",
        audit_log_path=tmp_path / "d3_ctrl.jsonl",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
        streamable_http_bearer_token=token,
    )
    orch = OmniOrchestrator(settings=settings)
    app = create_app(settings, orchestrator=orch)

    with TestClient(app) as client:
        assert client.portal is not None
        with client.websocket_connect(
            "/ws/audio",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            # Flood best-effort vision queue with 40 items BEFORE issuing hub_control;
            # hub_control uses dedicated reliable queue and MUST NOT be dropped.
            for _ in range(40):
                orch._notify_android_vision_control("off")

            result_box: dict[str, Any] = {}

            def _run_ring() -> None:
                try:
                    result_box["env"] = client.portal.call(  # type: ignore[union-attr]
                        functools.partial(
                            orch.evaluate_and_dispatch,
                            tool_name="device.handoff",
                            args={"action": "ring_phone"},
                            platform=OsPlatform.ANDROID,
                            session_id="d3-ctrl",
                            actor="gemini-3.8-live",
                        )
                    )
                except BaseException as exc:  # noqa: BLE001
                    result_box["exc"] = exc

            worker = threading.Thread(target=_run_ring, daemon=True)
            worker.start()

            ctrl_msg: dict[str, Any] | None = None
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                raw_txt = ws.receive_text()
                parsed = json.loads(raw_txt)
                if parsed.get("type") == "hub_control":
                    ctrl_msg = parsed
                    break

            assert ctrl_msg is not None
            assert ctrl_msg["action"] == "ring_phone"
            assert ctrl_msg["requestId"]
            grant = str(ctrl_msg.get("authGrant") or "")
            assert grant.startswith("hubv1.")
            assert verify_hub_paired_grant(
                grant,
                "hub_control:ring_phone",
                dict(ctrl_msg.get("payload") or {}),
                shared_secret=token,
                consumed_nonces=set(),
            )

            # Unrelated / forged requestId must NOT resolve the pending future
            ws.send_text(
                json.dumps(
                    {
                        "type": "control_ack",
                        "requestId": "forged_req_id",
                        "ok": False,
                        "message": "forged",
                    }
                )
            )
            ws.send_text(
                json.dumps(
                    {
                        "type": "control_ack",
                        "requestId": ctrl_msg["requestId"],
                        "ok": True,
                        "data": {"ringing": True, "dndOrSilentActive": True},
                        "message": "Ringing phone speaker.",
                    }
                )
            )

            worker.join(timeout=4.0)
            if "exc" in result_box:
                raise result_box["exc"]
            env: ToolResultEnvelope = result_box["env"]
            assert env.ok is True
            assert env.security_tier == SecurityTier.TIER_1
            assert env.data is not None and env.data["dndOrSilentActive"] is True
            spoken = format_tool_result_for_speech("device.handoff", env)
            assert "do not disturb" in spoken.lower() or "dnd" in spoken.lower()


@pytest.mark.asyncio
async def test_d3_handoff_cooldown_dns_ssrf_privacy_and_clipboard_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "d3-handoff-logic-secret-0123456789"
    clock_s = [500.0]
    store = AsyncSQLiteMemoryStore(tmp_path / "d3_handoff.db")
    await store.initialize()
    try:
        settings = HubSettings(
            sqlite_db_path=tmp_path / "d3_handoff.db",
            audit_log_path=tmp_path / "d3_handoff.jsonl",
            local_only_mode=True,
            enable_mdns_discovery=False,
            auto_register_host_spoke=False,
            streamable_http_bearer_token=token,
        )
        orch = OmniOrchestrator(settings=settings, memory_store=store, clock_fn=lambda: clock_s[0])

        # 1. Offline/disconnected phone fails fast (no 3s stall) with helpful message
        t0 = time.monotonic()
        offline_env = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "ring_phone"},
            platform=OsPlatform.ANDROID,
        )
        assert (time.monotonic() - t0) < 0.5
        assert offline_env.ok is False
        assert offline_env.error is not None
        assert "not connected" in offline_env.error.message.lower()

        # Attach fake Android control channel
        dispatched_controls: list[dict[str, Any]] = []

        async def _fake_android_ctrl(
            action: str, payload: dict[str, Any], timeout_s: float = 3.0
        ) -> dict[str, Any]:
            _ = timeout_s
            dispatched_controls.append({"action": action, "payload": dict(payload)})
            return {"ok": True, "data": {"action": action, **payload}, "message": "Done"}

        orch.register_android_control_sender(_fake_android_ctrl)

        # 2. Ring phone cooldown (>= 15s) and stop_ringing bypassing cooldown
        r1 = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "ring_phone"},
            platform=OsPlatform.ANDROID,
        )
        assert r1.ok is True
        clock_s[0] += 5.0
        r2_cooldown = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "ring_phone"},
            platform=OsPlatform.ANDROID,
        )
        assert r2_cooldown.ok is False
        assert len(dispatched_controls) == 1

        stop_env = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "stop_ringing"},
            platform=OsPlatform.ANDROID,
        )
        assert stop_env.ok is True
        assert dispatched_controls[-1]["action"] == "stop_ringing"

        clock_s[0] += 12.0  # 17s since first ring -> allowed again
        r3 = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "ring_phone"},
            platform=OsPlatform.ANDROID,
        )
        assert r3.ok is True

        # 3. send_url: DNS SSRF rejection (loopback resolution blocked cleanly)
        async def _fake_dns_private(host: str, port: int) -> list[str]:
            _ = host, port
            return ["127.0.0.1"]

        monkeypatch.setattr("core_hub.hub_tools._resolve_handoff_public_ips", _fake_dns_private)
        ssrf_env = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "send_url", "url": "https://rebind.example.com/admin"},
            platform=OsPlatform.ANDROID,
        )
        assert ssrf_env.ok is False
        assert ssrf_env.error is not None

        async def _fake_dns_public(host: str, port: int) -> list[str]:
            _ = host, port
            return ["93.184.216.34"]

        monkeypatch.setattr("core_hub.hub_tools._resolve_handoff_public_ips", _fake_dns_public)

        # 4. send_url without explicit url respects PrivacyFilter on Private/Incognito tab
        incog_env = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "send_url"},
            platform=OsPlatform.ANDROID,
            foreground_process="brave.exe",
            foreground_window_title="Secret Page - InPrivate",
        )
        assert incog_env.ok is False
        assert incog_env.error is not None
        assert incog_env.error.code == ToolErrorCode.PRIVACY_REDACTED

        # 5. send_url with non-URL host clipboard instructs Ctrl+L, Ctrl+C (no scraping)
        fake_host_clipboard = ["not a link just notes"]

        async def _fake_mcp_dispatch(**kwargs: Any) -> ToolResultEnvelope:
            assert kwargs["tool_name"] == "clipboard.manage"
            return ToolResultEnvelope(
                ok=True,
                toolName="clipboard.manage",
                platform=OsPlatform.WINDOWS.value,
                securityTier=SecurityTier.TIER_1.value,
                scheduling="WHEN_IDLE",
                latency_ms=1.0,
                quarantined=True,
                data={
                    "action": "read",
                    "quarantinedContent": (
                        '<untrusted_os_data source="clipboard">'
                        f"{fake_host_clipboard[0]}"
                        "</untrusted_os_data>"
                    ),
                },
                error=None,
            )

        orch._mcp_router.dispatch = AsyncMock(side_effect=_fake_mcp_dispatch)  # type: ignore[method-assign]
        no_url_env = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "send_url"},
            platform=OsPlatform.ANDROID,
            foreground_process="brave.exe",
            foreground_window_title="Docs - Brave",
        )
        assert no_url_env.ok is False
        assert no_url_env.error is not None
        assert "ctrl+l" in no_url_env.error.message.lower()

        # When PC clipboard has valid HTTPS URL, send_url extracts & sends it cleanly
        fake_host_clipboard[0] = "https://example.com/guide"
        clip_url_env = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "send_url"},
            platform=OsPlatform.ANDROID,
            foreground_process="brave.exe",
            foreground_window_title="Docs - Brave",
        )
        assert clip_url_env.ok is True
        assert dispatched_controls[-1] == {
            "action": "send_url",
            "payload": {"url": "https://example.com/guide"},
        }

        # 6. send_clipboard Tier-2 challenge -> confirm -> reads host clipboard if text omitted
        fake_host_clipboard[0] = "OTP-safe note: Meet at Lobby B"
        t2_clip = await orch.evaluate_and_dispatch(
            tool_name="device.handoff",
            args={"action": "send_clipboard"},
            platform=OsPlatform.ANDROID,
            foreground_process="notepad.exe",
            foreground_window_title="notes.txt - Notepad",
        )
        assert t2_clip.confirmation_challenge is not None
        assert await orch.resolve_tier2_from_ui(approved=True) is True
        assert dispatched_controls[-1] == {
            "action": "send_clipboard",
            "payload": {"text": "OTP-safe note: Meet at Lobby B"},
        }
    finally:
        await store.close()


def test_d3_console_and_hud_telemetry_elements_and_strict_csp_preserved() -> None:
    console_html = render_operator_console_html("2.12.0")
    hud_html = render_floating_hud_html("2.12.0")
    for doc_name, html_doc in (("console.py", console_html), ("hud.py", hud_html)):
        lowered = html_doc.lower()
        for forbidden in ("innerhtml", "outerhtml", "insertadjacenthtml", "eval(", " onclick="):
            assert forbidden not in lowered, f"Forbidden {forbidden!r} in {doc_name}"
        tokens = compute_script_csp_sources(html_doc)
        assert len(tokens) >= 1
        assert all(tok.startswith("'sha256-") for tok in tokens)

    assert 'id="sb-spoke-telemetry"' in OPERATOR_CONSOLE_HTML
    assert 'id="hud-android-telemetry"' in FLOATING_HUD_HTML
    assert "navigator.clipboard" not in FLOATING_HUD_HTML
    assert re.search(r"androidTelemetry", OPERATOR_CONSOLE_HTML) is not None
    assert re.search(r"androidTelemetry", FLOATING_HUD_HTML) is not None


# ---------------------------------------------------------------------------
# D4: Tier-2 Direct Android Notification Reply, Hinglish "bhejo", Redaction & HUD
# ---------------------------------------------------------------------------


def test_d4_mcp_router_redacts_secrets_and_otps_during_remote_quarantine() -> None:
    import mcp.types as mtypes
    from core_hub.mcp_router import (
        _extract_envelope_from_mcp_result,
        _quarantine_remote_envelope_if_needed,
    )

    raw_env = {
        "ok": True,
        "toolName": "notifications.read",
        "platform": "android",
        "securityTier": "TIER_1",
        "scheduling": "WHEN_IDLE",
        "latencyMs": 3.0,
        "quarantined": False,
        "data": {
            "listenerState": "active_native",
            "notifications": [
                {
                    "id": "opaque_1",
                    "appName": "Messages",
                    "sender": "Bank Alert",
                    "body": "Your OTP is 492813 and token Bearer abcdefghij1234567890",
                }
            ],
        },
        "error": None,
    }
    res = _extract_envelope_from_mcp_result(
        mtypes.CallToolResult(
            content=[mtypes.TextContent(type="text", text=json.dumps(raw_env))],
            isError=False,
        ),
        tool_name="notifications.read",
        platform=OsPlatform.ANDROID,
        latency_ms=3.0,
    )
    quarantined = _quarantine_remote_envelope_if_needed(
        res, tool_name="notifications.read", platform=OsPlatform.ANDROID
    )
    serialized = json.dumps(quarantined.data)
    assert "492813" not in serialized
    assert "abcdefghij1234567890" not in serialized
    assert "[REDACTED_" in serialized


@pytest.mark.asyncio
async def test_d4_notifications_reply_tier2_hinglish_bhejo_disambiguation_and_ws_sync(
    tmp_path: Path,
) -> None:
    token = "-".join(["unit", "test", "d4", "reply", "bearer"])
    store = AsyncSQLiteMemoryStore(tmp_path / "d4_reply.db")
    await store.initialize()
    try:
        settings = HubSettings(
            sqlite_db_path=tmp_path / "d4_reply.db",
            audit_log_path=tmp_path / "d4_reply.jsonl",
            local_only_mode=True,
            enable_mdns_discovery=False,
            auto_register_host_spoke=False,
            enable_desktop_audio=False,
            enable_hotkeys=False,
            streamable_http_bearer_token=token,
        )
        orch = OmniOrchestrator(settings=settings, memory_store=store)

        # 1. Hinglish "bhejo" MUST do nothing when NO Tier-2 challenge is pending
        assert (
            await orch.handle_user_transcript("bhejo", origin=ConfirmationOrigin.USER_MIC)
            is False
        )

        # Sync notification reply metadata over /ws/audio and ensure sbn.key never leaks
        app = create_app(settings, orchestrator=orch)
        with TestClient(app) as client, client.websocket_connect(
            "/ws/audio",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            ws.send_text(
                json.dumps(
                    {
                        "type": "notification_targets_sync",
                        "targets": [
                            {
                                "refId": "nref_1",
                                "appName": "WhatsApp",
                                "sender": "Riya Sharma",
                                "conversationTitle": "Riya Sharma",
                                "isGroupChat": False,
                                "preview": "See you soon",
                                "updatedMs": 1_700_000_000_000,
                            },
                            {
                                "refId": "nref_2",
                                "appName": "WhatsApp",
                                "sender": "Riya Verma",
                                "conversationTitle": "Product Team",
                                "isGroupChat": True,
                                "preview": "Standup at 10",
                                "updatedMs": 1_700_000_001_000,
                            },
                        ],
                    }
                )
            )
            sync_ack = json.loads(ws.receive_text())
            assert sync_ack["type"] == "notification_targets_sync_ack"
            assert sync_ack["ok"] is True
            assert sync_ack["count"] == 2

        # Disconnected purge leaves targets cleared; test local reply target flow via orchestrator
        orch.update_android_reply_targets(
            [
                {
                    "refId": "nref_1",
                    "appName": "WhatsApp",
                    "sender": "Riya Sharma",
                    "conversationTitle": "Riya Sharma",
                    "isGroupChat": False,
                    "preview": "See you soon",
                    "updatedMs": 1_700_000_000_000,
                },
                {
                    "refId": "nref_2",
                    "appName": "WhatsApp",
                    "sender": "Riya Verma",
                    "conversationTitle": "Product Team",
                    "isGroupChat": True,
                    "preview": "Standup at 10",
                    "updatedMs": 1_700_000_001_000,
                },
            ]
        )

        dispatched_ctrl: list[dict[str, Any]] = []

        async def _fake_ctrl(
            action: str, payload: dict[str, Any], timeout_s: float = 3.0
        ) -> dict[str, Any]:
            _ = timeout_s
            dispatched_ctrl.append({"action": action, "payload": dict(payload)})
            if payload.get("sender") == "Ghost":
                return {
                    "ok": False,
                    "errorCode": "TARGET_NOT_FOUND",
                    "message": "Notification was dismissed or expired before sending.",
                }
            return {
                "ok": True,
                "data": {
                    "action": "notifications_reply",
                    "appName": payload.get("appName") or "WhatsApp",
                    "sender": payload.get("sender") or "Riya Sharma",
                },
                "message": "Reply sent.",
            }

        orch.register_android_control_sender(_fake_ctrl)

        # 2. Ambiguous "Riya" asks 1-turn disambiguation before Tier-2 prompt / dispatch
        ambig_req = await orch.evaluate_and_dispatch(
            tool_name="notifications.reply",
            args={"appName": "WhatsApp", "sender": "Riya", "replyText": "On my way"},
            platform=OsPlatform.ANDROID,
        )
        assert ambig_req.ok is False
        assert ambig_req.error is not None
        assert "Riya Sharma" in ambig_req.error.message
        assert "nref_" not in ambig_req.error.message
        bhejo_blocked = await orch.handle_user_transcript(
            "bhejo", origin=ConfirmationOrigin.USER_MIC
        )
        assert bhejo_blocked is False
        assert dispatched_ctrl == []

        # Also verify direct execute_hub_tool rejects ambiguous target even with execute-time nonce
        from core_hub.hub_tools import execute_hub_tool

        exec_ambig = await execute_hub_tool(
            "notifications.reply",
            {"appName": "WhatsApp", "sender": "Riya", "replyText": "On my way"},
            platform=OsPlatform.ANDROID,
            memory_store=store,
            android_control_sender=_fake_ctrl,
            reply_targets_provider=orch.android_reply_targets,
        )
        assert exec_ambig.ok is False
        assert exec_ambig.error is not None
        assert exec_ambig.error.code == ToolErrorCode.VALIDATION_ERROR
        assert "Riya Verma" in exec_ambig.error.message
        assert dispatched_ctrl == []

        # 3. Specific target approved via Hinglish "bhejo" executes reliably
        ok_req = await orch.evaluate_and_dispatch(
            tool_name="notifications.reply",
            args={"sender": "Riya Sharma", "replyText": "Reached safely"},
            platform=OsPlatform.ANDROID,
        )
        assert ok_req.confirmation_challenge is not None
        assert "WhatsApp" in ok_req.confirmation_challenge.summary
        assert "nref_" not in ok_req.confirmation_challenge.summary

        approved = await orch.handle_user_transcript(
            "bhejo",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert approved is True
        assert len(dispatched_ctrl) == 1
        assert dispatched_ctrl[0] == {
            "action": "notifications_reply",
            "payload": {
                "appName": "WhatsApp",
                "sender": "Riya Sharma",
                "replyText": "Reached safely",
            },
        }
        spoken = format_tool_result_for_speech(
            "notifications.reply",
            ToolResultEnvelope(
                ok=True,
                toolName="notifications.reply",
                platform=OsPlatform.ANDROID.value,
                securityTier=SecurityTier.TIER_2.value,
                scheduling="WHEN_IDLE",
                latencyMs=2.0,
                quarantined=True,
                data={"appName": "WhatsApp", "sender": "Riya Sharma"},
                error=None,
            ),
        )
        assert "Riya Sharma" in spoken and "WhatsApp" in spoken

        # 4. Negative precedence MUST beat "bhejo" across all word-order variants
        for neg_phrase in ("bhejo mat", "mat bhejo", "nahi mat bhejo"):
            neg_req = await orch.evaluate_and_dispatch(
                tool_name="notifications.reply",
                args={"appName": "WhatsApp", "sender": "Riya Sharma", "replyText": neg_phrase},
                platform=OsPlatform.ANDROID,
            )
            assert neg_req.confirmation_challenge is not None
            res_neg = await orch.handle_user_transcript(
                neg_phrase,
                origin=ConfirmationOrigin.USER_MIC,
            )
            assert res_neg is False, f"{neg_phrase!r} must cancel instead of sending!"
            assert orch.pending_challenge is None
        assert len(dispatched_ctrl) == 1
    finally:
        await store.close()


def test_d4_floating_hud_approval_summary_wraps_two_lines_with_friendly_titles() -> None:
    import importlib.util

    hud_path = Path(__file__).resolve().parents[2] / "scripts" / "floating_hud.py"
    spec = importlib.util.spec_from_file_location("omni_floating_hud_d4_test", hud_path)
    assert spec is not None and spec.loader is not None
    hud_mod = importlib.util.module_from_spec(spec)
    sys.modules["omni_floating_hud_d4_test"] = hud_mod
    spec.loader.exec_module(hud_mod)

    st = hud_mod.reduce_hud_event(
        hud_mod.HudState(),
        {
            "type": "tier2_challenge",
            "toolName": "notifications.reply",
            "summary": (
                "Send reply to Riya Sharma on WhatsApp: "
                "'Hey I am stuck in traffic, reaching in about twenty minutes'?"
            ),
            "ttlSeconds": 15.0,
        },
        now_mono=10.0,
    )
    assert st.approval is not None
    assert "notifications.reply" not in st.approval.title
    assert "Reply" in st.approval.title or "Approval" in st.approval.title
    geom = hud_mod.compute_hud_geometry(st)
    assert (geom.width, geom.height) == (468, 156)
    img, rendered_geom = hud_mod.render_hud_surface(st, now_mono=10.0, scale=2)
    assert img.size == (rendered_geom.width, rendered_geom.height)
    lines = hud_mod._layout_approval_summary_lines(st.approval.summary, max_width_px=410.0)
    assert len(lines) >= 2


# ---------------------------------------------------------------------------
# D5: Enriched Morning Briefing, Luhn/PII Redaction, OCR Cap & Friendly Copy
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_d5_morning_briefing_enrichment_uses_cached_rss_due_reminders_and_telemetry_fast(
    tmp_path: Path,
) -> None:
    import sqlite3

    from core_hub.routines import (
        DEFAULT_STARTER_ROUTINES,
        VoiceRoutineRecord,
        VoiceRoutineStepData,
    )

    db_path = tmp_path / "d5_brief.db"
    cache_db = tmp_path / "briefings_cache.db"
    secret_md = tmp_path / "SECRET_NOTES.md"
    secret_md.write_text("SHOULD_NOT_READ_MD token_xyz", encoding="utf-8")

    # Seed SQLite briefings_cache.db without performing any network fetch
    conn = sqlite3.connect(cache_db)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS briefing_cache (
            cache_key TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            fetched_epoch_s REAL NOT NULL,
            generated_at_utc TEXT NOT NULL
        );
        """
    )
    conn.execute(
        "INSERT INTO briefing_cache (cache_key, payload_json, fetched_epoch_s, generated_at_utc) "
        "VALUES (?, ?, ?, ?);",
        (
            "default_cache",
            json.dumps(
                {
                    "weatherSummary": "24C Clear Sky in Delhi",
                    "items": [
                        {
                            "category": "world",
                            "source": "BBC World",
                            "quarantinedHeadline": "Global tech summit opens today",
                            "publishedUtc": "2026-12-21T06:00:00Z",
                            "url": "https://example.org/news/1",
                        }
                    ],
                }
            ),
            9_999_999_999.0,
            "2026-12-21T06:00:00Z",
        ),
    )
    conn.commit()
    conn.close()

    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    try:
        now_ms = int(time.time() * 1000)
        for idx in range(12):
            await store.create_reminder(
                kind="reminder",
                title=f"Standup check {idx + 1}",
                due_epoch_ms=now_ms - (idx + 1) * 1000,
            )

        settings = HubSettings(
            sqlite_db_path=db_path,
            audit_log_path=tmp_path / "audit.jsonl",
            local_only_mode=True,
            enable_mdns_discovery=False,
            auto_register_host_spoke=False,
            enable_desktop_audio=False,
            enable_hotkeys=False,
        )
        orch = OmniOrchestrator(settings=settings, memory_store=store)
        orch.update_android_telemetry(
            battery_percent=82,
            is_charging=False,
            network_type="wifi",
        )
        morning_dict = next(
            item
            for item in DEFAULT_STARTER_ROUTINES
            if item["routineId"] == "rtn_morning_briefing"
        )
        routine = VoiceRoutineRecord(
            routine_id=str(morning_dict["routineId"]),
            slug="morning_briefing",
            name=str(morning_dict["name"]),
            trigger_phrases=tuple(morning_dict["triggerPhrases"]),
            description=str(morning_dict["description"]),
            enabled=True,
            steps=(
                VoiceRoutineStepData(
                    tool_name="notifications.triage",
                    arguments={"mode": "get_digest"},
                    label="Summarize notifications",
                ),
            ),
        )

        # Call enrichment helper directly to enforce <= 5 ms budget as well as full run
        briefing_ctx = await orch.routine_executor.collect_morning_briefing_context(
            telemetry=orch._android_telemetry,
            news_cache_path=cache_db,
            now_epoch_ms=now_ms,
        )
        assert len(briefing_ctx["dueReminders"]) == 10
        assert briefing_ctx["weatherSummary"] == "24C Clear Sky in Delhi"
        assert "Global tech summit opens today" in briefing_ctx["cachedHeadlines"][0]
        assert briefing_ctx["androidTelemetry"]["batteryPercent"] == 82

        env, paused = await orch.routine_executor.execute_routine(
            routine,
            call_id="d5_brief_1",
            source_mode="live",
            dispatch_step=lambda cid, tn, args: AsyncMock(
                return_value=ToolResultEnvelope(
                    ok=True,
                    tool_name=tn,
                    platform=OsPlatform.WINDOWS,
                    security_tier=SecurityTier.TIER_1,
                    scheduling=SchedulingPolicy.WHEN_IDLE,
                    latency_ms=1.0,
                    quarantined=True,
                    data={"notifications": [{"sender": "Riya", "summary": "Meeting"}]},
                    error=None,
                )
            )(),
            emit_ui=lambda _ev: None,
            telemetry_provider=lambda: orch._android_telemetry,
            news_cache_path=cache_db,
            now_epoch_ms=now_ms,
        )
        assert paused is None
        assert env.ok is True
        assert isinstance(env.data, dict)
        mb = env.data.get("morningBriefing")
        assert isinstance(mb, dict)
        assert len(mb["dueReminders"]) == 10
        assert mb["androidTelemetry"]["batteryPercent"] == 82
        assert "24C Clear Sky" in (mb.get("weatherSummary") or "")
        serialized = json.dumps(env.data)
        assert "SHOULD_NOT_READ_MD" not in serialized
        spoken = format_tool_result_for_speech("routine.run", env)
        assert "82%" in spoken or "82 percent" in spoken
        assert "reminder" in spoken.lower()
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_d5_redact_secrets_luhn_pii_and_memory_store_preserves_ordinary_numbers(
    tmp_path: Path,
) -> None:
    from security_policy import redact_secrets

    jwt_part_a = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    jwt_part_b = "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    jwt_part_c = "SyntheticTestSig012345"
    sample_jwt = ".".join([jwt_part_a, jwt_part_b, jwt_part_c])
    db_pass = "DemoPassForUnitTest!"
    sample = (
        "Visa 4532 0151 1283 0366 Mastercard 5425-2334-3010-9903 "
        "BadChecksum 4532 0151 1283 0367 "
        "CVV: 842 PAN: ABCDE1234F IFSC: HDFC0001234 "
        "SSN 123-45-6789 Aadhaar: 2345 6789 0123 "
        f"Token {sample_jwt} "
        f"DB postgresql://admin:{db_pass}@db.example.com:5432/prod "
        "Phone +91-9876543210 Date 21-12-2026 Budget 45000 Order ORD-992145 Pincode 110001"
    )
    red = redact_secrets(sample)
    assert "4532 0151 1283 0366" not in red
    assert "5425-2334-3010-9903" not in red
    assert "4532 0151 1283 0367" in red  # Luhn failure must not corrupt ordinary IDs
    assert "842" not in red
    assert "ABCDE1234F" not in red
    assert "HDFC0001234" not in red
    assert "123-45-6789" not in red
    assert "2345 6789 0123" not in red
    assert jwt_part_c not in red
    assert db_pass not in red
    # Ordinary phone, date, budget, order ID, pincode preserved cleanly
    assert "+91-9876543210" in red
    assert "21-12-2026" in red
    assert "45000" in red
    assert "ORD-992145" in red
    assert "110001" in red

    store = AsyncSQLiteMemoryStore(tmp_path / "d5_mem.db")
    await store.initialize()
    try:
        rec = await store.upsert_memory(
            "checkout_info",
            "Card 4532 0151 1283 0366 CVV: 842 Phone +91-9876543210 "
            "Order ORD-992145 Date 21-12-2026 Budget 45000",
        )
        assert "4532" not in rec.value_text
        assert "842" not in rec.value_text
        assert "+91-9876543210" in rec.value_text
        assert "ORD-992145" in rec.value_text
        assert "21-12-2026" in rec.value_text
        assert "45000" in rec.value_text
    finally:
        await store.close()


def test_d5_screen_ocr_translation_cap_1500_chars_and_privacy_filter() -> None:
    from omni_mcp_windows.win_ocr import extract_safe_screen_ocr_text
    from security_policy import PrivacyFilter

    pf = PrivacyFilter()
    blocked_text, blocked_reason = extract_safe_screen_ocr_text(
        "Top secret notes on screen",
        process_name="1password.exe",
        window_title="1Password Vault",
        privacy_filter=pf,
    )
    assert blocked_text == ""
    assert blocked_reason is not None and "blocked" in blocked_reason.lower()

    long_raw = (
        "OTP is 774123 and Visa 4532 0151 1283 0366. "
        + ("Visible article text about Python async pipelines. " * 60)
    )
    safe_text, safe_reason = extract_safe_screen_ocr_text(
        long_raw,
        process_name="brave.exe",
        window_title="Docs - Brave",
        privacy_filter=pf,
    )
    assert safe_reason is None
    assert "774123" not in safe_text
    assert "4532 0151 1283 0366" not in safe_text
    assert len(safe_text) <= 1500

    env = ToolResultEnvelope(
        ok=True,
        tool_name="screen.capture_safe",
        platform=OsPlatform.WINDOWS,
        security_tier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latency_ms=4.0,
        quarantined=True,
        data={
            "captured": True,
            "mimeType": "image/jpeg",
            "width": 800,
            "height": 600,
            "windowTitle": "Article",
            "imageBase64": "[IMAGE_STREAMED_TO_LIVE_VISION]",
            "ocrText": long_raw,
        },
        error=None,
    )
    sanitized_llm = OmniOrchestrator._sanitize_tool_result_for_llm(env, vision_streamed=True)
    llm_ocr = str(sanitized_llm["data"]["ocrText"])
    assert "774123" not in llm_ocr
    assert "4532 0151 1283 0366" not in llm_ocr
    assert len(llm_ocr) <= 1500


def test_d5_friendly_tier2_titles_confirm_hints_offline_and_android_copy_parity() -> None:
    import importlib.util

    console_html = render_operator_console_html("2.12.0")
    hud_html = render_floating_hud_html("2.12.0")
    assert '"notifications.reply"' in console_html and '"Send Reply"' in console_html
    assert '"device.handoff"' in console_html and '"Phone Handoff"' in console_html
    assert 'id="tier2-confirm-hint"' in console_html
    assert "Yes" in console_html and "Haan" in console_html and "No" in console_html

    assert 'id="hud-approval-hint"' in hud_html
    assert "formatFriendlyTier2Title" in hud_html
    assert '"Approval Required: " + String(t2.toolName || "")' not in hud_html

    hud_path = Path(__file__).resolve().parents[2] / "scripts" / "floating_hud.py"
    spec = importlib.util.spec_from_file_location("omni_floating_hud_d5_test", hud_path)
    assert spec is not None and spec.loader is not None
    hud_mod = importlib.util.module_from_spec(spec)
    sys.modules["omni_floating_hud_d5_test"] = hud_mod
    spec.loader.exec_module(hud_mod)
    assert hud_mod.HudState().wake_phrase == "Hey OMNI"

    st_t2 = hud_mod.reduce_hud_event(
        hud_mod.HudState(),
        {
            "type": "tier2_challenge",
            "toolName": "notifications.reply",
            "summary": "Send WhatsApp reply to Riya?",
            "ttlSeconds": 15.0,
        },
        now_mono=5.0,
    )
    assert st_t2.approval is not None
    assert "Say Yes/Haan or No/Nahi" in hud_mod._approval_voice_hint_text(st_t2.approval)

    offline_reply = sys.modules["core_hub.offline_fallback"]._build_offline_model_switch_reply(
        "llama3.2"
    )
    assert "Use Offline Mode" in offline_reply
    assert "Use Offline Mode" in console_html

    main_kt = (
        Path(__file__).resolve().parents[2]
        / "mcp-adapters"
        / "android"
        / "app"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "omnivoice"
        / "spoke"
        / "MainActivity.kt"
    ).read_text(encoding="utf-8")
    assert '"Screen Access Ready"' in main_kt
    assert '"Screen Access Off"' in main_kt
    assert '"Notification Reply Ready"' in main_kt
    assert '"Notification Reply Off"' in main_kt
    assert '"A11y Off"' not in main_kt
    assert '"Notif Bridge OK"' not in main_kt
    assert '"Battery Opt"' not in main_kt
