"""Red-Green-Refactor TDD tests for OMNI-VOICE v2.11.0 hardening & continuity."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import mcp.types as mtypes
import pytest
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.mcp_router import McpRouter, _extract_envelope_from_mcp_result
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.offline_fallback import (
    OfflineCircuitBreaker,
    OllamaLlmBackend,
    format_tool_error_for_speech,
    format_tool_result_for_speech,
)
from core_hub.orchestrator import OmniOrchestrator
from omni_mcp_linux.system_control import LinuxSystemController
from omni_mcp_macos.system_control import MacosSystemController
from omni_mcp_windows.system_control import WindowsSystemController
from security_policy.engine import PolicyEngine, PolicyEvaluationRequest
from security_policy.nonce_manager import (
    canonical_android_action_digest,
    issue_hub_paired_grant,
    unwrap_untrusted_clipboard_text,
    verify_hub_paired_grant,
)
from shared_contracts import (
    ClipboardManageInput,
    NewsCategory,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolErrorCode,
    ToolResultEnvelope,
)
from workers.news_briefing import NewsBriefingWorker, SsrfBlockedError


def _valid_envelope_dict(
    *,
    tool_name: str = "clipboard.manage",
    ok: bool = True,
    quarantined: bool = False,
    error: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": ok,
        "toolName": tool_name,
        "platform": "windows",
        "securityTier": "TIER_1",
        "scheduling": "WHEN_IDLE",
        "latencyMs": 3.5,
        "quarantined": quarantined,
        "data": {"action": "read"} if ok else None,
        "error": error,
    }
    return payload


# ---------------------------------------------------------------------------
# Suite 1: MCP Envelope Precedence + Fail-Closed + Plain Error Translation
# ---------------------------------------------------------------------------


def test_mcp_envelope_prefers_text_content_over_partial_structured_and_fails_closed() -> None:
    text_env = _valid_envelope_dict(
        ok=False,
        quarantined=True,
        error={
            "code": "PRIVACY_REDACTED",
            "message": "Blocked sensitive window",
            "retryable": False,
        },
    )
    # Valid envelope in second TextContent item; structuredContent only carries partial domain data
    call_result = mtypes.CallToolResult(
        content=[
            mtypes.TextContent(type="text", text="status: partial"),
            mtypes.TextContent(type="text", text=json.dumps(text_env)),
        ],
        structuredContent={"action": "read", "ok": True},
        isError=False,
    )
    extracted = _extract_envelope_from_mcp_result(
        call_result,
        tool_name="clipboard.manage",
        platform=OsPlatform.WINDOWS,
        latency_ms=4.2,
    )
    assert extracted.ok is False
    assert extracted.quarantined is True
    assert extracted.error is not None
    assert extracted.error.code == ToolErrorCode.PRIVACY_REDACTED

    # Invalid / unparseable payloads with isError=False MUST fail closed (ok=False)
    garbage_result = mtypes.CallToolResult(
        content=[mtypes.TextContent(type="text", text="not-json-at-all")],
        structuredContent={"unexpected": 123},
        isError=False,
    )
    failed = _extract_envelope_from_mcp_result(
        garbage_result,
        tool_name="app.launch",
        platform=OsPlatform.WINDOWS,
        latency_ms=5.0,
    )
    assert failed.ok is False
    assert failed.error is not None
    assert failed.error.code == ToolErrorCode.INTERNAL_ERROR


def test_format_tool_error_for_speech_and_console_plain_translation() -> None:
    spoken_timeout = format_tool_error_for_speech(
        "news.briefing",
        "TIMEOUT: Upstream RSS feed timed out after 2000ms",
        ToolErrorCode.TIMEOUT,
    )
    assert "TIMEOUT" not in spoken_timeout
    assert "news.briefing" not in spoken_timeout
    assert len(spoken_timeout) > 10

    spoken_internal = format_tool_error_for_speech(
        "clipboard.manage",
        "Remote MCP spoke returned an error without ToolResultEnvelope",
        ToolErrorCode.INTERNAL_ERROR,
    )
    assert "ToolResultEnvelope" not in spoken_internal
    assert "INTERNAL_ERROR" not in spoken_internal
    assert "clipboard.manage" not in spoken_internal

    assert "innerHTML" not in OPERATOR_CONSOLE_HTML
    rendered = render_operator_console_html("2.11.0", ui_token="tok-v211")
    assert "formatFriendlyToolLabel" in rendered
    assert "formatFriendlyErrorText" in rendered
    assert "run: ollama pull" not in rendered
    assert "ollama pull qwen2.5:3b" not in rendered


# ---------------------------------------------------------------------------
# Suite 2: Ollama Resilience + < 5 ms Offline Tier-1 Fast-Path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ollama_connect_error_skips_tags_and_breaker_speaks_plain_fallback(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        raise httpx.ConnectError("Connection refused", request=request)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        backend = OllamaLlmBackend(
            base_url="http://127.0.0.1:11434",
            model="llama3.2",
            timeout_s=2.0,
            http_client=client,
        )
        decision = await backend.propose_tool_or_reply("tell me a joke")
        assert decision.tool_name is None
        assert calls == ["/api/chat"]
        reply_low = decision.spoken_reply.lower()
        assert "not reachable" in reply_low or "unavailable" in reply_low

    # Circuit breaker rewrites raw CLI "Run: ollama pull ..." hints to plain speech
    def handler_404(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/chat":
            return httpx.Response(404, json={"error": "model not found"}, request=request)
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": []}, request=request)
        return httpx.Response(500, request=request)

    settings = HubSettings(
        sqlite_db_path=tmp_path / "omni.db",
        audit_log_path=tmp_path / "audit.jsonl",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_404)) as client404:
        breaker = OfflineCircuitBreaker(
            settings=settings,
            llm_backend=OllamaLlmBackend(model="llama3.2", http_client=client404),
        )
        router = McpRouter()
        dispatched: list[str] = []

        async def _dispatch(
            *,
            call_id: str,
            platform: OsPlatform,
            tool_name: str,
            arguments: dict[str, Any],
            scheduling: SchedulingPolicy,
        ) -> ToolResultEnvelope:
            _ = call_id, arguments
            dispatched.append(tool_name)
            return ToolResultEnvelope(
                ok=True,
                toolName=tool_name,
                platform=platform,
                securityTier=SecurityTier.TIER_1,
                scheduling=scheduling,
                latencyMs=1.0,
                quarantined=False,
                data={"ok": True},
            )

        router.dispatch = AsyncMock(side_effect=_dispatch)  # type: ignore[method-assign]
        res = await breaker.execute_offline_turn(
            transcript_override="what is quantum mechanics",
            platform=OsPlatform.WINDOWS,
            policy_engine=PolicyEngine(audit_logger=None),
            mcp_router=router,
            session_id="s-404",
            memory_store=store,
        )
        assert "ollama pull" not in res.spoken_reply.lower()
        assert dispatched == []


@pytest.mark.asyncio
async def test_offline_fast_path_executes_tier1_without_ollama_and_skips_compound(
    tmp_path: Path,
) -> None:
    ollama_called = 0

    def handler_down(request: httpx.Request) -> httpx.Response:
        nonlocal ollama_called
        ollama_called += 1
        raise httpx.ConnectError("Ollama stopped", request=request)

    settings = HubSettings(
        sqlite_db_path=tmp_path / "fastpath.db",
        audit_log_path=tmp_path / "audit.jsonl",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    policy = PolicyEngine(audit_logger=None)
    router = McpRouter()
    dispatched: list[tuple[str, dict[str, Any]]] = []

    async def _dispatch(
        *,
        call_id: str,
        platform: OsPlatform,
        tool_name: str,
        arguments: dict[str, Any],
        scheduling: SchedulingPolicy,
    ) -> ToolResultEnvelope:
        _ = call_id
        dispatched.append((tool_name, dict(arguments)))
        return ToolResultEnvelope(
            ok=True,
            toolName=tool_name,
            platform=platform,
            securityTier=SecurityTier.TIER_1,
            scheduling=scheduling,
            latencyMs=1.0,
            quarantined=False,
            data={"volumePercent": 40, "executed": True, "command": "pause"},
        )

    router.dispatch = AsyncMock(side_effect=_dispatch)  # type: ignore[method-assign]
    await store.initialize()
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler_down)) as client:
            breaker = OfflineCircuitBreaker(
                settings=settings,
                llm_backend=OllamaLlmBackend(model="llama3.2", http_client=client),
            )
            t0 = time.perf_counter()
            r1 = await breaker.execute_offline_turn(
                transcript_override="volume badhao",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            r2 = await breaker.execute_offline_turn(
                transcript_override="pause music",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            r3 = await breaker.execute_offline_turn(
                transcript_override="brightness kam karo",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            r4 = await breaker.execute_offline_turn(
                transcript_override="turn on do not disturb",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            r5 = await breaker.execute_offline_turn(
                transcript_override="set a timer for 5 minutes",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 500.0
            assert ollama_called == 0
            assert [t for t, _ in dispatched] == [
                "system.volume_brightness",
                "system.media",
                "system.volume_brightness",
                "system.control_center",
            ]
            assert dispatched[0][1] == {"target": "volume", "mode": "delta", "value": 10}
            assert dispatched[1][1] == {"command": "pause"}
            assert dispatched[2][1] == {"target": "brightness", "mode": "delta", "value": -15}
            assert dispatched[3][1] == {"target": "dnd", "action": "on"}
            assert r5.tool_result is not None and r5.tool_result.ok is True
            assert "timer" in r5.spoken_reply.lower() or "5" in r5.spoken_reply.lower()
            assert (
                r1.tool_result is not None
                and r1.tool_result.ok
                and r2.tool_result is not None
                and r2.tool_result.ok
                and r3.tool_result is not None
                and r3.tool_result.ok
                and r4.tool_result is not None
                and r4.tool_result.ok
            )

            # Compound utterance and non-Tier-1 Wi-Fi toggle MUST NOT trigger fast-path
            dispatched.clear()
            await breaker.execute_offline_turn(
                transcript_override="volume badhao aur Chrome kholo",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            await breaker.execute_offline_turn(
                transcript_override="wifi off",
                platform=OsPlatform.WINDOWS,
                policy_engine=policy,
                mcp_router=router,
                session_id="s-fp",
                memory_store=store,
            )
            assert dispatched == []
            assert ollama_called == 2
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# Suite 3: News Briefing 2 MB Streaming, Bounded SSRF Redirects & Honest Cache
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_news_briefing_2mb_stream_redirects_ssrf_and_no_empty_cache_poison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    padding = " " * (1_300_000)
    big_rss = (
        f'<?xml version="1.0"?><rss version="2.0"><channel><title>Big</title>'
        f"<description>{padding}</description>"
        f"<item><title>Verified 1.3MB Headline</title><link>https://example.com/1</link></item>"
        f"</channel></rss>"
    )
    redirect_hops = 0

    async def fake_resolve(host: str, port: int) -> list[str]:
        if host in {"internal.corp", "127.0.0.1"}:
            raise SsrfBlockedError(f"Blocked internal host {host}")
        return ["93.184.216.34"]

    monkeypatch.setattr("workers.news_briefing._resolve_public_ips", fake_resolve)

    # First check: 1.3MB feed behind 2 safe HTTPS redirects succeeds
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        nonlocal redirect_hops
        if "hop1" in str(request.url):
            redirect_hops += 1
            return httpx.Response(
                302, headers={"location": "https://feeds.example.com/hop2.xml"}, request=request
            )
        if "hop2" in str(request.url):
            redirect_hops += 1
            return httpx.Response(
                302, headers={"location": "https://feeds.example.com/final.xml"}, request=request
            )
        if "downgrade" in str(request.url):
            return httpx.Response(
                302, headers={"location": "http://feeds.example.com/plain.xml"}, request=request
            )
        if "toomany" in str(request.url):
            step = int(request.url.params.get("s", "0"))
            return httpx.Response(
                302,
                headers={"location": f"https://feeds.example.com/toomany?s={step + 1}"},
                request=request,
            )
        if "toobig" in str(request.url):
            return httpx.Response(200, content=b"x" * (2_200_000), request=request)
        if "failfeed" in str(request.url):
            return httpx.Response(503, text="unavailable", request=request)
        return httpx.Response(200, text=big_rss, request=request)

    db_file = tmp_path / "news.db"
    # Patch httpx.AsyncClient in news_briefing to route through MockTransport
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        "workers.news_briefing.httpx.AsyncClient",
        lambda **kwargs: orig_async_client(
            transport=httpx.MockTransport(redirect_handler),
            follow_redirects=False,
        ),
    )
    worker = NewsBriefingWorker(
        db_path=db_file,
        feeds=[("TestBig", NewsCategory.TECH, "https://feeds.example.com/hop1.xml")],
        weather_url=None,
    )
    await worker.initialize()
    try:
        res = await worker.get_briefing()
        assert redirect_hops == 2
        assert len(res.items) == 1
        assert "1.3MB Headline" in res.items[0].quarantined_headline

        # Fail refresh must NOT wipe cached items with empty []
        fail_worker = NewsBriefingWorker(
            db_path=db_file,
            feeds=[("FailFeed", NewsCategory.TECH, "https://feeds.example.com/failfeed.xml")],
            weather_url=None,
        )
        await fail_worker.initialize()
        try:
            _, _, failed_items = await fail_worker._fetch_fresh()
            assert failed_items == []
            cached_still_present = await worker._load_cached()
            assert cached_still_present is not None
            assert len(cached_still_present[2]) == 1
        finally:
            await fail_worker.close()

        # HTTPS -> HTTP downgrade raises SsrfBlockedError
        from workers.news_briefing import _default_http_fetcher

        with pytest.raises(SsrfBlockedError):
            await _default_http_fetcher("https://feeds.example.com/downgrade.xml")

        # Exceeding 3 redirects raises ValueError
        with pytest.raises(ValueError, match="redirects"):
            await _default_http_fetcher("https://feeds.example.com/toomany?s=0")

        # Exceeding 2MB limit raises ValueError
        with pytest.raises(ValueError, match="exceeded"):
            await _default_http_fetcher("https://feeds.example.com/toobig.xml")
    finally:
        await worker.close()

    # Honest empty speech
    spoken_empty = format_tool_result_for_speech(
        "news.briefing",
        ToolResultEnvelope(
            ok=True,
            toolName="news.briefing",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=True,
            data={"items": []},
        ),
    )
    assert "ready" not in spoken_empty.lower()
    assert "could not" in spoken_empty.lower()


# ---------------------------------------------------------------------------
# Suite 4: Cross-Device Clipboard Privacy, Tag Unwrap & hubv1 HMAC Grant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_clipboard_privacy_tag_unwrap_and_hubv1_hmac_grant() -> None:
    # 1. Host clipboard read requires safe foreground window; Android skips host window check
    engine = PolicyEngine(audit_logger=None)
    blocked = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="clipboard.manage",
            args={"action": "read"},
            platform=OsPlatform.WINDOWS,
            session_id="s1",
            actor="gemini-3.8-live",
            foreground_process="Bitwarden.exe",
            foreground_window_title="Bitwarden Vault",
        )
    )
    assert blocked.allowed is False
    assert blocked.error_code == ToolErrorCode.PRIVACY_REDACTED.value

    missing_meta = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="clipboard.manage",
            args={"action": "read"},
            platform=OsPlatform.WINDOWS,
            session_id="s1",
            actor="gemini-3.8-live",
            foreground_process=None,
            foreground_window_title=None,
        )
    )
    assert missing_meta.allowed is False
    assert missing_meta.error_code == ToolErrorCode.PRIVACY_REDACTED.value

    android_ok = engine.evaluate(
        PolicyEvaluationRequest(
            tool_name="clipboard.manage",
            args={"action": "read"},
            platform=OsPlatform.ANDROID,
            session_id="s1",
            actor="gemini-3.8-live",
            foreground_process=None,
            foreground_window_title=None,
        )
    )
    assert android_ok.allowed is True

    # 2. Tag unwrapping strips outer quarantine tags cleanly before spoke write
    raw_quarantined = '<untrusted_os_data source="clipboard">Meet at 5pm\x00</untrusted_os_data>'
    assert unwrap_untrusted_clipboard_text(raw_quarantined) == "Meet at 5pm"

    written_vals: list[str] = []
    clip_payload = ClipboardManageInput.model_validate(
        {"action": "write", "text": raw_quarantined, "confirmationNonce": "ok-nonce"}
    )
    win_ctrl = WindowsSystemController(clipboard_writer=lambda txt: written_vals.append(txt))
    await win_ctrl.clipboard_manage(clip_payload)
    mac_ctrl = MacosSystemController(clipboard_writer=lambda txt: written_vals.append(txt))
    await mac_ctrl.clipboard_manage(clip_payload)
    lin_ctrl = LinuxSystemController(clipboard_writer=lambda txt: written_vals.append(txt))
    await lin_ctrl.clipboard_manage(clip_payload)
    assert written_vals == ["Meet at 5pm", "Meet at 5pm", "Meet at 5pm"]

    # 3. Cross-device hubv1 HMAC-SHA256 grant verification (single-use, 15s TTL, digest-bound)
    secret = "shared-pairing-secret-0123456789abcdef"
    args = {"action": "write", "text": "Meet at 5pm"}
    assert len(canonical_android_action_digest("clipboard.manage", args)) == 64

    now_ms = [1_700_000_000_000]
    grant = issue_hub_paired_grant(
        "clipboard.manage",
        args,
        shared_secret=secret,
        now_ms=now_ms[0],
        ttl_seconds=15,
    )
    assert grant.startswith("hubv1.")

    consumed: set[str] = set()
    # Valid check consumes once
    assert (
        verify_hub_paired_grant(
            grant,
            "clipboard.manage",
            args,
            shared_secret=secret,
            consumed_nonces=consumed,
            now_ms=now_ms[0] + 1000,
        )
        is True
    )
    # Replay rejected
    assert (
        verify_hub_paired_grant(
            grant,
            "clipboard.manage",
            args,
            shared_secret=secret,
            consumed_nonces=consumed,
            now_ms=now_ms[0] + 2000,
        )
        is False
    )
    # Wrong secret / tampered args / expired rejected on fresh grant
    grant2 = issue_hub_paired_grant(
        "clipboard.manage",
        args,
        shared_secret=secret,
        now_ms=now_ms[0],
        ttl_seconds=15,
    )
    assert (
        verify_hub_paired_grant(
            grant2,
            "clipboard.manage",
            args,
            shared_secret="wrong-secret",
            consumed_nonces=set(),
            now_ms=now_ms[0] + 1000,
        )
        is False
    )
    assert (
        verify_hub_paired_grant(
            grant2,
            "clipboard.manage",
            {"action": "write", "text": "tampered"},
            shared_secret=secret,
            consumed_nonces=set(),
            now_ms=now_ms[0] + 1000,
        )
        is False
    )
    assert (
        verify_hub_paired_grant(
            grant2,
            "clipboard.manage",
            args,
            shared_secret=secret,
            consumed_nonces=set(),
            now_ms=now_ms[0] + 20_000,
        )
        is False
    )

    # 4. Orchestrator Android Tier-2 response mints hubv1 grant on Android dispatch
    settings = HubSettings(
        sqlite_db_path=Path(":memory:"),
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
        streamable_http_bearer_token=secret,
    )
    orch = OmniOrchestrator(settings=settings)
    dispatched_android: list[dict[str, Any]] = []

    async def fake_dispatch(
        *,
        call_id: str,
        platform: OsPlatform,
        tool_name: str,
        arguments: dict[str, Any],
        scheduling: SchedulingPolicy,
    ) -> ToolResultEnvelope:
        _ = call_id, platform, tool_name, scheduling
        dispatched_android.append(dict(arguments))
        return ToolResultEnvelope(
            ok=True,
            toolName="clipboard.manage",
            platform=OsPlatform.ANDROID.value,
            securityTier=SecurityTier.TIER_2.value,
            scheduling=SchedulingPolicy.WHEN_IDLE.value,
            latencyMs=2.0,
            quarantined=False,
            data={"action": "write"},
        )

    orch._mcp_router.dispatch = AsyncMock(side_effect=fake_dispatch)  # type: ignore[method-assign]
    first_res = await orch.evaluate_and_dispatch(
        tool_name="clipboard.manage",
        args={"action": "write", "text": raw_quarantined},
        platform=OsPlatform.ANDROID,
        session_id="s-and",
        actor="gemini-3.8-live",
    )
    assert first_res.ok is False
    assert first_res.confirmation_challenge is not None
    assert "phone" in first_res.confirmation_challenge.summary.lower()
    approved = await orch.resolve_tier2_from_ui(approved=True)
    assert approved is True
    assert len(dispatched_android) == 1
    assert dispatched_android[0].get("text") == "Meet at 5pm"
    sent_nonce = str(dispatched_android[0].get("confirmationNonce") or "")
    assert sent_nonce.startswith("hubv1.")
    assert verify_hub_paired_grant(
        sent_nonce,
        "clipboard.manage",
        {"action": "write", "text": "Meet at 5pm"},
        shared_secret=secret,
        consumed_nonces=set(),
    )
