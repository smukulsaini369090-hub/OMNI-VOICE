"""Pass 1 regression tests for A3 SSE lifecycle & A4 offline/Tier-2 FIFO queues."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from audio_pipeline import BargeInFsm, RingBufferPCM
from core_hub.app import _McpSessionState, _McpSessionStore, create_app
from core_hub.config import HubSettings
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import (
    LocalInProcessTransport,
    McpRouter,
    ReverseMcpSessionTransport,
)
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.offline_fallback import (
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    OfflineTurnResult,
    format_tool_result_for_speech,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.routines import validate_routine_steps
from core_hub.session_manager import SessionResilienceManager
from security_policy import HashChainedAuditLogger, PolicyEngine
from shared_contracts import (
    MCP_PROTOCOL_VERSION,
    ConfirmationOrigin,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolErrorCode,
    ToolResultEnvelope,
)


def _mcp_headers(token: str, session_id: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    }
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
    return headers


@contextlib.asynccontextmanager
async def _ephemeral_http_hub(app: Any) -> AsyncIterator[str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()

    server = uvicorn.Server(
        uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="warning")
    )
    serve_task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            if serve_task.done():
                serve_task.result()
            await asyncio.sleep(0.01)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        with contextlib.suppress(BaseException):
            await asyncio.wait_for(serve_task, timeout=3.0)


def _build_hub(tmp_path: Path, *, ttl_s: int = 300) -> tuple[HubSettings, OmniOrchestrator]:
    settings = HubSettings(
        sqlite_db_path=tmp_path / "pass1_mesh.db",
        audit_log_path=tmp_path / "pass1_mesh_actions.jsonl",
        streamable_http_bearer_token="test-pass1-mesh-token-2026",
        local_only_mode=True,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
        ephemeral_token_ttl_seconds=ttl_s,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    policy = PolicyEngine(audit_logger=HashChainedAuditLogger(settings.audit_log_path))
    router = McpRouter(max_idempotent_retries=0)
    win = LocalInProcessTransport(platform=OsPlatform.WINDOWS)

    async def _noop_cc(args: dict[str, Any]) -> ToolResultEnvelope:
        return ToolResultEnvelope(
            ok=True,
            toolName="system.control_center",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=False,
            data={"target": args.get("target"), "state": "on"},
        )

    win.register_tool("system.control_center", _noop_cc)
    router.register_spoke(OsPlatform.WINDOWS, win)
    rb = RingBufferPCM()
    fsm = BargeInFsm(ring_buffer=rb)
    mgr = SessionResilienceManager(settings, memory_store=store)

    @contextlib.asynccontextmanager
    async def _never_connector(model: str, cfg: Any) -> Any:
        raise RuntimeError("offline")
        yield  # pragma: no cover

    live_client = LiveSessionClient(
        settings, session_manager=mgr, connector_factory=_never_connector
    )
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        session_manager=mgr,
        live_client=live_client,
        mcp_router=router,
        policy_engine=policy,
        ring_buffer=rb,
        fsm=fsm,
    )
    return settings, orch


# ---------------------------------------------------------------------------
# A3: SSE Liveness, Backpressure, Single Writer & Cancelled Outbound Filtering
# ---------------------------------------------------------------------------


async def test_a3_outbound_queue_bounded_64_and_queue_full_cleanup() -> None:
    state = _McpSessionState(session_id="mcp_q", created_at=0.0, last_seen=0.0)
    assert state.outbound_queue.maxsize == 64

    small_q: asyncio.Queue[str] = asyncio.Queue(maxsize=2)
    small_q.put_nowait('{"jsonrpc":"2.0","id":"pre_1","method":"ping","params":{}}')
    small_q.put_nowait('{"jsonrpc":"2.0","id":"pre_2","method":"ping","params":{}}')
    pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
    sse_ready = asyncio.Event()
    sse_ready.set()
    closed = asyncio.Event()

    transport = ReverseMcpSessionTransport(
        platform=OsPlatform.ANDROID,
        session_id="mcp_q",
        outbound_queue=small_q,
        pending_outbound=pending,
        sse_ready_event=sse_ready,
        closed_event=closed,
        handshake_grace_seconds=0.05,
    )

    with pytest.raises(ConnectionError, match="full"):
        await asyncio.wait_for(transport._send_reverse_rpc("tools/list", {}), timeout=0.5)
    assert pending == {}

    env = await asyncio.wait_for(
        transport.call_tool("system.control_center", {"target": "flashlight", "action": "on"}),
        timeout=0.5,
    )
    assert env.ok is False
    assert env.error is not None
    assert env.error.code == ToolErrorCode.TARGET_NOT_FOUND
    assert "full" in env.error.message.lower()
    assert pending == {}


async def test_a3_session_store_never_prunes_while_active_sse_streams_positive() -> None:
    closed_ids: list[str] = []
    store = _McpSessionStore(
        ttl_seconds=10.0,
        on_session_closed=lambda s: closed_ids.append(s.session_id),
    )
    sess = store.mint(spoke_platform=OsPlatform.ANDROID)
    sess.active_sse_streams = 1
    sess.last_seen = time.monotonic() - 500.0

    # Active SSE stream keeps session alive even when last_seen is past TTL
    assert store.active_count == 1
    assert store.get(sess.session_id) is sess
    assert closed_ids == []

    # Once active_sse_streams drops to 0 and TTL has elapsed, prune evicts cleanly
    sess.last_seen = time.monotonic() - 500.0
    sess.active_sse_streams = 0
    assert store.active_count == 0
    assert store.get(sess.session_id) is None
    assert sess.closed_event.is_set()
    assert closed_ids == [sess.session_id]


async def test_a3_sse_keepalive_and_payload_refresh_last_seen(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_sessions: list[_McpSessionState] = []
    orig_mint = _McpSessionStore.mint

    def _spy_mint(self: _McpSessionStore, **kwargs: Any) -> _McpSessionState:
        sess = orig_mint(self, **kwargs)
        captured_sessions.append(sess)
        return sess

    monkeypatch.setattr(_McpSessionStore, "mint", _spy_mint)

    orig_wait = asyncio.wait

    async def _fast_keepalive_wait(fs: Any, *args: Any, **kwargs: Any) -> Any:
        fs_list = list(fs)
        if kwargs.get("timeout") == 15.0 and len(fs_list) >= 3:
            kwargs["timeout"] = 0.03
        return await orig_wait(fs_list, *args, **kwargs)

    monkeypatch.setattr("core_hub.app.asyncio.wait", _fast_keepalive_wait)

    settings, orchestrator = _build_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    async with (
        _ephemeral_http_hub(app) as base_url,
        httpx2.AsyncClient(base_url=base_url) as client,
    ):
        init_resp = await client.post(
            "/mcp",
            headers=_mcp_headers(token),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "clientInfo": {"name": "omni-voice-android-spoke", "version": "1.0.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        session_id = init_resp.headers["Mcp-Session-Id"]
        sess = captured_sessions[-1]

        keepalive_seen = asyncio.Event()
        msg_seen = asyncio.Event()

        async def _sse_reader() -> None:
            async with client.stream(
                "GET",
                "/mcp",
                headers=_mcp_headers(token, session_id=session_id),
            ) as resp:
                assert resp.status_code == 200
                data_buf: list[str] = []
                async for line in resp.aiter_lines():
                    if line.startswith(": keepalive"):
                        keepalive_seen.set()
                    elif line.startswith("data:"):
                        data_buf.append(line.removeprefix("data:").strip())
                    elif not line and data_buf:
                        req_obj = json.loads("\n".join(data_buf).strip())
                        data_buf.clear()
                        env_dict = ToolResultEnvelope(
                            ok=True,
                            toolName="system.control_center",
                            platform=OsPlatform.ANDROID,
                            securityTier=SecurityTier.TIER_1,
                            scheduling=SchedulingPolicy.WHEN_IDLE,
                            latencyMs=2.0,
                            quarantined=False,
                            data={"target": "flashlight", "state": "on"},
                        ).model_dump(by_alias=True, mode="json")
                        await client.post(
                            "/mcp",
                            headers=_mcp_headers(token, session_id=session_id),
                            json={
                                "jsonrpc": "2.0",
                                "id": req_obj["id"],
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(env_dict)}],
                                    "structuredContent": env_dict,
                                    "isError": False,
                                },
                            },
                        )
                        msg_seen.set()
                        break

        reader = asyncio.create_task(_sse_reader())
        try:
            for _ in range(40):
                if sess.active_sse_streams == 1:
                    break
                await asyncio.sleep(0.01)
            assert sess.active_sse_streams == 1

            stale_ts = time.monotonic() - 1000.0
            sess.last_seen = stale_ts
            await asyncio.wait_for(keepalive_seen.wait(), timeout=1.5)
            assert sess.last_seen > stale_ts

            stale_ts2 = time.monotonic() - 1000.0
            sess.last_seen = stale_ts2
            env = await orchestrator.mcp_router.dispatch(
                call_id="keepalive_dispatch_1",
                platform=OsPlatform.ANDROID,
                tool_name="system.control_center",
                arguments={"target": "flashlight", "action": "on"},
            )
            assert env.ok is True
            await asyncio.wait_for(msg_seen.wait(), timeout=1.5)
            assert sess.last_seen > stale_ts2
            await asyncio.wait_for(reader, timeout=2.0)
        finally:
            if not reader.done():
                reader.cancel()
                with contextlib.suppress(BaseException):
                    await reader


async def test_a3_single_sse_writer_supersedes_older_stream_cleanly(tmp_path: Path) -> None:
    settings, orchestrator = _build_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    async with (
        _ephemeral_http_hub(app) as base_url,
        httpx2.AsyncClient(base_url=base_url) as client,
    ):
        init_resp = await client.post(
            "/mcp",
            headers=_mcp_headers(token),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "clientInfo": {"name": "omni-voice-android-spoke", "version": "1.0.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        session_id = init_resp.headers["Mcp-Session-Id"]

        stream1_connected = asyncio.Event()
        stream1_finished = asyncio.Event()
        stream1_messages: list[dict[str, Any]] = []

        async def _worker_1() -> None:
            async with client.stream(
                "GET",
                "/mcp",
                headers=_mcp_headers(token, session_id=session_id),
            ) as resp:
                assert resp.status_code == 200
                data_buf: list[str] = []
                async for line in resp.aiter_lines():
                    if line.startswith(": connected"):
                        stream1_connected.set()
                    elif line.startswith("data:"):
                        data_buf.append(line.removeprefix("data:").strip())
                    elif not line and data_buf:
                        stream1_messages.append(json.loads("\n".join(data_buf).strip()))
                        data_buf.clear()
            stream1_finished.set()

        t1 = asyncio.create_task(_worker_1())
        t2: asyncio.Task[None] | None = None
        try:
            await asyncio.wait_for(stream1_connected.wait(), timeout=2.0)
            for _ in range(30):
                if OsPlatform.ANDROID in orchestrator.mcp_router.registered_platforms():
                    break
                await asyncio.sleep(0.01)
            assert OsPlatform.ANDROID in orchestrator.mcp_router.registered_platforms()

            stream2_connected = asyncio.Event()
            stream2_messages: list[dict[str, Any]] = []
            stop_stream2 = asyncio.Event()

            async def _worker_2() -> None:
                async with client.stream(
                    "GET",
                    "/mcp",
                    headers=_mcp_headers(token, session_id=session_id),
                ) as resp:
                    assert resp.status_code == 200
                    data_buf: list[str] = []
                    async for line in resp.aiter_lines():
                        if stop_stream2.is_set():
                            break
                        if line.startswith(": connected"):
                            stream2_connected.set()
                        elif line.startswith("data:"):
                            data_buf.append(line.removeprefix("data:").strip())
                        elif not line and data_buf:
                            req_obj = json.loads("\n".join(data_buf).strip())
                            data_buf.clear()
                            stream2_messages.append(req_obj)
                            env_dict = ToolResultEnvelope(
                                ok=True,
                                toolName="system.control_center",
                                platform=OsPlatform.ANDROID,
                                securityTier=SecurityTier.TIER_1,
                                scheduling=SchedulingPolicy.WHEN_IDLE,
                                latencyMs=1.5,
                                quarantined=False,
                                data={"target": "flashlight", "state": "on"},
                            ).model_dump(by_alias=True, mode="json")
                            reply_resp = await client.post(
                                "/mcp",
                                headers=_mcp_headers(token, session_id=session_id),
                                json={
                                    "jsonrpc": "2.0",
                                    "id": req_obj["id"],
                                    "result": {
                                        "content": [
                                            {"type": "text", "text": json.dumps(env_dict)}
                                        ],
                                        "structuredContent": env_dict,
                                        "isError": False,
                                    },
                                },
                            )
                            assert reply_resp.status_code == 202
                            break

            t2 = asyncio.create_task(_worker_2())
            await asyncio.wait_for(stream2_connected.wait(), timeout=2.0)
            # Older stream 1 must terminate cleanly and promptly
            await asyncio.wait_for(stream1_finished.wait(), timeout=2.0)
            await asyncio.wait_for(t1, timeout=1.0)

            # Older stream's exit must NOT unregister the spoke
            assert OsPlatform.ANDROID in orchestrator.mcp_router.registered_platforms()

            env = await orchestrator.mcp_router.dispatch(
                call_id="single_writer_call_1",
                platform=OsPlatform.ANDROID,
                tool_name="system.control_center",
                arguments={"target": "flashlight", "action": "on"},
            )
            assert env.ok is True
            assert stream1_messages == []
            assert len(stream2_messages) == 1

            stop_stream2.set()
            await asyncio.wait_for(t2, timeout=2.0)
            for _ in range(40):
                if OsPlatform.ANDROID not in orchestrator.mcp_router.registered_platforms():
                    break
                await asyncio.sleep(0.01)
            assert OsPlatform.ANDROID not in orchestrator.mcp_router.registered_platforms()
        finally:
            for task in (t1, t2):
                if task is not None and not task.done():
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task


async def test_a3_sse_drops_cancelled_outbound_requests_before_writing_wire(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_sessions: list[_McpSessionState] = []
    orig_mint = _McpSessionStore.mint

    def _spy_mint(self: _McpSessionStore, **kwargs: Any) -> _McpSessionState:
        sess = orig_mint(self, **kwargs)
        captured_sessions.append(sess)
        return sess

    monkeypatch.setattr(_McpSessionStore, "mint", _spy_mint)

    settings, orchestrator = _build_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    async with (
        _ephemeral_http_hub(app) as base_url,
        httpx2.AsyncClient(base_url=base_url) as client,
    ):
        init_resp = await client.post(
            "/mcp",
            headers=_mcp_headers(token),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "clientInfo": {"name": "omni-voice-android-spoke", "version": "1.0.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        session_id = init_resp.headers["Mcp-Session-Id"]
        sess = captured_sessions[-1]

        sse_connected = asyncio.Event()
        wire_req_ids: list[str] = []

        async def _sse_reader() -> None:
            async with client.stream(
                "GET",
                "/mcp",
                headers=_mcp_headers(token, session_id=session_id),
            ) as resp:
                assert resp.status_code == 200
                data_buf: list[str] = []
                async for line in resp.aiter_lines():
                    if line.startswith(": connected"):
                        sse_connected.set()
                    elif line.startswith("data:"):
                        data_buf.append(line.removeprefix("data:").strip())
                    elif not line and data_buf:
                        req_obj = json.loads("\n".join(data_buf).strip())
                        data_buf.clear()
                        wire_req_ids.append(str(req_obj["id"]))
                        env_dict = ToolResultEnvelope(
                            ok=True,
                            toolName="system.control_center",
                            platform=OsPlatform.ANDROID,
                            securityTier=SecurityTier.TIER_1,
                            scheduling=SchedulingPolicy.WHEN_IDLE,
                            latencyMs=1.0,
                            quarantined=False,
                            data={"target": "flashlight", "state": "on"},
                        ).model_dump(by_alias=True, mode="json")
                        await client.post(
                            "/mcp",
                            headers=_mcp_headers(token, session_id=session_id),
                            json={
                                "jsonrpc": "2.0",
                                "id": req_obj["id"],
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(env_dict)}],
                                    "structuredContent": env_dict,
                                    "isError": False,
                                },
                            },
                        )
                        break

        reader = asyncio.create_task(_sse_reader())
        try:
            await asyncio.wait_for(sse_connected.wait(), timeout=2.0)
            for _ in range(30):
                if sess.reverse_transport is not None and sess.active_sse_streams == 1:
                    break
                await asyncio.sleep(0.01)
            transport = sess.reverse_transport
            assert transport is not None

            # Queue a request and cancel it BEFORE the SSE reader processes it:
            # simulate queued request whose task is cancelled immediately on the same turn
            cancelled_task = asyncio.create_task(
                transport.call_tool(
                    "system.control_center", {"target": "dnd", "action": "on"}
                )
            )
            # Yield once so _send_reverse_rpc queues into outbound_queue and awaits fut
            await asyncio.sleep(0)
            cancelled_req_ids = list(sess.pending_outbound.keys())
            assert len(cancelled_req_ids) == 1
            cancelled_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cancelled_task
            assert sess.pending_outbound == {}

            # Now queue a valid live RPC; ONLY the live RPC must reach the wire
            live_env = await asyncio.wait_for(
                orchestrator.mcp_router.dispatch(
                    call_id="live_after_cancel",
                    platform=OsPlatform.ANDROID,
                    tool_name="system.control_center",
                    arguments={"target": "flashlight", "action": "on"},
                ),
                timeout=2.0,
            )
            assert live_env.ok is True
            await asyncio.wait_for(reader, timeout=2.0)
            assert len(wire_req_ids) == 1
            assert wire_req_ids[0] != cancelled_req_ids[0]
        finally:
            if not reader.done():
                reader.cancel()
                with contextlib.suppress(BaseException):
                    await reader


# ---------------------------------------------------------------------------
# A4: Offline Standalone Routine Pause + Orchestrator FIFO Tier-2 Deque
# ---------------------------------------------------------------------------


async def test_a4_offline_standalone_routine_pause_surfaces_paused_state_and_challenge(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "offline_standalone.db"
    audit_path = tmp_path / "offline_standalone_audit.jsonl"
    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    try:
        policy = PolicyEngine(audit_logger=HashChainedAuditLogger(audit_path))
        router = McpRouter(max_idempotent_retries=0)
        win = LocalInProcessTransport(platform=OsPlatform.WINDOWS)
        called: list[str] = []

        async def _win_tool(tool: str) -> Any:
            async def _impl(_args: dict[str, Any]) -> ToolResultEnvelope:
                called.append(tool)
                return ToolResultEnvelope(
                    ok=True,
                    toolName=tool,
                    platform=OsPlatform.WINDOWS,
                    securityTier=SecurityTier.TIER_1,
                    scheduling=SchedulingPolicy.WHEN_IDLE,
                    latencyMs=1.0,
                    quarantined=False,
                    data={"ok": True},
                )

            return _impl

        win.register_tool("app.launch", await _win_tool("app.launch"))
        win.register_tool("system.control_center", await _win_tool("system.control_center"))
        win.register_tool("system.media", await _win_tool("system.media"))
        router.register_spoke(OsPlatform.WINDOWS, win)

        steps = validate_routine_steps(
            [
                {"toolName": "app.launch", "arguments": {"appIdentifier": "notepad"}},
                {
                    "toolName": "system.control_center",
                    "arguments": {"target": "wifi", "action": "off"},
                },
                {"toolName": "system.media", "arguments": {"command": "pause"}},
            ],
            platform=OsPlatform.WINDOWS,
            policy_engine=policy,
        )
        await store.upsert_routine(
            name="Standalone Pause Test",
            trigger_phrases=["standalone pause test"],
            steps=steps,
        )

        class _FakeLlm:
            async def propose_tool_or_reply(
                self, user_text: str, *, system_prompt: str | None = None
            ) -> OfflineLlmDecision:
                _ = (user_text, system_prompt)
                return OfflineLlmDecision(
                    tool_name="routine.run",
                    arguments={"routine": "Standalone Pause Test"},
                    spoken_reply="Running standalone pause test.",
                )

        class _DummyTts:
            def __init__(self) -> None:
                self.spoken: list[str] = []

            async def synthesize(self, text: str) -> bytes:
                self.spoken.append(text)
                return b"\x00\x00" * 480

        tts = _DummyTts()
        settings = HubSettings(
            host_platform=OsPlatform.WINDOWS,
            sqlite_db_path=db_path,
            audit_log_path=audit_path,
            local_only_mode=True,
        )
        breaker = OfflineCircuitBreaker(
            settings=settings,
            llm_backend=_FakeLlm(),
            tts_backend=tts,
        )
        res = await breaker.execute_offline_turn(
            transcript_override="run standalone pause test",
            platform=OsPlatform.WINDOWS,
            policy_engine=policy,
            mcp_router=router,
            session_id="sess_off_standalone",
            memory_store=store,
            routine_runner=None,
        )
        assert res.paused_routine is not None
        assert res.paused_routine.paused_step_index == 1
        assert breaker.paused_routine is res.paused_routine
        assert res.tool_result is not None
        assert res.tool_result.confirmation_challenge is not None
        assert isinstance(res.tool_result.data, dict)
        assert res.tool_result.data.get("paused") is True
        assert res.tool_result.data.get("pausedStepIndex") == 1
        assert called == ["app.launch"]
        speech_summary = format_tool_result_for_speech("routine.run", res.tool_result)
        assert "paused" in speech_summary.lower()
        assert tts.spoken and "paused" in tts.spoken[-1].lower()

        # Also verify orchestrator adopts paused_routine if breaker lacks routine_runner support
        class _LegacyBreaker(OfflineCircuitBreaker):
            async def execute_offline_turn(self, **kwargs: Any) -> OfflineTurnResult:  # type: ignore[override]
                kwargs.pop("routine_runner", None)
                return await super().execute_offline_turn(**kwargs)

        called.clear()
        legacy_breaker = _LegacyBreaker(
            settings=settings,
            llm_backend=_FakeLlm(),
            tts_backend=tts,
        )
        orch = OmniOrchestrator(
            settings=settings,
            memory_store=store,
            mcp_router=router,
            policy_engine=policy,
            circuit_breaker=legacy_breaker,
        )
        await orch.start()
        try:
            turn_res = await orch.handle_offline_voice_turn(
                transcript="run standalone pause test",
                origin=ConfirmationOrigin.USER_MIC,
            )
            assert turn_res.paused_routine is not None
            assert orch.pending_challenge is not None
            assert orch.pending_challenge.tool_name == "system.control_center"
            assert called == ["app.launch"]

            approved = await orch.handle_user_transcript(
                "haan", origin=ConfirmationOrigin.USER_MIC
            )
            assert approved is True
            assert orch.pending_challenge is None
            assert called == ["app.launch", "system.control_center", "system.media"]
        finally:
            await orch.close()
    finally:
        await store.close()


async def test_a4_orchestrator_tier2_fifo_deque_concurrency_cancel_overflow_and_sleep(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "fifo_tier2.db"
    audit_path = tmp_path / "fifo_tier2_audit.jsonl"
    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    policy = PolicyEngine(audit_logger=HashChainedAuditLogger(audit_path))
    router = McpRouter(max_idempotent_retries=0)
    win = LocalInProcessTransport(platform=OsPlatform.WINDOWS)
    dispatched: list[tuple[str, dict[str, Any]]] = []

    def _make_handler(tname: str) -> Any:
        async def _handler(args: dict[str, Any]) -> ToolResultEnvelope:
            dispatched.append((tname, dict(args)))
            return ToolResultEnvelope(
                ok=True,
                toolName=tname,
                platform=OsPlatform.WINDOWS,
                securityTier=SecurityTier.TIER_2,
                scheduling=SchedulingPolicy.WHEN_IDLE,
                latencyMs=1.0,
                quarantined=False,
                data={"ok": True},
            )

        return _handler

    for tname in ("app.focus", "system.power", "input.dictate", "input.shortcut"):
        win.register_tool(tname, _make_handler(tname))
    router.register_spoke(OsPlatform.WINDOWS, win)

    settings = HubSettings(
        host_platform=OsPlatform.WINDOWS,
        sqlite_db_path=db_path,
        audit_log_path=audit_path,
        local_only_mode=True,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
    )
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        mcp_router=router,
        policy_engine=policy,
    )
    ui_events: list[dict[str, Any]] = []
    orch.subscribe_ui_events(ui_events.append)
    orch.update_foreground_metadata(
        foreground_process="notepad.exe",
        foreground_window_title="notes.txt",
    )
    await orch.start()
    try:
        # 1. Queue 2 distinct concurrent Tier-2 challenges -> FIFO, no overwrite!
        await orch.evaluate_and_dispatch(
            tool_name="app.focus",
            args={"action": "close", "targetQuery": "Brave"},
            call_id="c1",
        )
        await orch.evaluate_and_dispatch(
            tool_name="system.power",
            args={"action": "restart"},
            call_id="c2",
        )
        assert len(orch.pending_challenges) == 2
        assert orch.pending_challenge is not None
        assert orch.pending_challenge.call_id == "c1"
        snap = orch.build_ui_snapshot()
        assert snap["pendingTier2"] is not None
        assert snap["pendingTier2"]["toolName"] == "app.focus"

        # 2. Confirm head [0] -> executes c1 and promotes c2 to head [0]
        ok1 = await orch.handle_user_transcript("yes", origin=ConfirmationOrigin.USER_MIC)
        assert ok1 is True
        assert [t for t, _ in dispatched] == ["app.focus"]
        assert len(orch.pending_challenges) == 1
        assert orch.pending_challenge is not None
        assert orch.pending_challenge.call_id == "c2"
        assert orch.build_ui_snapshot()["pendingTier2"]["toolName"] == "system.power"

        # 3. Deny head [0] (c2) -> cancels c2 without executing
        ok2 = await orch.handle_user_transcript("no", origin=ConfirmationOrigin.USER_MIC)
        assert ok2 is False
        assert len(orch.pending_challenges) == 0
        assert orch.pending_challenge is None
        assert [t for t, _ in dispatched] == ["app.focus"]

        # 4. Cancel specific call_id in middle & head cleanly
        await orch.evaluate_and_dispatch(
            tool_name="app.focus",
            args={"action": "close", "targetQuery": "Notepad"},
            call_id="c_a",
        )
        await orch.evaluate_and_dispatch(
            tool_name="input.dictate",
            args={"text": "second", "pressEnter": True},
            call_id="c_b",
        )
        await orch.evaluate_and_dispatch(
            tool_name="input.shortcut",
            args={"action": "enter"},
            call_id="c_c",
        )
        assert [c.call_id for c in orch.pending_challenges] == ["c_a", "c_b", "c_c"]

        orch._cancel_tool_calls(["c_b"])
        assert [c.call_id for c in orch.pending_challenges] == ["c_a", "c_c"]
        assert orch.pending_challenge is not None and orch.pending_challenge.call_id == "c_a"

        orch._cancel_tool_calls(["c_a"])
        assert [c.call_id for c in orch.pending_challenges] == ["c_c"]
        assert orch.pending_challenge is not None and orch.pending_challenge.call_id == "c_c"

        # 5. Bounded maxlen=8 drops oldest explicitly with tier2_resolved approved=False
        ui_events.clear()
        for idx in range(8):
            await orch.evaluate_and_dispatch(
                tool_name="input.dictate",
                args={"text": f"overflow_msg_{idx}", "pressEnter": True},
                call_id=f"fill_{idx}",
            )
        assert len(orch.pending_challenges) == 8
        # c_c was oldest and must have been dropped when 9th item (fill_7) arrived
        assert orch.pending_challenge is not None and orch.pending_challenge.call_id == "fill_0"
        assert orch.pending_challenges[-1].call_id == "fill_7"
        assert any(
            ev.get("type") == "tier2_resolved"
            and ev.get("approved") is False
            and ev.get("toolName") == "input.shortcut"
            for ev in ui_events
        )

        # 6. Sleep phrase clears the entire FIFO queue
        slept = await orch.handle_user_transcript("go to sleep", origin=ConfirmationOrigin.USER_MIC)
        assert slept is True
        assert len(orch.pending_challenges) == 0
        assert orch.pending_challenge is None

        # 7. Concurrent asyncio.gather Tier-2 calls both enqueue without overwriting
        dispatched.clear()
        await asyncio.gather(
            orch.evaluate_and_dispatch(
                tool_name="app.focus",
                args={"action": "close", "targetQuery": "Notepad"},
                call_id="conc_1",
            ),
            orch.evaluate_and_dispatch(
                tool_name="system.power",
                args={"action": "restart"},
                call_id="conc_2",
            ),
        )
        assert len(orch.pending_challenges) == 2
        assert {c.call_id for c in orch.pending_challenges} == {"conc_1", "conc_2"}
        assert await orch.handle_user_transcript("yes", origin=ConfirmationOrigin.USER_MIC) is True
        assert await orch.handle_user_transcript("yes", origin=ConfirmationOrigin.USER_MIC) is True
        assert len(dispatched) == 2
        assert orch.pending_challenge is None

        # 8. Cancelling paused routine's outer call_id removes its queued Tier-2 challenge
        steps = validate_routine_steps(
            [
                {
                    "toolName": "app.focus",
                    "arguments": {"action": "close", "targetQuery": "Notepad"},
                }
            ],
            platform=OsPlatform.WINDOWS,
            policy_engine=policy,
        )
        rt = await store.upsert_routine(
            name="Cancel Outer Call Test",
            trigger_phrases=["cancel outer call"],
            steps=steps,
        )
        paused_env = await orch.evaluate_and_dispatch(
            tool_name="routine.run",
            args={"routine": rt.routine_id},
            call_id="outer_rtn_call",
        )
        assert paused_env.confirmation_challenge is not None
        assert len(orch.pending_challenges) == 1
        orch._cancel_tool_calls(["outer_rtn_call"])
        assert len(orch.pending_challenges) == 0
        assert orch.pending_challenge is None

        # 9. close() clears the entire FIFO queue
        await orch.evaluate_and_dispatch(
            tool_name="system.power",
            args={"action": "shutdown"},
            call_id="before_close",
        )
        assert len(orch.pending_challenges) == 1
    finally:
        await orch.close()
    assert len(orch.pending_challenges) == 0
    assert orch.pending_challenge is None
