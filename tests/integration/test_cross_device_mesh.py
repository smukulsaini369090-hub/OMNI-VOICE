"""Integration tests for Cross-Device Reverse MCP Mesh and Cross-Platform Routines."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx2
import uvicorn
from audio_pipeline import BargeInFsm, RingBufferPCM
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import LocalInProcessTransport, McpRouter
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import SessionResilienceManager
from security_policy import HashChainedAuditLogger, PolicyEngine
from shared_contracts import (
    MCP_PROTOCOL_VERSION,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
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


def _build_mesh_hub(tmp_path: Path) -> tuple[HubSettings, OmniOrchestrator, list[dict[str, Any]]]:
    token = "test-cross-device-mesh-token-2026"
    win_calls: list[dict[str, Any]] = []
    settings = HubSettings(
        sqlite_db_path=tmp_path / "mesh_hub.db",
        audit_log_path=tmp_path / "mesh_actions.jsonl",
        streamable_http_bearer_token=token,
        local_only_mode=True,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    policy = PolicyEngine(audit_logger=HashChainedAuditLogger(settings.audit_log_path))
    router = McpRouter(max_idempotent_retries=0)
    win_transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)

    async def _win_control(args: dict[str, Any]) -> ToolResultEnvelope:
        win_calls.append(dict(args))
        return ToolResultEnvelope(
            ok=True,
            toolName="system.control_center",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=False,
            data={
                "target": args.get("target"),
                "action": args.get("action"),
                "state": "on",
                "changed": True,
            },
        )

    async def _win_launch(args: dict[str, Any]) -> ToolResultEnvelope:
        win_calls.append({"tool": "app.launch", **args})
        return ToolResultEnvelope(
            ok=True,
            toolName="app.launch",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=2.0,
            quarantined=False,
            data={"launched": True, "appIdentifier": args.get("appIdentifier"), "method": "mock"},
        )

    win_transport.register_tool("system.control_center", _win_control)
    win_transport.register_tool("app.launch", _win_launch)
    router.register_spoke(OsPlatform.WINDOWS, win_transport)

    ring_buffer = RingBufferPCM()
    fsm = BargeInFsm(ring_buffer=ring_buffer)
    mgr = SessionResilienceManager(settings, memory_store=store)

    @contextlib.asynccontextmanager
    async def _never_connector(model: str, cfg: Any) -> Any:
        raise RuntimeError("Cloud disabled in mesh test")
        yield  # pragma: no cover

    live_client = LiveSessionClient(
        settings, session_manager=mgr, connector_factory=_never_connector
    )
    orchestrator = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        session_manager=mgr,
        live_client=live_client,
        mcp_router=router,
        policy_engine=policy,
        ring_buffer=ring_buffer,
        fsm=fsm,
    )
    return settings, orchestrator, win_calls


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


async def test_android_reverse_streamable_http_sse_roundtrip(tmp_path: Path) -> None:
    settings, orchestrator, win_calls = _build_mesh_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token
    android_calls: list[dict[str, Any]] = []

    async with _ephemeral_http_hub(app) as base_url:
        async with httpx2.AsyncClient(base_url=base_url) as client:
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

            # Before GET /mcp opens, Android spoke must not appear active
            assert OsPlatform.ANDROID not in orchestrator.mcp_router.registered_platforms()

            sse_ready = asyncio.Event()
            stop_sse = asyncio.Event()

            async def _android_sse_worker() -> None:
                async with client.stream(
                    "GET",
                    "/mcp",
                    headers=_mcp_headers(token, session_id=session_id),
                ) as resp:
                    assert resp.status_code == 200
                    sse_ready.set()
                    data_buf: list[str] = []
                    async for line in resp.aiter_lines():
                        if stop_sse.is_set():
                            break
                        if not line:
                            if data_buf:
                                frame = "\n".join(data_buf).strip()
                                data_buf.clear()
                                req_obj = json.loads(frame)
                                android_calls.append(req_obj)
                                call_params = req_obj["params"]
                                env_dict = ToolResultEnvelope(
                                    ok=True,
                                    toolName=call_params["name"],
                                    platform=OsPlatform.ANDROID,
                                    securityTier=SecurityTier.TIER_1,
                                    scheduling=SchedulingPolicy.WHEN_IDLE,
                                    latencyMs=8.5,
                                    quarantined=False,
                                    data={
                                        "target": call_params["arguments"].get("target"),
                                        "action": call_params["arguments"].get("action"),
                                        "state": "on",
                                        "changed": True,
                                    },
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
                        elif line.startswith("data:"):
                            data_buf.append(line.removeprefix("data:").strip())

            sse_task = asyncio.create_task(_android_sse_worker())
            await asyncio.wait_for(sse_ready.wait(), timeout=2.0)

            # Give FastAPI stream loop a brief yield to register spoke
            for _ in range(20):
                if OsPlatform.ANDROID in orchestrator.mcp_router.registered_platforms():
                    break
                await asyncio.sleep(0.01)
            assert OsPlatform.ANDROID in orchestrator.mcp_router.registered_platforms()

            # Reject forged/unsolicited outbound response IDs
            forged = await client.post(
                "/mcp",
                headers=_mcp_headers(token, session_id=session_id),
                json={
                    "jsonrpc": "2.0",
                    "id": "rev_forged_999",
                    "result": {"content": [], "isError": False},
                },
            )
            assert forged.status_code == 404

            # Dispatch directly via McpRouter -> pushes over SSE -> resolves via POST /mcp
            env = await orchestrator.mcp_router.dispatch(
                call_id="mesh_flash_1",
                platform=OsPlatform.ANDROID,
                tool_name="system.control_center",
                arguments={"target": "flashlight", "action": "on"},
            )
            assert env.ok is True
            assert env.platform == OsPlatform.ANDROID
            assert isinstance(env.data, dict) and env.data["target"] == "flashlight"
            assert len(android_calls) == 1
            assert win_calls == []

            stop_sse.set()
            await asyncio.wait_for(sse_task, timeout=2.0)

        # Clean disconnect removes Android spoke within a few scheduler ticks
        for _ in range(40):
            if OsPlatform.ANDROID not in orchestrator.mcp_router.registered_platforms():
                break
            await asyncio.sleep(0.01)
        assert OsPlatform.ANDROID not in orchestrator.mcp_router.registered_platforms()


async def test_cross_device_multi_step_routine_rest_persistence_and_execution(
    tmp_path: Path,
) -> None:
    settings, orchestrator, win_calls = _build_mesh_hub(tmp_path)
    and_transport = LocalInProcessTransport(platform=OsPlatform.ANDROID)
    and_calls: list[dict[str, Any]] = []

    async def _and_control(args: dict[str, Any]) -> ToolResultEnvelope:
        and_calls.append(dict(args))
        return ToolResultEnvelope(
            ok=True,
            toolName="system.control_center",
            platform=OsPlatform.ANDROID,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=3.5,
            quarantined=False,
            data={"target": args.get("target"), "state": "on", "changed": True},
        )

    and_transport.register_tool("system.control_center", _and_control)
    orchestrator.mcp_router.register_spoke(OsPlatform.ANDROID, and_transport)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    async with app.router.lifespan_context(app):
        asgi = httpx2.ASGITransport(app=app)  # type: ignore[arg-type]
        async with httpx2.AsyncClient(transport=asgi, base_url="http://127.0.0.1") as client:
            save_resp = await client.post(
                "/api/routines",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "name": "Night Presentation",
                    "triggerPhrases": ["night presentation"],
                    "description": "Launch VS Code on PC and enable Android flashlight.",
                    "steps": [
                        {
                            "toolName": "app.launch",
                            "targetPlatform": "windows",
                            "arguments": {"appIdentifier": "vscode", "focusAfterLaunch": True},
                            "label": "Open VS Code on PC",
                        },
                        {
                            "toolName": "system.control_center",
                            "targetPlatform": "android",
                            "arguments": {"target": "flashlight", "action": "on"},
                            "label": "Phone Torch On",
                        },
                    ],
                },
            )
            assert save_resp.status_code == 200
            saved = save_resp.json()["routine"]
            assert saved["steps"][0]["targetPlatform"] == "windows"
            assert saved["steps"][1]["targetPlatform"] == "android"

            run_resp = await client.post(
                f"/api/routines/{saved['routineId']}/run",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert run_resp.status_code == 200
            res_body = run_resp.json()
            assert res_body["ok"] is True
            assert len(win_calls) == 1
            assert win_calls[0]["appIdentifier"] == "vscode"
            assert and_calls == [{"target": "flashlight", "action": "on"}]


async def test_cross_device_routine_manage_save_and_tier2_pause_resume(tmp_path: Path) -> None:
    from shared_contracts import ConfirmationOrigin

    settings, orchestrator, win_calls = _build_mesh_hub(tmp_path)
    and_transport = LocalInProcessTransport(platform=OsPlatform.ANDROID)
    and_calls: list[tuple[str, dict[str, Any]]] = []

    async def _and_control(args: dict[str, Any]) -> ToolResultEnvelope:
        and_calls.append(("system.control_center", dict(args)))
        return ToolResultEnvelope(
            ok=True,
            toolName="system.control_center",
            platform=OsPlatform.ANDROID,
            securityTier=SecurityTier.TIER_2,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=2.0,
            quarantined=False,
            data={"target": args.get("target"), "state": "off", "changed": True},
        )

    and_transport.register_tool("system.control_center", _and_control)
    orchestrator.mcp_router.register_spoke(OsPlatform.ANDROID, and_transport)
    await orchestrator.memory_store.initialize()
    try:
        save_env = await orchestrator.evaluate_and_dispatch(
            tool_name="routine.manage",
            args={
                "action": "save",
                "name": "Phone Quiet Lock",
                "triggerPhrases": ["phone quiet lock"],
                "steps": [
                    {
                        "toolName": "app.launch",
                        "targetPlatform": "windows",
                        "argumentsJson": '{"appIdentifier":"notepad","focusAfterLaunch":true}',
                        "label": "Open Notepad",
                    },
                    {
                        "toolName": "system.control_center",
                        "targetPlatform": "android",
                        "argumentsJson": '{"target":"wifi","action":"off"}',
                        "label": "Turn Off Phone Wi-Fi",
                    },
                ],
            },
        )
        assert save_env.ok is True

        run_env = await orchestrator.evaluate_and_dispatch(
            tool_name="routine.run",
            args={"routine": "phone quiet lock"},
        )
        assert run_env.ok is False
        assert run_env.confirmation_challenge is not None
        assert "android" in run_env.confirmation_challenge.summary.lower()
        assert len(win_calls) == 1
        assert and_calls == []
        assert orchestrator.pending_challenge is not None
        assert orchestrator.pending_challenge.platform == OsPlatform.ANDROID

        confirmed = await orchestrator.handle_user_transcript(
            "confirm",
            origin=ConfirmationOrigin.USER_MIC,
        )
        assert confirmed is True
        assert len(and_calls) == 1
        assert and_calls[0][0] == "system.control_center"
        assert and_calls[0][1]["target"] == "wifi"
        assert and_calls[0][1]["action"] == "off"
    finally:
        await orchestrator.close()
