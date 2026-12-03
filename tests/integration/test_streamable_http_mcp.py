"""Integration tests for FastAPI Core Hub Streamable HTTP /mcp, banned /sse, and /ws/audio."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

import httpx
import httpx2
import mcp
import pytest
from audio_pipeline import INPUT_FRAME_BYTES, BargeInFsm, RingBufferPCM, silence_frame
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import LocalInProcessTransport, McpRouter, StreamableHttpMcpClient
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import SessionResilienceManager
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient
from mcp.client.streamable_http import streamable_http_client
from security_policy import HashChainedAuditLogger, PolicyEngine
from shared_contracts import (
    MCP_PROTOCOL_VERSION,
    TOOL_REGISTRY,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolResultEnvelope,
)


def _make_headers(token: str, session_id: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    }
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
    return headers


def _build_test_hub(tmp_path: Path) -> tuple[HubSettings, OmniOrchestrator, RingBufferPCM]:
    token = "test-streamable-http-token-2026"
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub_http.db",
        audit_log_path=tmp_path / "actions_http.jsonl",
        streamable_http_bearer_token=token,
        local_only_mode=True,
    )
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    policy = PolicyEngine(audit_logger=HashChainedAuditLogger(settings.audit_log_path))
    router = McpRouter()
    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)

    async def _vol_tool(args: dict[str, Any]) -> ToolResultEnvelope:
        return ToolResultEnvelope(
            ok=True,
            toolName="system.volume_brightness",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.SILENT,
            latencyMs=1.5,
            quarantined=True,
            data={"volumePercent": args.get("value", 50), "muted": False, "brightnessPercent": 70},
        )

    transport.register_tool("system.volume_brightness", _vol_tool)
    router.register_spoke(OsPlatform.WINDOWS, transport)

    ring_buffer = RingBufferPCM()
    fsm = BargeInFsm(ring_buffer=ring_buffer)
    mgr = SessionResilienceManager(settings, memory_store=store)

    @contextlib.asynccontextmanager
    async def _never_connector(model: str, cfg: Any) -> Any:
        raise RuntimeError("Cloud disabled in local integration test")
        yield  # pragma: no cover

    live_client = LiveSessionClient(
        settings,
        session_manager=mgr,
        connector_factory=_never_connector,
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
    return settings, orchestrator, ring_buffer


async def test_streamable_http_mcp_lifecycle_auth_and_banned_sse(tmp_path: Path) -> None:
    settings, orchestrator, _ = _build_test_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            # 1. Health check
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["legacySseBanned"] is True
            assert health.json()["mcpProtocolVersion"] == "2025-03-26"

            # 2. Legacy /sse explicitly banned (404/410)
            for method in ("GET", "POST", "DELETE"):
                resp_sse = await client.request(method, "/sse")
                assert resp_sse.status_code in (404, 410)
                assert "banned" in resp_sse.text.lower()

            # 3. Missing / invalid Bearer token -> 401
            unauth = await client.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2025-03-26", "Content-Type": "application/json"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert unauth.status_code == 401

            # 4. Wrong MCP-Protocol-Version -> 400
            bad_proto = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "MCP-Protocol-Version": "2024-11-05",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert bad_proto.status_code == 400

            # 5. Unknown Mcp-Session-Id -> 404 across POST/GET/DELETE
            for method in ("POST", "GET", "DELETE"):
                unknown_sess = await client.request(
                    method,
                    "/mcp",
                    headers=_make_headers(token, session_id="mcp_does_not_exist"),
                    json=(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
                        if method == "POST"
                        else None
                    ),
                )
                assert unknown_sess.status_code == 404

            # 6. Initialize mints Mcp-Session-Id
            init_resp = await client.post(
                "/mcp",
                headers=_make_headers(token),
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26"},
                },
            )
            assert init_resp.status_code == 200
            session_id = init_resp.headers.get("Mcp-Session-Id")
            assert session_id is not None and len(session_id) >= 8
            assert init_resp.json()["result"]["protocolVersion"] == "2025-03-26"

            # 7. tools/list returns all 14 tools
            list_resp = await client.post(
                "/mcp",
                headers=_make_headers(token, session_id=session_id),
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert list_resp.status_code == 200
            listed_names = {t["name"] for t in list_resp.json()["result"]["tools"]}
            assert listed_names == set(TOOL_REGISTRY.keys())

            # 8. tools/call Tier-1 succeeds through PolicyEngine + McpRouter
            call_ok = await client.post(
                "/mcp",
                headers=_make_headers(token, session_id=session_id),
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "system.volume_brightness",
                        "arguments": {"target": "volume", "mode": "set", "value": 42},
                    },
                },
            )
            assert call_ok.status_code == 200
            structured = call_ok.json()["result"]["structuredContent"]
            assert structured["ok"] is True
            assert structured["data"]["volumePercent"] == 42

            # 9. tools/call Tier-3 blocked by PolicyEngine
            call_t3 = await client.post(
                "/mcp",
                headers=_make_headers(token, session_id=session_id),
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "shell.safe_run",
                        "arguments": {"commandId": "system_uptime; whoami"},
                    },
                },
            )
            assert call_t3.status_code == 200
            t3_env = call_t3.json()["result"]["structuredContent"]
            assert t3_env["ok"] is False
            assert t3_env["error"]["code"] == "POLICY_TIER_3_BLOCKED"

            # 9b. tools/call Tier-2 requires voice confirmation challenge
            call_t2 = await client.post(
                "/mcp",
                headers=_make_headers(token, session_id=session_id),
                json={
                    "jsonrpc": "2.0",
                    "id": 40,
                    "method": "tools/call",
                    "params": {
                        "name": "system.power",
                        "arguments": {"action": "shutdown"},
                    },
                },
            )
            assert call_t2.status_code == 200
            t2_env = call_t2.json()["result"]["structuredContent"]
            assert t2_env["ok"] is False
            assert t2_env["error"]["code"] == "POLICY_TIER_2_REQUIRED"
            assert t2_env["confirmationChallenge"] is not None

            # 10. DELETE /mcp terminates session -> subsequent call gets 404
            del_resp = await client.delete(
                "/mcp",
                headers=_make_headers(token, session_id=session_id),
            )
            assert del_resp.status_code in (200, 204)
            after_del = await client.post(
                "/mcp",
                headers=_make_headers(token, session_id=session_id),
                json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
            )
            assert after_del.status_code == 404


async def test_official_mcp_sdk_streamable_http_client_roundtrip(tmp_path: Path) -> None:
    settings, orchestrator, _ = _build_test_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    async with app.router.lifespan_context(app):
        asgi_transport = httpx2.ASGITransport(app=app)  # type: ignore[arg-type]
        async with httpx2.AsyncClient(
            transport=asgi_transport,
            base_url="https://testserver",
            headers={
                "Authorization": f"Bearer {token}",
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            },
        ) as http2_client:
            async with (
                streamable_http_client(
                    "https://testserver/mcp",
                    http_client=http2_client,
                    terminate_on_close=True,
                ) as (read_stream, write_stream),
                mcp.ClientSession(read_stream, write_stream) as session,
            ):
                init_res = await session.initialize()
                assert init_res.protocol_version == MCP_PROTOCOL_VERSION

                tools_res = await session.list_tools()
                assert {t.name for t in tools_res.tools} == set(TOOL_REGISTRY.keys())

                call_res = await session.call_tool(
                    "system.volume_brightness",
                    {"target": "volume", "mode": "set", "value": 65},
                )
                assert call_res.is_error is False
                assert call_res.structured_content is not None
                assert call_res.structured_content["data"]["volumePercent"] == 65

            # Also verify our StreamableHttpMcpClient wrapper works cleanly
            router_client = StreamableHttpMcpClient(
                url="https://testserver/mcp",
                bearer_token=token,
                platform=OsPlatform.ANDROID,
                http_client=http2_client,
            )
            listed = await router_client.list_tools()
            assert len(listed) == 21
            env = await router_client.call_tool(
                "system.volume_brightness",
                {"target": "volume", "mode": "set", "value": 88},
            )
            assert env.ok is True
            assert env.data is not None
            assert env.data["volumePercent"] == 88
            await router_client.close()


def test_ws_audio_streams_pcm_and_handles_barge_in(tmp_path: Path) -> None:
    settings, orchestrator, ring_buffer = _build_test_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    with TestClient(app) as client:
        # Unauthenticated websocket rejected
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws/audio"):
            pass

        with client.websocket_connect(
            "/ws/audio",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            # Queue 24kHz downlink audio and request ping/pull + barge_in
            ring_buffer.write(b"\x11\x22" * 480)
            ws.send_bytes(silence_frame(INPUT_FRAME_BYTES))
            out_bytes = ws.receive_bytes()
            assert len(out_bytes) == 960

            ring_buffer.write(b"\x33\x44" * 480)
            ws.send_text(json.dumps({"type": "barge_in"}))
            ack = json.loads(ws.receive_text())
            assert ack["type"] == "barge_in_ack"
            assert ring_buffer.available_bytes() == 0


def test_ws_audio_pushes_async_live_output_without_uplink_frames(tmp_path: Path) -> None:
    """When desktop audio is off, /ws/audio must push Hub TTS/Live audio without uplink frames."""
    import threading

    from google.genai import types

    settings, orchestrator, _ = _build_test_hub(tmp_path)
    app = create_app(settings, orchestrator=orchestrator)
    token = settings.streamable_http_bearer_token

    msg = types.LiveServerMessage(
        server_content=types.LiveServerContent(
            model_turn=types.Content(
                role="model",
                parts=[
                    types.Part(
                        inline_data=types.Blob(
                            data=b"\x55\x66" * 480,
                            mime_type="audio/pcm;rate=24000",
                        )
                    )
                ],
            )
        )
    )

    with TestClient(app) as client:
        assert client.portal is not None
        with client.websocket_connect(
            "/ws/audio",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            client.portal.call(orchestrator.handle_live_message, msg)
            done = threading.Event()
            box: dict[str, Any] = {}

            def _recv() -> None:
                try:
                    box["data"] = ws.receive_bytes()
                except Exception as exc:  # noqa: BLE001
                    box["err"] = exc
                finally:
                    done.set()

            reader = threading.Thread(target=_recv, daemon=True)
            reader.start()
            if not done.wait(timeout=1.2):
                with contextlib.suppress(Exception):
                    ws.close()
                pytest.fail("/ws/audio failed to push async 24kHz audio without uplink frames")
            if "err" in box:
                raise box["err"]
            assert box["data"] == b"\x55\x66" * 480


async def test_create_app_zero_arg_factory_reads_env_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_token = "env-configured-mcp-bearer-token-2026"
    monkeypatch.setenv("OMNI_MCP_BEARER_TOKEN", env_token)
    monkeypatch.setenv("LOCAL_ONLY_MODE", "true")
    monkeypatch.setenv("OMNI_SQLITE_DB_PATH", str(tmp_path / "env_hub.db"))
    monkeypatch.setenv("OMNI_AUDIT_LOG_PATH", str(tmp_path / "env_actions.jsonl"))
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-env-key-for-settings-load")

    app = create_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["circuitState"] == "OPEN"

            init_resp = await client.post(
                "/mcp",
                headers=_make_headers(env_token),
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": MCP_PROTOCOL_VERSION},
                },
            )
            assert init_resp.status_code == 200
            assert init_resp.headers.get("Mcp-Session-Id") is not None


def test_ws_audio_auto_ports_desktop_audio_to_android_and_restores_on_disconnect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Connecting Android on /ws/audio automatically stops desktop audio and restores on exit."""
    import threading

    from google.genai import types

    starts = 0
    stops = 0

    class _FakeDesktopAudioEngine:
        def __init__(self, **_kwargs: Any) -> None:
            self.running = False
            self.last_error: str | None = None
            self.current_input_device_name = "Built-in Mic"
            self.current_output_device_name = "Laptop Speakers"

        async def start(self) -> None:
            nonlocal starts
            starts += 1
            self.running = True

        async def stop(self) -> None:
            nonlocal stops
            stops += 1
            self.running = False

        def halt_playback_immediate(self) -> None:
            return None

        def set_audio_profile(self, _profile: str) -> None:
            return None

    class _FakeProbe:
        audio_available = True
        input_devices = ["Built-in Mic"]
        output_devices = ["Laptop Speakers"]
        default_input = "Built-in Mic"
        default_output = "Laptop Speakers"

    monkeypatch.setattr("core_hub.app.DesktopAudioEngine", _FakeDesktopAudioEngine)
    monkeypatch.setattr("core_hub.app.probe_audio_devices", lambda: _FakeProbe())

    settings, orchestrator, _ = _build_test_hub(tmp_path)
    settings_with_desktop = settings.model_copy(update={"enable_desktop_audio": True})
    app = create_app(settings_with_desktop, orchestrator=orchestrator)
    token = settings_with_desktop.streamable_http_bearer_token

    msg = types.LiveServerMessage(
        server_content=types.LiveServerContent(
            model_turn=types.Content(
                role="model",
                parts=[
                    types.Part(
                        inline_data=types.Blob(
                            data=b"\x77\x88" * 480,
                            mime_type="audio/pcm;rate=24000",
                        )
                    )
                ],
            )
        )
    )

    with TestClient(app) as client:
        assert starts == 1
        h_before = client.get("/health").json()
        assert h_before["desktopAudioRunning"] is True
        assert h_before["androidAudioConnected"] is False
        assert h_before["activeAudioRoute"] == "desktop"

        with client.websocket_connect(
            "/ws/audio",
            headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            assert stops == 1
            h_during = client.get("/health").json()
            assert h_during["desktopAudioRunning"] is False
            assert h_during["androidAudioConnected"] is True
            assert h_during["activeAudioRoute"] == "android"

            assert client.portal is not None
            client.portal.call(orchestrator.handle_live_message, msg)
            done = threading.Event()
            box: dict[str, Any] = {}

            def _recv() -> None:
                try:
                    box["data"] = ws.receive_bytes()
                except Exception as exc:  # noqa: BLE001
                    box["err"] = exc
                finally:
                    done.set()

            threading.Thread(target=_recv, daemon=True).start()
            assert done.wait(timeout=1.2)
            assert box["data"] == b"\x77\x88" * 480

        h_after = client.get("/health").json()
        assert starts == 2
        assert h_after["desktopAudioRunning"] is True
        assert h_after["androidAudioConnected"] is False
        assert h_after["activeAudioRoute"] == "desktop"


