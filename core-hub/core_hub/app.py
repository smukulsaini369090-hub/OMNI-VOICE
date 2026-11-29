"""FastAPI Core Hub factory: /health, Streamable HTTP /mcp, banned /sse, and /ws/audio."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import time
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog
from audio_pipeline.acoustic_frontend import DeviceProbeResult, probe_audio_devices
from audio_pipeline.wire_spec import INPUT_FRAME_BYTES, OUTPUT_FRAME_BYTES, slice_pcm_frames
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from shared_contracts import (
    MCP_PROTOCOL_VERSION,
    TOOL_REGISTRY,
    ConfirmationOrigin,
    OsPlatform,
    ToolResultEnvelope,
    inline_schema_defs,
)

from core_hub.config import HubSettings
from core_hub.console import FAVICON_SVG, render_operator_console_html
from core_hub.orchestrator import OmniOrchestrator

_LOGGER = structlog.get_logger(__name__)
_inline_schema_defs = inline_schema_defs


def _build_mcp_tool_output_schema(output_schema: dict[str, Any]) -> dict[str, Any]:
    envelope_schema = _inline_schema_defs(ToolResultEnvelope.model_json_schema(by_alias=True))
    props = envelope_schema.get("properties")
    if isinstance(props, dict) and "data" in props:
        props["data"] = {"anyOf": [_inline_schema_defs(output_schema), {"type": "null"}]}
    return envelope_schema


@dataclass(slots=True)
class _McpSessionState:
    session_id: str
    created_at: float
    last_seen: float
    closed_event: asyncio.Event = field(default_factory=asyncio.Event)
    outbound_queue: asyncio.Queue[str] = field(default_factory=asyncio.Queue)


class _McpSessionStore:
    def __init__(self, ttl_seconds: float = 3600.0) -> None:
        self._ttl_seconds = ttl_seconds
        self._sessions: dict[str, _McpSessionState] = {}

    @property
    def active_count(self) -> int:
        self._prune_expired()
        return len(self._sessions)

    def _prune_expired(self) -> None:
        now = time.monotonic()
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if (now - sess.last_seen) > self._ttl_seconds
        ]
        for sid in expired:
            sess = self._sessions.pop(sid)
            sess.closed_event.set()

    def mint(self) -> _McpSessionState:
        self._prune_expired()
        sid = f"mcp_{secrets.token_urlsafe(16)}"
        now = time.monotonic()
        sess = _McpSessionState(session_id=sid, created_at=now, last_seen=now)
        self._sessions[sid] = sess
        return sess

    def get(self, session_id: str) -> _McpSessionState | None:
        self._prune_expired()
        sess = self._sessions.get(session_id)
        if sess is None or sess.closed_event.is_set():
            return None
        sess.last_seen = time.monotonic()
        return sess

    def terminate(self, session_id: str) -> bool:
        sess = self._sessions.pop(session_id, None)
        if sess is None:
            return False
        sess.closed_event.set()
        return True

    def close_all(self) -> None:
        for sess in self._sessions.values():
            sess.closed_event.set()
        self._sessions.clear()


def _extract_bearer_token(headers: Mapping[str, str]) -> str | None:
    raw = headers.get("authorization")
    if not raw or not raw.startswith("Bearer "):
        return None
    token = raw[len("Bearer ") :].strip()
    return token or None


async def _is_authorized_token(
    token: str | None,
    settings: HubSettings,
    orchestrator: OmniOrchestrator,
) -> bool:
    if not token:
        return False
    if secrets.compare_digest(token, settings.streamable_http_bearer_token):
        return True
    if orchestrator.memory_store.is_initialized:
        return await orchestrator.memory_store.validate_ephemeral_token(token)
    return False


def _jsonrpc_error_response(
    *,
    status_code: int,
    req_id: str | int | None,
    code: int,
    message: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        headers=headers or {},
        content={
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        },
    )


def create_app(
    settings: HubSettings | None = None,
    *,
    orchestrator: OmniOrchestrator | None = None,
    dotenv_path: Path | None = None,
    probe_keys_on_start: bool | None = None,
) -> FastAPI:
    """Create the FastAPI Core Hub exposing /, /health, /mcp, /admin/reload-keys, /ws/audio."""
    cfg = settings if settings is not None else HubSettings.from_env(dotenv_path=dotenv_path)
    owns_orchestrator = orchestrator is None
    active_orchestrator = orchestrator or OmniOrchestrator(settings=cfg)
    should_probe_startup = (
        (settings is None and orchestrator is None)
        if probe_keys_on_start is None
        else probe_keys_on_start
    )
    mcp_sessions = _McpSessionStore(ttl_seconds=float(max(300, cfg.ephemeral_token_ttl_seconds)))
    cached_audio_probe: list[DeviceProbeResult | None] = [None]

    def _is_loopback_client(request: Request) -> bool:
        client = request.client
        if client is None:
            return False
        host = client.host.strip().lower()
        return host in {"127.0.0.1", "::1", "localhost", "testclient"}

    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await active_orchestrator.start(
            connect_live=False,
            probe_keys_on_start=should_probe_startup,
        )
        if should_probe_startup:
            cached_audio_probe[0] = await asyncio.to_thread(probe_audio_devices)
        try:
            yield
        finally:
            mcp_sessions.close_all()
            if owns_orchestrator or active_orchestrator.memory_store.is_initialized:
                await active_orchestrator.close()

    app = FastAPI(
        title="OMNI-VOICE Core Hub",
        version="1.0.0",
        lifespan=_lifespan,
    )

    async def _ensure_store_ready() -> None:
        if not active_orchestrator.memory_store.is_initialized:
            await active_orchestrator.start(connect_live=False)

    async def _validate_mcp_headers(request: Request) -> JSONResponse | None:
        await _ensure_store_ready()
        token = _extract_bearer_token(request.headers)
        if not await _is_authorized_token(token, cfg, active_orchestrator):
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                content={"detail": "Missing or invalid Bearer token"},
            )
        proto = request.headers.get("mcp-protocol-version")
        if proto != MCP_PROTOCOL_VERSION:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": (
                        f"MCP-Protocol-Version header must equal '{MCP_PROTOCOL_VERSION}', "
                        f"got {proto!r}"
                    )
                },
            )
        return None

    @app.get("/", response_model=None)
    async def root_info(request: Request) -> Response | dict[str, Any]:
        """Root route: serves unslopped Operator Console to browsers and JSON descriptor to APIs."""
        accept = request.headers.get("accept", "").lower()
        if "text/html" in accept:
            return HTMLResponse(content=render_operator_console_html(), status_code=200)
        return {
            "service": "OMNI-VOICE Core Hub",
            "version": "1.0.0",
            "status": "running",
            "endpoints": {
                "health": "/health",
                "mcp": "/mcp",
                "audio_ws": "/ws/audio",
                "admin_reload_keys": "/admin/reload-keys",
            },
            "docs": "/docs",
        }

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        """Serve flat geometric OMNI-VOICE SVG icon cleanly (prevents browser 404 log noise)."""
        return Response(
            content=FAVICON_SVG,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        key_statuses = active_orchestrator.key_manager.status_snapshot()
        audio_probe = cached_audio_probe[0]
        if audio_probe is None:
            audio_probe = await asyncio.to_thread(probe_audio_devices)
            cached_audio_probe[0] = audio_probe
        capabilities = active_orchestrator.model_router.discovered_capabilities()
        return {
            "status": "ok",
            "primaryModel": cfg.primary_model,
            "escalationModel": cfg.escalation_model,
            "activeModel": active_orchestrator.live_client.active_model,
            "ollamaModel": active_orchestrator.model_router.select_ollama_model(),
            "healthyKeys": sum(1 for k in key_statuses if k.state.value == "HEALTHY"),
            "totalKeys": len(key_statuses),
            "circuitState": active_orchestrator.circuit_breaker.state.value,
            "fsmState": active_orchestrator.fsm.state.value,
            "mcpProtocolVersion": MCP_PROTOCOL_VERSION,
            "legacySseBanned": True,
            "activeMcpSessions": mcp_sessions.active_count,
            "keys": [
                {
                    "maskedKey": k.masked_key,
                    "state": k.state.value,
                    "repairedFromOcr": k.repaired_from_ocr,
                    "cooldownRemainingS": k.cooldown_remaining_s,
                }
                for k in key_statuses
            ],
            "discoveredBidiModels": [
                {
                    "modelId": c.model_id,
                    "priorityTier": c.priority_tier,
                    "supportsThinking": c.supports_thinking,
                }
                for c in capabilities
            ],
            "audio": {
                "audioAvailable": audio_probe.audio_available,
                "inputCount": len(audio_probe.input_devices),
                "outputCount": len(audio_probe.output_devices),
                "defaultInput": audio_probe.default_input,
                "defaultOutput": audio_probe.default_output,
            },
        }

    @app.post("/admin/reload-keys")
    async def admin_reload_keys(request: Request) -> JSONResponse:
        await _ensure_store_ready()
        if not _is_loopback_client(request):
            return JSONResponse(
                status_code=403,
                content={"detail": "/admin/reload-keys is restricted to localhost clients"},
            )
        token = _extract_bearer_token(request.headers)
        if not await _is_authorized_token(token, cfg, active_orchestrator):
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                content={"detail": "Missing or invalid Bearer token"},
            )
        snapshots = await active_orchestrator.reload_keys(dotenv_path=dotenv_path)
        return JSONResponse(
            status_code=200,
            content={
                "reloaded": True,
                "circuitState": active_orchestrator.circuit_breaker.state.value,
                "activeModel": active_orchestrator.live_client.active_model,
                "keys": [
                    {
                        "maskedKey": s.masked_key,
                        "state": s.state.value,
                        "repairedFromOcr": s.repaired_from_ocr,
                        "cooldownRemainingS": s.cooldown_remaining_s,
                    }
                    for s in snapshots
                ],
            },
        )

    @app.api_route(
        "/sse",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    )
    @app.api_route(
        "/sse/{subpath:path}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    )
    async def banned_legacy_sse(subpath: str = "") -> JSONResponse:
        _LOGGER.warning("security.banned_legacy_sse_attempt", subpath=subpath)
        return JSONResponse(
            status_code=410,
            content={
                "detail": "Legacy HTTP+SSE transport is banned per OMNI-VOICE security policy"
            },
        )

    @app.post("/mcp")
    async def mcp_post(request: Request) -> Response:
        header_err = await _validate_mcp_headers(request)
        if header_err is not None:
            return header_err

        content_type = request.headers.get("content-type", "").lower()
        if "application/json" not in content_type:
            return JSONResponse(
                status_code=415,
                content={"detail": "Content-Type must be application/json"},
            )

        accept = request.headers.get("accept", "*/*").lower()
        if (
            "*/*" not in accept
            and "application/json" not in accept
            and "text/event-stream" not in accept
        ):
            return JSONResponse(
                status_code=406,
                content={"detail": "Accept must support application/json or text/event-stream"},
            )

        try:
            payload = await request.json()
        except Exception:
            return _jsonrpc_error_response(
                status_code=400,
                req_id=None,
                code=-32700,
                message="Invalid JSON-RPC payload",
            )

        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return _jsonrpc_error_response(
                status_code=400,
                req_id=payload.get("id") if isinstance(payload, dict) else None,
                code=-32600,
                message="Invalid JSON-RPC 2.0 request object",
            )

        method = payload.get("method")
        if not isinstance(method, str) or not method.strip():
            return _jsonrpc_error_response(
                status_code=400,
                req_id=payload.get("id"),
                code=-32600,
                message="Missing JSON-RPC method",
            )

        req_id = payload.get("id")
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            return _jsonrpc_error_response(
                status_code=400,
                req_id=req_id,
                code=-32602,
                message="JSON-RPC params must be an object",
            )

        if method == "initialize":
            session = mcp_sessions.mint()
            resp_headers = {
                "Mcp-Session-Id": session.session_id,
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            }
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {
                            "name": "omni-voice-core-hub",
                            "version": "1.0.0",
                        },
                    },
                },
            )

        session_id = request.headers.get("mcp-session-id")
        if not session_id:
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Session-Id header"},
            )

        session_state = mcp_sessions.get(session_id)
        if session_state is None:
            return _jsonrpc_error_response(
                status_code=404,
                req_id=req_id,
                code=-32001,
                message="Unknown or expired Mcp-Session-Id",
            )

        resp_headers = {
            "Mcp-Session-Id": session_id,
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        }

        if "id" not in payload:
            return Response(status_code=202, headers=resp_headers)

        if method == "ping":
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={"jsonrpc": "2.0", "id": req_id, "result": {}},
            )

        if method == "tools/list":
            tools_payload = [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": _inline_schema_defs(
                        spec.input_model.model_json_schema(by_alias=True)
                    ),
                    "outputSchema": _build_mcp_tool_output_schema(
                        spec.output_model.model_json_schema(by_alias=True)
                    ),
                }
                for spec in TOOL_REGISTRY.values()
            ]
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": tools_payload},
                },
            )

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _jsonrpc_error_response(
                    status_code=400,
                    req_id=req_id,
                    code=-32602,
                    message="Missing required tool name",
                    headers=resp_headers,
                )
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error_response(
                    status_code=400,
                    req_id=req_id,
                    code=-32602,
                    message="Tool arguments must be a JSON object",
                    headers=resp_headers,
                )

            raw_meta = params.get("_meta")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            raw_platform = meta.get("platform") or params.get("platform")
            target_platform = cfg.host_platform
            if isinstance(raw_platform, str):
                with contextlib.suppress(ValueError):
                    target_platform = OsPlatform(raw_platform)

            nonce_val = arguments.get("confirmationNonce") or arguments.get("confirmation_nonce")
            nonce_str = nonce_val if isinstance(nonce_val, str) else None

            envelope = await active_orchestrator.evaluate_and_dispatch(
                tool_name=tool_name,
                args=arguments,
                platform=target_platform,
                actor="mcp_streamable_http",
                session_id=session_id,
                confirmation_nonce=nonce_str,
                confirmation_origin=ConfirmationOrigin.SYSTEM,
            )
            envelope_dict = envelope.model_dump(by_alias=True, mode="json")
            return JSONResponse(
                status_code=200,
                headers=resp_headers,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(envelope_dict, separators=(",", ":")),
                            }
                        ],
                        "structuredContent": envelope_dict,
                        "isError": not envelope.ok,
                    },
                },
            )

        return _jsonrpc_error_response(
            status_code=200,
            req_id=req_id,
            code=-32601,
            message=f"Method not found: {method}",
            headers=resp_headers,
        )

    @app.get("/mcp")
    async def mcp_get(request: Request) -> Response:
        header_err = await _validate_mcp_headers(request)
        if header_err is not None:
            return header_err

        session_id = request.headers.get("mcp-session-id")
        if not session_id:
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Session-Id header"},
            )
        session_state = mcp_sessions.get(session_id)
        if session_state is None:
            return JSONResponse(
                status_code=404,
                content={"detail": "Unknown or expired Mcp-Session-Id"},
            )

        async def _event_stream() -> AsyncIterator[str]:
            yield ": connected\n\n"
            while not session_state.closed_event.is_set():
                if await request.is_disconnected():
                    break
                queue_task = asyncio.create_task(session_state.outbound_queue.get())
                closed_task = asyncio.create_task(session_state.closed_event.wait())
                done, pending = await asyncio.wait(
                    {queue_task, closed_task},
                    timeout=15.0,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                    with contextlib.suppress(BaseException):
                        await p
                if not done:
                    yield ": keepalive\n\n"
                    continue
                if closed_task in done:
                    break
                if queue_task in done:
                    payload = queue_task.result()
                    yield f"event: message\ndata: {payload}\n\n"

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Mcp-Session-Id": session_id,
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
                "Cache-Control": "no-cache",
            },
        )

    @app.delete("/mcp")
    async def mcp_delete(request: Request) -> Response:
        header_err = await _validate_mcp_headers(request)
        if header_err is not None:
            return header_err

        session_id = request.headers.get("mcp-session-id")
        if not session_id:
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Session-Id header"},
            )
        if not mcp_sessions.terminate(session_id):
            return JSONResponse(
                status_code=404,
                content={"detail": "Unknown or expired Mcp-Session-Id"},
            )
        return Response(status_code=204)

    @app.websocket("/ws/audio")
    async def ws_audio(websocket: WebSocket) -> None:
        await _ensure_store_ready()
        token = _extract_bearer_token(websocket.headers)
        if token is None:
            token = websocket.query_params.get("token")
        if not await _is_authorized_token(token, cfg, active_orchestrator):
            await websocket.close(code=1008, reason="Unauthorized")
            return

        await websocket.accept()
        audio_remainder = b""
        try:
            while True:
                message = await websocket.receive()
                msg_type = message.get("type")
                if msg_type == "websocket.disconnect":
                    break

                raw_bytes = message.get("bytes")
                if raw_bytes is not None:
                    combined = audio_remainder + bytes(raw_bytes)
                    frames, audio_remainder = slice_pcm_frames(combined, INPUT_FRAME_BYTES)
                    for frame in frames:
                        await active_orchestrator.handle_user_audio_frame(
                            frame,
                            origin=ConfirmationOrigin.ANDROID_MIC,
                        )
                    available = active_orchestrator.ring_buffer.available_bytes()
                    if available > 0:
                        chunk_size = min(available, OUTPUT_FRAME_BYTES * 5)
                        out_pcm = active_orchestrator.ring_buffer.read(chunk_size)
                        if out_pcm:
                            await websocket.send_bytes(out_pcm)
                    continue

                raw_text = message.get("text")
                if raw_text is not None:
                    try:
                        event = json.loads(raw_text)
                    except json.JSONDecodeError:
                        await websocket.send_text(
                            json.dumps({"type": "error", "message": "Invalid JSON control frame"})
                        )
                        continue
                    if not isinstance(event, dict):
                        continue
                    ev_type = event.get("type")
                    if ev_type == "barge_in":
                        await active_orchestrator.trigger_manual_barge_in()
                        await websocket.send_text(
                            json.dumps(
                                {
                                    "type": "barge_in_ack",
                                    "generationId": active_orchestrator.fsm.generation_id,
                                }
                            )
                        )
                    elif ev_type == "context_update":
                        await active_orchestrator.push_context_update(
                            foreground_process=event.get("foregroundProcess"),
                            foreground_window_title=event.get("foregroundWindowTitle"),
                            focus_mode_active=bool(event.get("focusModeActive", False)),
                        )
                        await websocket.send_text(json.dumps({"type": "context_update_ack"}))
                    elif ev_type == "transcript":
                        text_val = str(event.get("text") or "")
                        handled = await active_orchestrator.handle_user_transcript(
                            text_val,
                            origin=ConfirmationOrigin.ANDROID_MIC,
                        )
                        await websocket.send_text(
                            json.dumps({"type": "transcript_ack", "handled": handled})
                        )
                    elif ev_type == "ping":
                        await websocket.send_text(
                            json.dumps({"type": "pong", "ts": time.time()})
                        )
        except WebSocketDisconnect:
            _LOGGER.info("ws_audio.disconnected")
        except Exception as exc:
            _LOGGER.warning("ws_audio.error", error=str(exc))

    return app
