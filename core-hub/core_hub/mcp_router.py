"""Universal MCP Router supporting In-Process, stdio, and Streamable HTTP (/mcp) spokes."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import ssl
import sys
import time
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx2
import mcp
import mcp.types as mcp_types
import structlog
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from pydantic import ValidationError
from shared_contracts import (
    MCP_PROTOCOL_VERSION,
    TOOL_REGISTRY,
    OsPlatform,
    SchedulingPolicy,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
)

_LOGGER = structlog.get_logger(__name__)

ToolHandler = Callable[[dict[str, Any]], ToolResultEnvelope | Awaitable[ToolResultEnvelope]]


@runtime_checkable
class McpSpokeTransport(Protocol):
    """Transport protocol implemented by local, stdio, and Streamable HTTP MCP spokes."""

    @property
    def platform(self) -> OsPlatform: ...

    async def list_tools(self) -> list[dict[str, Any]]: ...

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ToolResultEnvelope: ...

    async def close(self) -> None: ...


def _error_envelope(
    *,
    tool_name: str,
    platform: OsPlatform,
    code: ToolErrorCode,
    message: str,
    retryable: bool,
    latency_ms: float = 0.0,
    scheduling: SchedulingPolicy = SchedulingPolicy.WHEN_IDLE,
    security_tier: SecurityTier = SecurityTier.TIER_1,
) -> ToolResultEnvelope:
    return ToolResultEnvelope(
        ok=False,
        tool_name=tool_name,
        platform=platform,
        security_tier=security_tier,
        scheduling=scheduling,
        latency_ms=max(0.0, latency_ms),
        quarantined=False,
        data=None,
        error=ToolError(code=code, message=message[:1000], retryable=retryable),
    )


_QUARANTINED_TOOLS: frozenset[str] = frozenset(
    {
        "ui.inspect",
        "clipboard.manage",
        "notifications.read",
        "notifications.triage",
        "news.briefing",
        "shell.safe_run",
    }
)


def _extract_envelope_from_mcp_result(
    result: mcp_types.CallToolResult,
    *,
    tool_name: str,
    platform: OsPlatform,
    latency_ms: float,
) -> ToolResultEnvelope:
    spec = TOOL_REGISTRY.get(tool_name)
    default_sched = spec.default_scheduling if spec else SchedulingPolicy.WHEN_IDLE
    default_tier = spec.security_tier if spec else SecurityTier.TIER_1

    structured_candidate: Any = None
    if result.structured_content is not None:
        sc = result.structured_content
        structured_candidate = sc.get("toolResult", sc) if isinstance(sc, dict) else sc
        if isinstance(structured_candidate, dict):
            try:
                return ToolResultEnvelope.model_validate(structured_candidate)
            except ValidationError as exc:
                _LOGGER.debug("mcp_router.structured_envelope_fallback", error=str(exc))

    for item in result.content:
        if isinstance(item, mcp_types.TextContent):
            try:
                parsed = json.loads(item.text)
            except json.JSONDecodeError:
                continue
            text_candidate = (
                parsed.get("toolResult", parsed) if isinstance(parsed, dict) else parsed
            )
            if isinstance(text_candidate, dict):
                try:
                    return ToolResultEnvelope.model_validate(text_candidate)
                except ValidationError as exc:
                    _LOGGER.debug("mcp_router.text_envelope_fallback", error=str(exc))

    if result.is_error:
        text_msg = "; ".join(
            item.text for item in result.content if isinstance(item, mcp_types.TextContent)
        )
        return _error_envelope(
            tool_name=tool_name,
            platform=platform,
            code=ToolErrorCode.INTERNAL_ERROR,
            message=text_msg or "Remote MCP spoke returned an error without ToolResultEnvelope",
            retryable=False,
            latency_ms=latency_ms,
            scheduling=default_sched,
            security_tier=default_tier,
        )

    data_payload = structured_candidate if isinstance(structured_candidate, dict) else {}
    return ToolResultEnvelope(
        ok=True,
        tool_name=tool_name,
        platform=platform,
        security_tier=default_tier,
        scheduling=default_sched,
        latency_ms=latency_ms,
        quarantined=tool_name in _QUARANTINED_TOOLS,
        data=data_payload,
    )


class LocalInProcessTransport:
    """In-process MCP spoke transport for deterministic testing and local worker dispatch."""

    def __init__(self, platform: OsPlatform = OsPlatform.WINDOWS) -> None:
        self._platform = platform
        self._handlers: dict[str, ToolHandler] = {}

    @property
    def platform(self) -> OsPlatform:
        """Target OS platform represented by this in-process spoke."""
        return self._platform

    def register_tool(self, tool_name: str, handler: ToolHandler) -> None:
        """Register a sync or async handler returning ToolResultEnvelope for tool_name."""
        self._handlers[tool_name] = handler

    async def list_tools(self) -> list[dict[str, Any]]:
        """List registered tool metadata entries."""
        names = list(self._handlers.keys()) if self._handlers else list(TOOL_REGISTRY.keys())
        tools: list[dict[str, Any]] = []
        for name in names:
            spec = TOOL_REGISTRY.get(name)
            tools.append(
                {
                    "name": name,
                    "description": spec.description if spec else name,
                }
            )
        return tools

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ToolResultEnvelope:
        """Invoke a registered local tool handler cleanly."""
        t0 = time.perf_counter()
        handler = self._handlers.get(tool_name)
        if handler is None:
            return _error_envelope(
                tool_name=tool_name,
                platform=self._platform,
                code=ToolErrorCode.TARGET_NOT_FOUND,
                message=f"Tool '{tool_name}' not registered on {self._platform.value} spoke",
                retryable=False,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        try:
            maybe_coro = handler(arguments)
            if inspect.isawaitable(maybe_coro):
                return await maybe_coro
            return maybe_coro
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return _error_envelope(
                tool_name=tool_name,
                platform=self._platform,
                code=ToolErrorCode.INTERNAL_ERROR,
                message=f"Local spoke exception: {exc}",
                retryable=False,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

    async def close(self) -> None:
        """Release registered local handlers."""
        self._handlers.clear()


class _ManagedMcpClientSessionBase:
    """Task-confined lifecycle owner for anyio-based MCP client transports."""

    def __init__(
        self,
        platform: OsPlatform,
        stream_factory: Callable[[], AbstractAsyncContextManager[tuple[Any, Any]]],
    ) -> None:
        self._platform = platform
        self._stream_factory = stream_factory
        self._session: mcp.ClientSession | None = None
        self._runner_task: asyncio.Task[None] | None = None
        self._ready_event: asyncio.Event | None = None
        self._stop_event: asyncio.Event | None = None
        self._startup_error: BaseException | None = None
        self._connect_lock = asyncio.Lock()

    @property
    def platform(self) -> OsPlatform:
        """OS platform served by this MCP spoke client."""
        return self._platform

    async def _run_transport_session(
        self,
        ready: asyncio.Event,
        stop: asyncio.Event,
    ) -> None:
        try:
            async with (
                self._stream_factory() as (read_stream, write_stream),
                mcp.ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                self._session = session
                ready.set()
                await stop.wait()
        finally:
            self._session = None

    async def connect(self) -> None:
        """Start the transport owner task and initialize the MCP ClientSession."""
        async with self._connect_lock:
            if (
                self._session is not None
                and self._runner_task is not None
                and not self._runner_task.done()
            ):
                return
            ready = asyncio.Event()
            stop = asyncio.Event()
            self._ready_event = ready
            self._stop_event = stop
            self._startup_error = None

            async def _owner() -> None:
                try:
                    await self._run_transport_session(ready, stop)
                except BaseException as exc:
                    self._startup_error = exc
                    ready.set()

            self._runner_task = asyncio.create_task(_owner())
            try:
                await ready.wait()
            except BaseException:
                stop.set()
                task = self._runner_task
                self._runner_task = None
                self._session = None
                self._stop_event = None
                self._ready_event = None
                if task is not None and not task.done():
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await asyncio.wait_for(task, timeout=2.0)
                raise
            if self._startup_error is not None:
                task = self._runner_task
                self._runner_task = None
                self._session = None
                with contextlib.suppress(BaseException):
                    await task
                raise self._startup_error

    async def _ensure_connected(self) -> mcp.ClientSession:
        if self._session is None or self._runner_task is None or self._runner_task.done():
            await self.connect()
        if self._session is None:
            raise RuntimeError("MCP ClientSession failed to initialize")
        return self._session

    async def list_tools(self) -> list[dict[str, Any]]:
        """Query available tools from the remote/child MCP spoke."""
        session = await self._ensure_connected()
        result = await session.list_tools()
        return [tool.model_dump(by_alias=True, exclude_none=True) for tool in result.tools]

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ToolResultEnvelope:
        """Invoke a tool over the active MCP ClientSession."""
        t0 = time.perf_counter()
        session = await self._ensure_connected()
        try:
            result = await session.call_tool(tool_name, arguments)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return _error_envelope(
                tool_name=tool_name,
                platform=self._platform,
                code=ToolErrorCode.INTERNAL_ERROR,
                message=f"MCP transport error: {exc}",
                retryable=True,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return _extract_envelope_from_mcp_result(
            result,
            tool_name=tool_name,
            platform=self._platform,
            latency_ms=latency_ms,
        )

    async def close(self) -> None:
        """Gracefully terminate the MCP ClientSession inside its owner task."""
        async with self._connect_lock:
            if self._stop_event is not None:
                self._stop_event.set()
            task = self._runner_task
            if task is not None:
                if not task.done():
                    try:
                        await asyncio.wait_for(asyncio.shield(task), timeout=3.0)
                    except (TimeoutError, BaseException):
                        task.cancel()
                        with contextlib.suppress(BaseException):
                            await asyncio.wait_for(task, timeout=2.0)
                else:
                    with contextlib.suppress(BaseException):
                        await task
            self._runner_task = None
            self._session = None
            self._ready_event = None
            self._stop_event = None


class StdioMcpSpokeClient(_ManagedMcpClientSessionBase):
    """MCP JSON-RPC 2.0 stdio client supervising same-host OS spoke processes."""

    def __init__(
        self,
        *,
        platform: OsPlatform,
        command: str,
        args: list[str] | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
    ) -> None:
        self._server_params = StdioServerParameters(
            command=command,
            args=list(args or ()),
            env=dict(env) if env is not None else None,
            cwd=cwd,
        )
        super().__init__(platform, self._open_stdio_streams)

    @contextlib.asynccontextmanager
    async def _open_stdio_streams(self) -> Any:
        async with stdio_client(self._server_params) as streams:
            yield streams


class StreamableHttpMcpClient(_ManagedMcpClientSessionBase):
    """MCP Streamable HTTP (2025-03-26) client for cross-device spokes over /mcp."""

    def __init__(
        self,
        *,
        url: str,
        bearer_token: str,
        platform: OsPlatform = OsPlatform.ANDROID,
        http_client: httpx2.AsyncClient | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        cleaned_url = url.strip()
        lowered = cleaned_url.lower().rstrip("/")
        if lowered.endswith("/sse") or "/sse/" in lowered:
            raise ValueError("Legacy HTTP+SSE transport is banned per OMNI-VOICE security policy")
        if not lowered.endswith("/mcp"):
            raise ValueError(f"Streamable HTTP endpoint must target '/mcp', got {url!r}")
        if not bearer_token.strip():
            raise ValueError("Bearer token must not be empty")

        self._url = cleaned_url
        self._bearer_token = bearer_token
        self._external_http_client = http_client
        self._ssl_context = ssl_context
        super().__init__(platform, self._open_http_streams)

    def _build_default_http_client(self) -> httpx2.AsyncClient:
        verify: bool | ssl.SSLContext = True
        if self._ssl_context is not None:
            verify = self._ssl_context
        elif self._url.lower().startswith("https://"):
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            verify = ctx
        return httpx2.AsyncClient(
            headers={
                "Authorization": f"Bearer {self._bearer_token}",
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            },
            verify=verify,
        )

    @contextlib.asynccontextmanager
    async def _open_http_streams(self) -> Any:
        client = self._external_http_client or self._build_default_http_client()
        owns_client = self._external_http_client is None
        try:
            async with streamable_http_client(
                self._url,
                http_client=client,
                terminate_on_close=True,
            ) as (read_stream, write_stream):
                yield (read_stream, write_stream)
        finally:
            if owns_client:
                await client.aclose()


_HOST_SPOKE_MODULES: dict[OsPlatform, tuple[str, str]] = {
    OsPlatform.WINDOWS: ("mcp-adapters/windows", "omni_mcp_windows.server"),
    OsPlatform.MACOS: ("mcp-adapters/macos", "omni_mcp_macos.server"),
    OsPlatform.LINUX: ("mcp-adapters/linux", "omni_mcp_linux.server"),
}


def build_host_stdio_spoke_client(
    platform: OsPlatform,
    *,
    repo_root: Path | None = None,
    sqlite_db_path: Path | str | None = None,
) -> StdioMcpSpokeClient | None:
    """Create a stdio MCP spoke client for the current host OS with workspace PYTHONPATH."""
    spec = _HOST_SPOKE_MODULES.get(platform)
    if spec is None:
        return None
    adapter_rel, module_name = spec
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    workspace_entries = [
        str(root / "shared-contracts"),
        str(root / "security-policy"),
        str(root / "audio-pipeline"),
        str(root / "core-hub"),
        str(root / "workers"),
        str(root / adapter_rel),
    ]
    existing_py = os.environ.get("PYTHONPATH", "")
    if existing_py:
        workspace_entries.append(existing_py)
    child_env = dict(os.environ)
    child_env["PYTHONPATH"] = os.pathsep.join(workspace_entries)
    child_env["PYTHONUNBUFFERED"] = "1"
    if sqlite_db_path is not None and str(sqlite_db_path) != ":memory:":
        child_env["OMNI_SQLITE_DB_PATH"] = str(Path(sqlite_db_path).resolve())
    return StdioMcpSpokeClient(
        platform=platform,
        command=sys.executable,
        args=["-u", "-m", module_name],
        env=child_env,
        cwd=str(root),
    )


class McpRouter:
    """Dispatches validated tool calls with timeouts, idempotent retries, and cancellation."""

    def __init__(
        self,
        *,
        max_idempotent_retries: int = 2,
        retry_base_delay_s: float = 0.05,
    ) -> None:
        self._spokes: dict[OsPlatform, McpSpokeTransport] = {}
        self._max_idempotent_retries = max(0, max_idempotent_retries)
        self._retry_base_delay_s = max(0.001, retry_base_delay_s)
        self._in_flight_tasks: dict[str, asyncio.Task[ToolResultEnvelope]] = {}
        self._cancelled_call_ids: dict[str, None] = {}

    def register_spoke(self, platform: OsPlatform, transport: McpSpokeTransport) -> None:
        """Register or replace an MCP spoke transport for a target platform."""
        self._spokes[platform] = transport

    def unregister_spoke(self, platform: OsPlatform) -> None:
        """Remove a registered spoke transport."""
        self._spokes.pop(platform, None)

    def get_spoke(self, platform: OsPlatform) -> McpSpokeTransport | None:
        """Look up the registered transport for a platform."""
        return self._spokes.get(platform)

    def registered_platforms(self) -> tuple[OsPlatform, ...]:
        """Return currently registered OS platform keys."""
        return tuple(self._spokes.keys())

    @property
    def active_call_ids(self) -> tuple[str, ...]:
        """Return currently active non-blocking call IDs."""
        return tuple(self._in_flight_tasks.keys())

    def is_call_active(self, call_id: str) -> bool:
        """Return True if call_id is currently executing."""
        task = self._in_flight_tasks.get(call_id)
        return task is not None and not task.done()

    def is_cancelled(self, call_id: str) -> bool:
        """Return True if call_id was explicitly cancelled via cancel_tool_call()."""
        return call_id in self._cancelled_call_ids

    def cancel_tool_call(self, call_id: str) -> bool:
        """Abort an in-flight tool call immediately upon cancellation signal."""
        self._cancelled_call_ids[call_id] = None
        while len(self._cancelled_call_ids) > 1024:
            self._cancelled_call_ids.pop(next(iter(self._cancelled_call_ids)))
        task = self._in_flight_tasks.get(call_id)
        if task is not None and not task.done():
            task.cancel()
            _LOGGER.info("mcp_router.tool_call_cancelled", call_id=call_id)
            return True
        return False

    async def _execute_with_timeout_and_retry(
        self,
        *,
        call_id: str,
        platform: OsPlatform,
        transport: McpSpokeTransport,
        tool_name: str,
        arguments: dict[str, Any],
        timeout_ms: int,
        idempotent: bool,
        scheduling: SchedulingPolicy,
        security_tier: SecurityTier,
    ) -> ToolResultEnvelope:
        max_attempts = (1 + self._max_idempotent_retries) if idempotent else 1
        last_result: ToolResultEnvelope | None = None

        for attempt in range(max_attempts):
            if call_id in self._cancelled_call_ids:
                raise asyncio.CancelledError(f"Tool call {call_id} cancelled")
            t0 = time.perf_counter()
            try:
                envelope = await asyncio.wait_for(
                    transport.call_tool(tool_name, arguments),
                    timeout=float(timeout_ms) / 1000.0,
                )
                if envelope.ok:
                    return envelope
                last_result = envelope
                should_retry = (
                    idempotent
                    and envelope.error is not None
                    and envelope.error.retryable
                    and attempt + 1 < max_attempts
                )
                if not should_retry:
                    return envelope
            except TimeoutError:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                last_result = _error_envelope(
                    tool_name=tool_name,
                    platform=platform,
                    code=ToolErrorCode.TIMEOUT,
                    message=f"Tool '{tool_name}' exceeded {timeout_ms} ms timeout",
                    retryable=idempotent,
                    latency_ms=elapsed_ms,
                    scheduling=scheduling,
                    security_tier=security_tier,
                )
                if not idempotent or attempt + 1 >= max_attempts:
                    return last_result
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                last_result = _error_envelope(
                    tool_name=tool_name,
                    platform=platform,
                    code=ToolErrorCode.INTERNAL_ERROR,
                    message=f"Spoke dispatch error: {exc}",
                    retryable=idempotent,
                    latency_ms=elapsed_ms,
                    scheduling=scheduling,
                    security_tier=security_tier,
                )
                if not idempotent or attempt + 1 >= max_attempts:
                    return last_result

            delay_s = self._retry_base_delay_s * float(2**attempt)
            await asyncio.sleep(delay_s)

        if last_result is None:
            return _error_envelope(
                tool_name=tool_name,
                platform=platform,
                code=ToolErrorCode.INTERNAL_ERROR,
                message="Tool dispatch exited without result",
                retryable=False,
                scheduling=scheduling,
                security_tier=security_tier,
            )
        return last_result

    async def dispatch(
        self,
        *,
        call_id: str,
        platform: OsPlatform,
        tool_name: str,
        arguments: dict[str, Any],
        scheduling: SchedulingPolicy | None = None,
        timeout_ms: int | None = None,
    ) -> ToolResultEnvelope:
        """Dispatch a policy-approved tool call to its OS spoke under per-tool timeout."""
        spec = TOOL_REGISTRY.get(tool_name)
        if spec is None:
            return _error_envelope(
                tool_name=tool_name,
                platform=platform,
                code=ToolErrorCode.VALIDATION_ERROR,
                message=f"Unknown universal tool: {tool_name!r}",
                retryable=False,
            )

        effective_sched = scheduling or spec.default_scheduling
        effective_timeout = timeout_ms if timeout_ms is not None else spec.timeout_ms
        transport = self._spokes.get(platform)
        if transport is None:
            return _error_envelope(
                tool_name=tool_name,
                platform=platform,
                code=ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
                message=f"No MCP spoke registered for platform '{platform.value}'",
                retryable=False,
                scheduling=effective_sched,
                security_tier=spec.security_tier,
            )

        if call_id in self._cancelled_call_ids:
            raise asyncio.CancelledError(f"Tool call {call_id} cancelled before dispatch")

        task = asyncio.create_task(
            self._execute_with_timeout_and_retry(
                call_id=call_id,
                platform=platform,
                transport=transport,
                tool_name=tool_name,
                arguments=arguments,
                timeout_ms=effective_timeout,
                idempotent=spec.idempotent,
                scheduling=effective_sched,
                security_tier=spec.security_tier,
            )
        )
        self._in_flight_tasks[call_id] = task
        try:
            return await task
        finally:
            if self._in_flight_tasks.get(call_id) is task:
                self._in_flight_tasks.pop(call_id, None)

    async def close(self) -> None:
        """Cancel all in-flight tool tasks and close registered spoke transports."""
        for call_id in list(self._in_flight_tasks.keys()):
            self.cancel_tool_call(call_id)
        for task in list(self._in_flight_tasks.values()):
            with contextlib.suppress(BaseException):
                await task
        self._in_flight_tasks.clear()
        for platform, spoke in list(self._spokes.items()):
            try:
                await spoke.close()
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning(
                    "mcp_router.spoke_close_failed",
                    platform=platform.value,
                    error=str(exc),
                )
