"""Windows native MCP JSON-RPC 2.0 stdio server implementing all 21 SCHEMAS.json tools."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from collections.abc import Awaitable, Callable
from typing import Any, BinaryIO

import mcp.types as mtypes
import structlog
from mcp.server.lowlevel import Server
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server
from pydantic import BaseModel, ValidationError
from security_policy import PrivacyFilter
from shared_contracts.mcp_types import (
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
)
from shared_contracts.parity import (
    CONTRACT_VERSION,
    MCP_PROTOCOL_VERSION,
    inline_schema_defs,
)
from shared_contracts.security_types import OsPlatform
from shared_contracts.tool_schemas import (
    TOOL_REGISTRY,
    AppFocusInput,
    AppLaunchInput,
    BrowserControlInput,
    ClipboardManageInput,
    FileSearchInput,
    InputDictateInput,
    InputScrollInput,
    InputShortcutInput,
    NewsBriefingInput,
    NotificationsReadInput,
    NotificationsTriageInput,
    ScreenCaptureSafeInput,
    ScreenFindTextInput,
    ShellSafeRunInput,
    SystemControlCenterInput,
    SystemMediaInput,
    SystemPowerInput,
    SystemVolumeBrightnessInput,
    ToolSpec,
    UiClickInput,
    UiInspectInput,
    UiSearchInput,
)
from workers.news_briefing import NewsBriefingWorker, SpokeSecuritySync, SsrfBlockedError

from omni_mcp_windows.browser_control import WindowsBrowserController
from omni_mcp_windows.control_center import WindowsControlCenterController
from omni_mcp_windows.dictation import WindowsDictationController
from omni_mcp_windows.navigation import WindowsNavigationController
from omni_mcp_windows.notifications import WindowsNotificationObserver
from omni_mcp_windows.screen_capture import ScreenCaptureService
from omni_mcp_windows.screen_intelligence import WindowsScreenIntelligenceController
from omni_mcp_windows.system_control import WindowsSystemController
from omni_mcp_windows.uia_control import WindowsToolError, WindowsUiaController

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


def configure_stderr_logging() -> None:
    """Configure structlog and stdlib logging strictly to sys.stderr (never stdout)."""
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stderr,
        level=logging.INFO,
        force=True,
    )
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )


_dereference_json_schema = inline_schema_defs


class WindowsMcpServer:
    """Contract-parity Windows MCP server exposing both MCP SDK Server and JSON-RPC stdio."""

    def __init__(
        self,
        *,
        uia_controller: WindowsUiaController | None = None,
        system_controller: WindowsSystemController | None = None,
        notification_observer: WindowsNotificationObserver | None = None,
        screen_capture_service: ScreenCaptureService | None = None,
        news_worker: NewsBriefingWorker | None = None,
        browser_controller: WindowsBrowserController | None = None,
        dictation_controller: WindowsDictationController | None = None,
        navigation_controller: WindowsNavigationController | None = None,
        screen_intelligence: WindowsScreenIntelligenceController | None = None,
        control_center_controller: WindowsControlCenterController | None = None,
        settings_db_path: str | None = None,
    ) -> None:
        resolved_settings_db = settings_db_path or os.environ.get("OMNI_SQLITE_DB_PATH") or None
        self._shared_privacy_filter = PrivacyFilter()
        self._security_sync = SpokeSecuritySync(resolved_settings_db)
        self._uia = uia_controller or WindowsUiaController(
            privacy_filter=self._shared_privacy_filter
        )
        self._sys = system_controller or WindowsSystemController()
        self._notifications = notification_observer or WindowsNotificationObserver()
        self._screen = screen_capture_service or ScreenCaptureService(
            privacy_filter=self._shared_privacy_filter
        )
        self._news = news_worker or NewsBriefingWorker(settings_db_path=resolved_settings_db)
        self._browser = browser_controller or WindowsBrowserController(
            privacy_filter=self._shared_privacy_filter
        )
        self._dictation = dictation_controller or WindowsDictationController(
            privacy_filter=self._shared_privacy_filter
        )
        self._navigation = navigation_controller or WindowsNavigationController(
            privacy_filter=self._shared_privacy_filter
        )
        self._screen_intel = screen_intelligence or WindowsScreenIntelligenceController(
            privacy_filter=self._shared_privacy_filter
        )
        self._control_center = control_center_controller or WindowsControlCenterController()
        if uia_controller is None:
            self._uia.set_ocr_click_fallback(self._screen_intel.click_unresolved_label_via_ocr)

        self._handlers: dict[str, Callable[[Any], Awaitable[BaseModel]]] = {
            "app.launch": self._handle_app_launch,
            "app.focus": self._handle_app_focus,
            "system.media": self._handle_system_media,
            "system.power": self._handle_system_power,
            "system.volume_brightness": self._handle_volume_brightness,
            "ui.inspect": self._handle_ui_inspect,
            "ui.click": self._handle_ui_click,
            "clipboard.manage": self._handle_clipboard_manage,
            "notifications.read": self._handle_notifications_read,
            "notifications.triage": self._handle_notifications_triage,
            "news.briefing": self._handle_news_briefing,
            "file.search": self._handle_file_search,
            "screen.capture_safe": self._handle_screen_capture,
            "shell.safe_run": self._handle_shell_safe_run,
            "browser.control": self._handle_browser_control,
            "input.dictate": self._handle_input_dictate,
            "input.shortcut": self._handle_input_shortcut,
            "input.scroll": self._handle_input_scroll,
            "screen.find_text": self._handle_screen_find_text,
            "ui.search": self._handle_ui_search,
            "system.control_center": self._handle_system_control_center,
        }
        self._mcp_server: Server[Any] = self._build_mcp_server()

    async def _handle_app_launch(self, args: AppLaunchInput) -> BaseModel:
        return await self._uia.app_launch(args)

    async def _handle_app_focus(self, args: AppFocusInput) -> BaseModel:
        return await self._uia.app_focus(args)

    async def _handle_system_media(self, args: SystemMediaInput) -> BaseModel:
        return await self._sys.system_media(args)

    async def _handle_system_power(self, args: SystemPowerInput) -> BaseModel:
        return await self._sys.system_power(args)

    async def _handle_volume_brightness(self, args: SystemVolumeBrightnessInput) -> BaseModel:
        return await self._sys.system_volume_brightness(args)

    async def _handle_ui_inspect(self, args: UiInspectInput) -> BaseModel:
        return await self._uia.ui_inspect(args)

    async def _handle_ui_click(self, args: UiClickInput) -> BaseModel:
        return await self._uia.ui_click(args)

    async def _handle_clipboard_manage(self, args: ClipboardManageInput) -> BaseModel:
        return await self._sys.clipboard_manage(args)

    async def _handle_notifications_read(self, args: NotificationsReadInput) -> BaseModel:
        return await self._notifications.read_notifications(args)

    async def _handle_notifications_triage(self, args: NotificationsTriageInput) -> BaseModel:
        return await self._notifications.triage_notifications(args)

    async def _handle_news_briefing(self, args: NewsBriefingInput) -> BaseModel:
        return await self._news.get_briefing(
            category=args.category,
            max_items=args.max_items,
            force_refresh=args.force_refresh,
        )

    async def _handle_file_search(self, args: FileSearchInput) -> BaseModel:
        return await self._sys.file_search(args)

    async def _handle_screen_capture(self, args: ScreenCaptureSafeInput) -> BaseModel:
        return await self._screen.capture_safe(args)

    async def _handle_shell_safe_run(self, args: ShellSafeRunInput) -> BaseModel:
        return await self._sys.shell_safe_run(args)

    async def _handle_browser_control(self, args: BrowserControlInput) -> BaseModel:
        return await self._browser.execute(args)

    async def _handle_input_dictate(self, args: InputDictateInput) -> BaseModel:
        return await self._dictation.dictate(args)

    async def _handle_input_shortcut(self, args: InputShortcutInput) -> BaseModel:
        return await self._navigation.input_shortcut(args)

    async def _handle_input_scroll(self, args: InputScrollInput) -> BaseModel:
        return await self._navigation.input_scroll(args)

    async def _handle_screen_find_text(self, args: ScreenFindTextInput) -> BaseModel:
        return await self._screen_intel.screen_find_text(args)

    async def _handle_ui_search(self, args: UiSearchInput) -> BaseModel:
        return await self._screen_intel.ui_search(args)

    async def _handle_system_control_center(self, args: SystemControlCenterInput) -> BaseModel:
        return await self._control_center.execute(args)

    @property
    def mcp_server(self) -> Server[Any]:
        """Return the underlying mcp.server.lowlevel.Server instance."""
        return self._mcp_server

    def _build_mcp_server(self) -> Server[Any]:
        async def _on_list_tools(
            _ctx: Any, _params: mtypes.PaginatedRequestParams | None
        ) -> mtypes.ListToolsResult:
            tools = [
                mtypes.Tool(
                    name=spec.name,
                    description=spec.description,
                    input_schema=_dereference_json_schema(
                        spec.input_model.model_json_schema(by_alias=True)
                    ),
                    output_schema=_dereference_json_schema(
                        spec.output_model.model_json_schema(by_alias=True)
                    ),
                )
                for spec in TOOL_REGISTRY.values()
            ]
            return mtypes.ListToolsResult(tools=tools)

        async def _on_call_tool(
            _ctx: Any, params: mtypes.CallToolRequestParams
        ) -> mtypes.CallToolResult:
            envelope = await self.call_tool(params.name, dict(params.arguments or {}))
            dumped = envelope.model_dump(by_alias=True)
            structured = envelope.data if envelope.ok else dumped
            return mtypes.CallToolResult(
                content=[mtypes.TextContent(type="text", text=json.dumps(dumped))],
                structured_content=structured,
                is_error=not envelope.ok,
            )

        return Server(
            "omni-mcp-windows",
            version=CONTRACT_VERSION,
            on_list_tools=_on_list_tools,
            on_call_tool=_on_call_tool,
        )

    async def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool descriptors for all 16 canonical OMNI-VOICE tools."""
        result: list[dict[str, Any]] = []
        for spec in TOOL_REGISTRY.values():
            result.append(
                {
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": _dereference_json_schema(
                        spec.input_model.model_json_schema(by_alias=True)
                    ),
                    "outputSchema": _dereference_json_schema(
                        spec.output_model.model_json_schema(by_alias=True)
                    ),
                }
            )
        return result

    def _build_error_envelope(
        self,
        spec: ToolSpec | None,
        tool_name: str,
        start_perf: float,
        error: ToolError,
    ) -> ToolResultEnvelope:
        from shared_contracts.security_types import SchedulingPolicy, SecurityTier

        latency_ms = max(0.0, round((time.perf_counter() - start_perf) * 1000.0, 3))
        return ToolResultEnvelope(
            ok=False,
            tool_name=tool_name,
            platform=OsPlatform.WINDOWS,
            security_tier=spec.security_tier if spec is not None else SecurityTier.TIER_3,
            scheduling=(
                spec.default_scheduling if spec is not None else SchedulingPolicy.WHEN_IDLE
            ),
            latency_ms=latency_ms,
            quarantined=False,
            data=None,
            error=error,
            confirmation_challenge=None,
        )

    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> ToolResultEnvelope:
        """Validate arguments, dispatch to Windows spoke handler, and return ToolResultEnvelope."""
        start_perf = time.perf_counter()
        spec = TOOL_REGISTRY.get(tool_name)
        if spec is None or tool_name not in self._handlers:
            return self._build_error_envelope(
                None,
                tool_name,
                start_perf,
                ToolError(
                    code=ToolErrorCode.VALIDATION_ERROR,
                    message=f"Unknown tool '{tool_name}'",
                    retryable=False,
                ),
            )

        raw_args = dict(arguments or {})
        await self._security_sync.sync(
            privacy_filter=self._shared_privacy_filter,
            on_custom_apps=self._uia.set_custom_allowlist,
        )
        try:
            parsed_input = spec.input_model.model_validate(raw_args)
        except ValidationError as exc:
            err_code = (
                ToolErrorCode.POLICY_TIER_3_BLOCKED
                if tool_name == "shell.safe_run"
                else ToolErrorCode.VALIDATION_ERROR
            )
            return self._build_error_envelope(
                spec,
                tool_name,
                start_perf,
                ToolError(
                    code=err_code,
                    message=f"Input validation failed: {exc}"[:1000],
                    retryable=False,
                ),
            )

        try:
            output_model = await self._handlers[tool_name](parsed_input)
            validated_output = spec.output_model.model_validate(
                output_model.model_dump(by_alias=True)
            )
        except WindowsToolError as exc:
            return self._build_error_envelope(
                spec,
                tool_name,
                start_perf,
                ToolError(
                    code=exc.code,
                    message=exc.message[:1000],
                    retryable=exc.retryable,
                    remediation_hint=exc.remediation_hint,
                ),
            )
        except SsrfBlockedError as exc:
            return self._build_error_envelope(
                spec,
                tool_name,
                start_perf,
                ToolError(
                    code=ToolErrorCode.POLICY_TIER_3_BLOCKED,
                    message=str(exc)[:1000],
                    retryable=False,
                ),
            )
        except Exception as exc:
            return self._build_error_envelope(
                spec,
                tool_name,
                start_perf,
                ToolError(
                    code=ToolErrorCode.INTERNAL_ERROR,
                    message=f"Internal execution error: {exc}"[:1000],
                    retryable=False,
                ),
            )

        latency_ms = max(0.0, round((time.perf_counter() - start_perf) * 1000.0, 3))
        return ToolResultEnvelope(
            ok=True,
            tool_name=tool_name,
            platform=OsPlatform.WINDOWS,
            security_tier=spec.security_tier,
            scheduling=spec.default_scheduling,
            latency_ms=latency_ms,
            quarantined=tool_name in _QUARANTINED_TOOLS,
            data=validated_output.model_dump(by_alias=True),
            error=None,
            confirmation_challenge=None,
        )

    async def handle_jsonrpc_request(
        self, raw_request: dict[str, Any] | str
    ) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request/notification dict or JSON line."""
        req_id: str | int | None = None
        try:
            raw_obj: Any = (
                json.loads(raw_request) if isinstance(raw_request, str) else raw_request
            )
        except ValueError as exc:
            resp = JsonRpcResponse(
                id=None,
                error=JsonRpcError(code=-32700, message=f"Parse error: {exc}"),
            )
            return resp.model_dump(exclude_none=True)

        if not isinstance(raw_obj, dict):
            resp = JsonRpcResponse(
                id=None,
                error=JsonRpcError(
                    code=-32600,
                    message="Invalid Request: JSON-RPC payload must be an object",
                ),
            )
            return resp.model_dump(exclude_none=True)
        payload: dict[str, Any] = dict(raw_obj)

        req_id_raw = payload.get("id")
        if isinstance(req_id_raw, (str, int)) and not isinstance(req_id_raw, bool):
            req_id = req_id_raw

        method = payload.get("method")
        if not isinstance(method, str):
            resp = JsonRpcResponse(
                id=req_id,
                error=JsonRpcError(code=-32600, message="Invalid Request: missing method"),
            )
            return resp.model_dump(exclude_none=True)

        # JSON-RPC notification (no id) such as notifications/initialized emits no response.
        if "id" not in payload or payload["id"] is None:
            return None

        try:
            rpc_req = JsonRpcRequest.model_validate(
                {
                    "jsonrpc": payload.get("jsonrpc", "2.0"),
                    "id": req_id,
                    "method": method,
                    "params": payload.get("params") or {},
                }
            )
        except ValidationError as exc:
            resp = JsonRpcResponse(
                id=req_id,
                error=JsonRpcError(code=-32600, message=f"Invalid Request: {exc}"),
            )
            return resp.model_dump(exclude_none=True)

        if rpc_req.method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "omni-mcp-windows", "version": CONTRACT_VERSION},
            }
            return JsonRpcResponse(id=rpc_req.id, result=result).model_dump(exclude_none=True)

        if rpc_req.method == "ping":
            return JsonRpcResponse(id=rpc_req.id, result={}).model_dump(exclude_none=True)

        if rpc_req.method == "tools/list":
            tools = await self.list_tools()
            return JsonRpcResponse(id=rpc_req.id, result={"tools": tools}).model_dump(
                exclude_none=True
            )

        if rpc_req.method == "tools/call":
            tool_name = rpc_req.params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return JsonRpcResponse(
                    id=rpc_req.id,
                    error=JsonRpcError(code=-32602, message="Invalid params: missing tool 'name'"),
                ).model_dump(exclude_none=True)
            arguments = rpc_req.params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return JsonRpcResponse(
                    id=rpc_req.id,
                    error=JsonRpcError(
                        code=-32602, message="Invalid params: 'arguments' must be an object"
                    ),
                ).model_dump(exclude_none=True)

            envelope = await self.call_tool(tool_name, arguments)
            dumped = envelope.model_dump(by_alias=True)
            structured = envelope.data if envelope.ok else dumped
            call_result: dict[str, Any] = {
                "content": [{"type": "text", "text": json.dumps(dumped)}],
                "structuredContent": structured,
                "isError": not envelope.ok,
            }
            return JsonRpcResponse(id=rpc_req.id, result=call_result).model_dump(exclude_none=True)

        return JsonRpcResponse(
            id=rpc_req.id,
            error=JsonRpcError(code=-32601, message=f"Method not found: {rpc_req.method}"),
        ).model_dump(exclude_none=True)

    async def serve_stdio(
        self,
        *,
        stdin_stream: BinaryIO | None = None,
        stdout_stream: BinaryIO | None = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 over stdin/stdout until EOF."""
        in_stream = stdin_stream or sys.stdin.buffer
        out_stream = stdout_stream or sys.stdout.buffer
        try:
            while True:
                raw_line = await asyncio.to_thread(in_stream.readline)
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                response = await self.handle_jsonrpc_request(line)
                if response is not None:
                    encoded = (json.dumps(response) + "\n").encode("utf-8")
                    await asyncio.to_thread(out_stream.write, encoded)
                    await asyncio.to_thread(out_stream.flush)
        finally:
            await self._news.close()

    async def run_mcp_sdk_stdio(self) -> None:
        """Run the registered mcp.server.lowlevel.Server via official mcp stdio_server."""
        init_opts: InitializationOptions = self._mcp_server.create_initialization_options()
        try:
            async with stdio_server() as (read_stream, write_stream):
                await self._mcp_server.run(read_stream, write_stream, init_opts)
        finally:
            await self._news.close()


_DEFAULT_SERVER: WindowsMcpServer | None = None


def create_server() -> WindowsMcpServer:
    """Construct a fresh WindowsMcpServer instance."""
    return WindowsMcpServer()


def _get_default_server() -> WindowsMcpServer:
    global _DEFAULT_SERVER
    if _DEFAULT_SERVER is None:
        _DEFAULT_SERVER = WindowsMcpServer()
    return _DEFAULT_SERVER


async def call_tool(
    tool_name: str, arguments: dict[str, Any] | None = None
) -> ToolResultEnvelope:
    """Dispatch a single tool call against the default WindowsMcpServer instance."""
    return await _get_default_server().call_tool(tool_name, arguments)


async def handle_jsonrpc_request(request: dict[str, Any] | str) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 request against the default WindowsMcpServer instance."""
    return await _get_default_server().handle_jsonrpc_request(request)


def main() -> None:
    """Entrypoint for `python -m omni_mcp_windows.server` over MCP JSON-RPC 2.0 stdio."""
    raw_stdout = sys.stdout.buffer
    sys.stdout = sys.stderr
    configure_stderr_logging()
    server = create_server()
    asyncio.run(server.serve_stdio(stdout_stream=raw_stdout))


if __name__ == "__main__":
    main()
