"""Linux native MCP spoke package for OMNI-VOICE."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from omni_mcp_linux.dbus_bridge import (
    LinuxDbusBridge,
    LinuxNotificationObserver,
    LinuxToolError,
)
from omni_mcp_linux.input_control import (
    DisplaySessionType,
    LinuxInputController,
    LinuxUiNodeSnapshot,
    LinuxWindowSnapshot,
    detect_display_server,
)
from omni_mcp_linux.screen_capture import LinuxScreenCaptureService, ScreenCaptureService
from omni_mcp_linux.system_control import LinuxSystemController

if TYPE_CHECKING:
    from omni_mcp_linux.server import (
        LinuxMcpServer,
        call_tool,
        create_server,
        handle_jsonrpc_request,
        main,
    )

_SERVER_EXPORTS: frozenset[str] = frozenset(
    {"LinuxMcpServer", "call_tool", "create_server", "handle_jsonrpc_request", "main"}
)


def __getattr__(name: str) -> Any:
    if name in _SERVER_EXPORTS:
        server_mod = importlib.import_module("omni_mcp_linux.server")
        return getattr(server_mod, name)
    raise AttributeError(f"module 'omni_mcp_linux' has no attribute {name!r}")


__all__ = [
    "DisplaySessionType",
    "LinuxDbusBridge",
    "LinuxInputController",
    "LinuxMcpServer",
    "LinuxNotificationObserver",
    "LinuxScreenCaptureService",
    "LinuxSystemController",
    "LinuxToolError",
    "LinuxUiNodeSnapshot",
    "LinuxWindowSnapshot",
    "ScreenCaptureService",
    "call_tool",
    "create_server",
    "detect_display_server",
    "handle_jsonrpc_request",
    "main",
]
