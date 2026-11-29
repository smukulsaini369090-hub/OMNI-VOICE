"""macOS native MCP spoke package for OMNI-VOICE."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from omni_mcp_macos.ax_bridge import (
    MacosAxController,
    MacosToolError,
    MacosUiNodeSnapshot,
    MacosWindowSnapshot,
)
from omni_mcp_macos.notifications import MacosNotificationObserver
from omni_mcp_macos.screen_capture import MacosScreenCaptureService, ScreenCaptureService
from omni_mcp_macos.system_control import MacosSystemController

if TYPE_CHECKING:
    from omni_mcp_macos.server import (
        MacosMcpServer,
        call_tool,
        create_server,
        handle_jsonrpc_request,
        main,
    )

_SERVER_EXPORTS: frozenset[str] = frozenset(
    {"MacosMcpServer", "call_tool", "create_server", "handle_jsonrpc_request", "main"}
)


def __getattr__(name: str) -> Any:
    if name in _SERVER_EXPORTS:
        server_mod = importlib.import_module("omni_mcp_macos.server")
        return getattr(server_mod, name)
    raise AttributeError(f"module 'omni_mcp_macos' has no attribute {name!r}")


__all__ = [
    "MacosAxController",
    "MacosMcpServer",
    "MacosNotificationObserver",
    "MacosScreenCaptureService",
    "MacosSystemController",
    "MacosToolError",
    "MacosUiNodeSnapshot",
    "MacosWindowSnapshot",
    "ScreenCaptureService",
    "call_tool",
    "create_server",
    "handle_jsonrpc_request",
    "main",
]
