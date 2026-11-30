"""Windows native MCP spoke package for OMNI-VOICE."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from omni_mcp_windows.navigation import WindowsNavigationController
from omni_mcp_windows.notifications import WindowsNotificationObserver
from omni_mcp_windows.screen_capture import ScreenCaptureService
from omni_mcp_windows.screen_intelligence import WindowsScreenIntelligenceController
from omni_mcp_windows.system_control import WindowsSystemController
from omni_mcp_windows.uia_control import (
    UiNodeSnapshot,
    WindowSnapshot,
    WindowsToolError,
    WindowsUiaController,
)

if TYPE_CHECKING:
    from omni_mcp_windows.server import (
        WindowsMcpServer,
        call_tool,
        create_server,
        handle_jsonrpc_request,
        main,
    )

_SERVER_EXPORTS: frozenset[str] = frozenset(
    {"WindowsMcpServer", "call_tool", "create_server", "handle_jsonrpc_request", "main"}
)


def __getattr__(name: str) -> Any:
    if name in _SERVER_EXPORTS:
        server_mod = importlib.import_module("omni_mcp_windows.server")
        return getattr(server_mod, name)
    raise AttributeError(f"module 'omni_mcp_windows' has no attribute {name!r}")


__all__ = [
    "ScreenCaptureService",
    "UiNodeSnapshot",
    "WindowSnapshot",
    "WindowsMcpServer",
    "WindowsNavigationController",
    "WindowsNotificationObserver",
    "WindowsScreenIntelligenceController",
    "WindowsSystemController",
    "WindowsToolError",
    "WindowsUiaController",
    "call_tool",
    "create_server",
    "handle_jsonrpc_request",
    "main",
]
