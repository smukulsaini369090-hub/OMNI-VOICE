"""Pre-flight health check for OMNI-VOICE keys, Live models, Ollama, audio, and Windows MCP."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_WORKSPACE_PACKAGE_DIRS: tuple[Path, ...] = (
    _REPO_ROOT / "shared-contracts",
    _REPO_ROOT / "security-policy",
    _REPO_ROOT / "audio-pipeline",
    _REPO_ROOT / "core-hub",
    _REPO_ROOT / "workers",
    _REPO_ROOT / "mcp-adapters" / "windows",
)
for _pkg_dir in _WORKSPACE_PACKAGE_DIRS:
    _pkg_str = str(_pkg_dir)
    if _pkg_str not in sys.path:
        sys.path.insert(0, _pkg_str)

from audio_pipeline.acoustic_frontend import probe_audio_devices  # noqa: E402
from core_hub.config import HubSettings, load_clean_env  # noqa: E402
from core_hub.desktop_health import probe_interactive_desktop  # noqa: E402
from core_hub.key_manager import (  # noqa: E402
    ApiKeyManager,
    KeyHealthState,
    KeyProbeFn,
)
from core_hub.model_router import (  # noqa: E402
    AdaptiveModelRouter,
    ListModelsFn,
    OllamaTagsFn,
    default_fetch_ollama_tags,
)


def _subprocess_env() -> dict[str, str]:
    entries = [str(p) for p in _WORKSPACE_PACKAGE_DIRS]
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        entries.append(existing)
    return {**os.environ, "PYTHONPATH": os.pathsep.join(entries)}


async def _probe_windows_mcp_subprocess() -> dict[str, Any]:
    """Perform a live JSON-RPC stdio initialize + tools/list + status probe."""
    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "omni_mcp_windows.server",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(_REPO_ROOT),
            env=_subprocess_env(),
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": type(exc).__name__}

    if proc.stdin is None or proc.stdout is None:
        return {"ok": False, "error": "Windows MCP stdio pipes unavailable"}
    try:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "system.power", "arguments": {"action": "status"}},
            },
        ]
        for req in requests:
            proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        proc.stdin.close()

        responses: list[dict[str, Any]] = []
        for _ in range(3):
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=8.0)
            if not line:
                break
            responses.append(json.loads(line.decode("utf-8")))
        await asyncio.wait_for(proc.wait(), timeout=5.0)
    except Exception as exc:  # noqa: BLE001
        proc.kill()
        await proc.wait()
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    if len(responses) < 3:
        return {"ok": False, "error": f"Expected 3 JSON-RPC replies, got {len(responses)}"}

    tools_list = responses[1].get("result", {}).get("tools", [])
    power_resp = responses[2].get("result", {})
    return {
        "ok": len(tools_list) == 21 and not bool(power_resp.get("isError", False)),
        "server": responses[0].get("result", {}).get("serverInfo", {}).get("name"),
        "toolCount": len(tools_list),
        "protocolVersion": responses[0].get("result", {}).get("protocolVersion"),
    }


async def _probe_windows_mcp_inprocess() -> dict[str, Any]:
    win_pkg_root = _REPO_ROOT / "mcp-adapters" / "windows"
    if str(win_pkg_root) not in sys.path:
        sys.path.insert(0, str(win_pkg_root))
    workers_root = _REPO_ROOT / "workers"
    if str(workers_root) not in sys.path:
        sys.path.insert(0, str(workers_root))
    from omni_mcp_windows.server import WindowsMcpServer

    server = WindowsMcpServer()
    tools = await server.list_tools()
    power = await server.call_tool("system.power", {"action": "status"})
    return {
        "ok": len(tools) == 21 and power.ok,
        "server": "omni-mcp-windows",
        "toolCount": len(tools),
        "mode": "inprocess",
    }


async def run_health_check(
    *,
    dotenv_path: Path | None = None,
    raw_keys: Sequence[str] | None = None,
    probe_fn: KeyProbeFn | None = None,
    list_models_fn: ListModelsFn | None = None,
    ollama_tags_fn: OllamaTagsFn | None = None,
    skip_windows_stdio_subprocess: bool = False,
) -> dict[str, Any]:
    """Run live masked diagnostics across Gemini keys, Live models, Ollama, audio, and Windows."""
    target_env = dotenv_path if dotenv_path is not None else (_REPO_ROOT / ".env")
    if target_env.is_file():
        load_clean_env(target_env, override=False)

    settings = HubSettings.from_env(dotenv_path=target_env if target_env.is_file() else None)
    candidates = raw_keys if raw_keys is not None else settings.resolved_api_keys
    vault: Any | None = None
    if raw_keys is None and settings.secret_vault_path is not None:
        from core_hub.secret_store import EncryptedSecretVault

        vault = EncryptedSecretVault(settings.secret_vault_path)
    key_manager = ApiKeyManager(
        raw_keys=candidates if raw_keys is not None else None,
        probe_fn=probe_fn,
        dotenv_path=target_env,
        vault=vault,
    )
    key_statuses = await key_manager.probe_all()

    router = AdaptiveModelRouter(
        settings=settings,
        key_manager=key_manager,
        list_models_fn=list_models_fn,
        ollama_tags_fn=ollama_tags_fn,
    )
    discovered_cloud = await router.discover_models(force=True)
    selection = await router.select_best_model(complex_workflow=False)

    fetch_tags = ollama_tags_fn or default_fetch_ollama_tags
    ollama_models = await fetch_tags(settings.ollama_base_url)
    selected_ollama = router.select_ollama_model()

    audio_probe = probe_audio_devices()
    desktop_session = probe_interactive_desktop()
    windows_mcp = (
        await _probe_windows_mcp_inprocess()
        if skip_windows_stdio_subprocess
        else await _probe_windows_mcp_subprocess()
    )

    healthy_keys = [s for s in key_statuses if s.state == KeyHealthState.HEALTHY]
    cloud_ready = bool(healthy_keys) and not selection.is_offline_ollama
    offline_ready = bool(ollama_models)

    overall_ok = (cloud_ready or offline_ready) and bool(windows_mcp.get("ok"))
    return {
        "ok": overall_ok,
        "cloudReady": cloud_ready,
        "offlineFallbackReady": offline_ready,
        "desktopSession": desktop_session,
        "keys": [
            {
                "maskedKey": s.masked_key,
                "state": s.state.value,
                "repairedFromOcr": s.repaired_from_ocr,
                "cooldownRemainingS": s.cooldown_remaining_s,
                "lastError": s.last_error,
            }
            for s in key_statuses
        ],
        "gemini": {
            "selectedModel": selection.model_id,
            "priorityTier": selection.priority_tier,
            "isOfflineOllama": selection.is_offline_ollama,
            "reason": selection.reason,
            "discoveredBidiModels": [
                {
                    "modelId": c.model_id,
                    "priorityTier": c.priority_tier,
                    "supportsThinking": c.supports_thinking,
                }
                for c in discovered_cloud
            ],
        },
        "ollama": {
            "baseUrl": settings.ollama_base_url,
            "availableModels": ollama_models,
            "selectedModel": selected_ollama,
        },
        "audio": {
            "audioAvailable": audio_probe.audio_available,
            "inputCount": len(audio_probe.input_devices),
            "outputCount": len(audio_probe.output_devices),
            "defaultInput": audio_probe.default_input,
            "defaultOutput": audio_probe.default_output,
            "error": audio_probe.error,
        },
        "windowsMcpSpoke": windows_mcp,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint outputting strictly masked JSON diagnostic status."""
    parser = argparse.ArgumentParser(description="OMNI-VOICE pre-flight health check")
    parser.add_argument("--env-file", type=Path, default=None, help="Optional path to .env")
    parser.add_argument(
        "--allow-degraded",
        action="store_true",
        help="Exit 0 even if degraded to local fallback or missing audio",
    )
    args = parser.parse_args(argv)
    report = asyncio.run(run_health_check(dotenv_path=args.env_file))
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0 if (report["ok"] or args.allow_degraded) else 1


if __name__ == "__main__":
    raise SystemExit(main())
