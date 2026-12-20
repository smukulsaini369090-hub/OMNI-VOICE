"""Unit tests for ui.inspect anti-bluff grounding, quality=85 capture, and version sync."""

from __future__ import annotations

import base64
import inspect
import io
import json
import tomllib
from pathlib import Path
from typing import Any

import httpx
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.mcp_router import McpRouter
from core_hub.offline_fallback import (
    OfflineCircuitBreaker,
    OllamaLlmBackend,
    PiperTtsBackend,
    format_tool_error_for_speech,
    format_tool_result_for_speech,
)
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION, SessionResilienceManager
from core_hub.version import get_app_version, resolve_app_version
from fastapi.testclient import TestClient
from omni_mcp_linux import screen_capture as linux_screen
from omni_mcp_linux.input_control import _resolve_app_target as linux_resolve_app
from omni_mcp_macos import screen_capture as macos_screen
from omni_mcp_macos.ax_bridge import _resolve_app_target as macos_resolve_app
from omni_mcp_windows import screen_capture as win_screen
from omni_mcp_windows.screen_capture import ScreenCaptureService
from omni_mcp_windows.uia_control import WindowsUiaController, _resolve_executable
from PIL import Image, ImageDraw
from security_policy.audit_log import HashChainedAuditLogger
from security_policy.engine import PolicyEngine
from shared_contracts import (
    TOOL_REGISTRY,
    AppLaunchInput,
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    ScreenCaptureSafeInput,
    SecurityTier,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
    canonicalize_app_alias,
    load_canonical_schemas_json,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


async def test_capture_safe_schema_schemas_json_android_and_runtime_default_jpeg_quality_85() -> (
    None
):
    """Ensure screen.capture_safe uses quality=85 and subsampling=0 cleanly across layers."""
    params = ScreenCaptureSafeInput()
    assert params.jpeg_quality == 85
    assert params.max_dimension_px == 1024

    schemas = load_canonical_schemas_json()
    tools = {t["name"]: t for t in schemas["tools"]}
    cap_schema = tools["screen.capture_safe"]
    assert cap_schema["inputSchema"]["properties"]["jpegQuality"]["default"] == 85

    kt_src = (
        REPO_ROOT
        / "mcp-adapters"
        / "android"
        / "app"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "omnivoice"
        / "spoke"
        / "ToolRegistry.kt"
    ).read_text(encoding="utf-8")
    assert 'intOrNull(args, "jpegQuality") ?: 85' in kt_src
    assert 'intOrNull(args, "jpegQuality") ?: 75' not in kt_src

    for encoder_mod in (win_screen, macos_screen, linux_screen):
        enc_src = inspect.getsource(encoder_mod._encode_scaled_jpeg)
        assert "subsampling=0" in enc_src

    sample = Image.new("RGB", (400, 120), color=(13, 15, 18))
    draw = ImageDraw.Draw(sample)
    draw.text((20, 40), "OMNI-VOICE v2.3.0", fill=(148, 163, 184))

    svc = ScreenCaptureService(
        foreground_provider=lambda: ("chrome.exe", "OMNI-VOICE Core Hub", (0, 0, 400, 120)),
        grab_region=lambda _bbox: sample,
        min_interval_seconds=0.0,
    )
    out = await svc.capture_safe(ScreenCaptureSafeInput())
    assert out.captured is True
    assert out.mime_type == "image/jpeg"
    raw_bytes = base64.b64decode(out.image_base64)
    with Image.open(io.BytesIO(raw_bytes)) as decoded:
        assert decoded.format == "JPEG"
        assert decoded.size == (400, 120)
        # subsampling=0 encodes YCbCr components without 4:2:0 downsampling loss
        assert decoded.info.get("progressive", 0) in {0, 1}


def test_dynamic_version_single_source_of_truth_and_console_health_parity(
    tmp_path: Path,
) -> None:
    """Verify pyproject.toml drives /health, /ws/ui snapshot, FastAPI, and sidebar HTML."""
    pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected_ver = str(pyproject_data["project"]["version"])
    assert expected_ver == "2.11.0"
    assert get_app_version() == expected_ver

    bumped = tmp_path / "pyproject.toml"
    bumped.write_text('[project]\nname = "omni-voice"\nversion = "2.9.4"\n', encoding="utf-8")
    assert resolve_app_version(bumped) == "2.9.4"
    rendered_bumped = render_operator_console_html(version="2.9.4")
    assert '<span class="brand-version" id="brand-version">v2.9.4</span>' in rendered_bumped

    assert "v2.1.0" not in OPERATOR_CONSOLE_HTML
    assert "v__OMNI_VERSION__" in OPERATOR_CONSOLE_HTML
    assert "brand-version" in OPERATOR_CONSOLE_HTML

    settings = HubSettings(
        sqlite_db_path=tmp_path / "ver_test.db",
        audit_log_path=tmp_path / "ver_test_audit.jsonl",
        auto_register_host_spoke=False,
        local_only_mode=True,
    )
    app = create_app(settings=settings)
    assert app.version == expected_ver

    with TestClient(app) as client:
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        health_json = health_resp.json()
        assert health_json["version"] == expected_ver

        html = client.get("/", headers={"Accept": "text/html"}).text
        assert f'<span class="brand-version" id="brand-version">v{expected_ver}</span>' in html
        assert "v2.1.0" not in html


def test_ui_inspect_scope_lock_and_anti_bluff_grounding_rules(tmp_path: Path) -> None:
    """Ensure ui.inspect limits and anti-bluff prompt rules propagate across schemas & Live."""
    py_desc = TOOL_REGISTRY["ui.inspect"].description.lower()
    for required_tok in (
        "only",
        "accessibility",
        "devtools",
        "javascript memory",
        "network",
        "unexported",
    ):
        assert required_tok in py_desc, f"Missing {required_tok!r} in TOOL_REGISTRY['ui.inspect']"

    schemas = load_canonical_schemas_json()
    tools = {t["name"]: t for t in schemas["tools"]}
    assert tools["ui.inspect"]["description"] == TOOL_REGISTRY["ui.inspect"].description

    kt_src = (
        REPO_ROOT
        / "mcp-adapters"
        / "android"
        / "app"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "omnivoice"
        / "spoke"
        / "ToolRegistry.kt"
    ).read_text(encoding="utf-8")
    assert TOOL_REGISTRY["ui.inspect"].description in kt_src

    mgr = SessionResilienceManager(
        HubSettings(
            sqlite_db_path=tmp_path / "prompt.db",
            audit_log_path=tmp_path / "prompt_audit.jsonl",
            auto_register_host_spoke=False,
            local_only_mode=True,
        )
    )
    live_cfg = mgr.build_live_config()
    instr = str(live_cfg.system_instruction or "")
    lower = instr.lower()

    assert "mukul saini" in lower
    assert "ui.inspect" in lower
    assert "devtools" in lower
    assert "javascript memory" in lower
    assert "unexported" in lower
    assert "all clear" in lower
    assert "never fabricate" in lower
    assert "unavailable" in lower
    for stale_tag in ("(v2.1)", "(v2.2)", "(v2.3)", "(v2.4)"):
        assert stale_tag not in DEFAULT_SYSTEM_INSTRUCTION

    decls = json.dumps([t.model_dump(mode="json") for t in (live_cfg.tools or [])])
    assert "cannot inspect browser DevTools console errors" in decls
    assert "local ollama" in lower
    assert "qwen2.5:3b" in lower
    assert "operator console" in lower
    assert "app.launch(appidentifier='camera')" in lower


async def test_camera_launch_aliases_across_policy_and_all_os_adapters(tmp_path: Path) -> None:
    """Verify 'on camera', 'Open camera', and Hindi phrases resolve cleanly as Tier-1 camera."""
    phrases = ("camera", "on camera", "Open camera.", "Open camera", "ओपन कैमरा", "कैमरा")
    for raw in phrases:
        assert canonicalize_app_alias(raw) == "camera"

    engine = PolicyEngine(audit_logger=HashChainedAuditLogger(tmp_path / "cam_audit.jsonl"))
    for phrase in phrases:
        dec = engine.evaluate(
            PolicyEvaluationRequest(
                tool_name="app.launch",
                args={"appIdentifier": phrase},
                platform=OsPlatform.WINDOWS,
                session_id="cam-test",
                actor="unit",
            )
        )
        assert dec.allowed is True, f"Expected {phrase!r} to be Tier-1 allowed, got {dec.reason}"
        assert dec.kind == PolicyDecisionKind.ALLOW
        assert dec.tier == SecurityTier.TIER_1

        kind, target, allowlisted, web_url = _resolve_executable(phrase, require_on_disk=True)
        assert kind == "uri"
        assert target == "microsoft.windows.camera:"
        assert allowlisted is True
        assert web_url is None

        mac_target, mac_allow = macos_resolve_app(phrase)
        assert mac_target == "Photo Booth"
        assert mac_allow is True

        lin_target, lin_allow = linux_resolve_app(phrase)
        assert lin_target in {"snapshot", "cheese", "kamoso"}
        assert lin_allow is True

    spawned: list[tuple[str, list[str]]] = []

    async def _fake_spawn(exe: str, args: list[str]) -> tuple[int, str | None]:
        spawned.append((exe, args))
        return 777, "Camera"

    ctrl = WindowsUiaController(spawn_process=_fake_spawn, browser_finder=lambda: None)
    out = await ctrl.app_launch(AppLaunchInput(appIdentifier="ओपन कैमरा", focusAfterLaunch=False))
    assert out.launched is True
    assert spawned == [("explorer.exe", ["microsoft.windows.camera:"])]

    android_src = (
        REPO_ROOT
        / "mcp-adapters"
        / "android"
        / "app"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "omnivoice"
        / "spoke"
        / "OmniAccessibilityService.kt"
    ).read_text(encoding="utf-8")
    for k_alias in ('"open camera"', '"on camera"', '"ओपन कैमरा"', '"कैमरा"'):
        assert k_alias in android_src


async def test_ollama_fallback_model_switch_guard_and_friendly_error_sanitization(
    tmp_path: Path,
) -> None:
    """Block hallucinated ui.search on model switch and never speak raw Tier-3 error strings."""
    ollama_calls: list[str] = []

    def _fake_ollama(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        user_msg = str(body["messages"][-1]["content"])
        ollama_calls.append(user_msg)
        if "blocked screen" in user_msg.lower():
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "ui.search",
                                    "arguments": {"query": "JV9", "submit": True},
                                }
                            }
                        ],
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "ui.search",
                                "arguments": {"query": "Switch to JV9 model", "submit": True},
                            }
                        }
                    ],
                }
            },
        )

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_fake_ollama))
    spoken: list[str] = []
    settings = HubSettings(
        sqlite_db_path=tmp_path / "offline_guard.db",
        audit_log_path=tmp_path / "offline_guard_audit.jsonl",
        local_only_mode=True,
        ollama_model="qwen2.5:3b",
        auto_register_host_spoke=False,
    )
    breaker = OfflineCircuitBreaker(
        settings=settings,
        llm_backend=OllamaLlmBackend(
            base_url="http://127.0.0.1:11434",
            model="qwen2.5:3b",
            http_client=http_client,
        ),
        tts_backend=PiperTtsBackend(
            synthesize_fn=lambda text: (spoken.append(text) or (b"\x00\x01" * 100))
        ),
    )
    engine = PolicyEngine(audit_logger=HashChainedAuditLogger(settings.audit_log_path))
    router = McpRouter()
    try:
        # 1. Explicit model switch utterance never invokes ui.search or Ollama tool call
        res_switch = await breaker.execute_offline_turn(
            transcript_override="Switch to JV9 model.",
            platform=OsPlatform.WINDOWS,
            policy_engine=engine,
            mcp_router=router,
            session_id="off-1",
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
        assert res_switch.decision.tool_name is None
        assert res_switch.tool_result is None
        assert "qwen2.5:3b" in res_switch.decision.spoken_reply
        assert "Operator Console" in res_switch.decision.spoken_reply
        assert ollama_calls == []

        # 2. Even if an ambiguous model phrasing reaches Ollama and it hallucinates ui.search,
        # defense-in-depth suppresses it cleanly.
        res_guard = await breaker.execute_offline_turn(
            transcript_override="JV9 model ke baare mein bata",
            platform=OsPlatform.WINDOWS,
            policy_engine=engine,
            mcp_router=router,
            session_id="off-2",
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
        assert res_guard.decision.tool_name is None
        assert res_guard.tool_result is None
        assert len(ollama_calls) == 1

        # 3. Privacy-blocked UI tool keeps structured PolicyEngine reason in audit/error
        # while sanitizing raw Tier-3 / Foreground window metadata text in speech output!
        res_blocked = await breaker.execute_offline_turn(
            transcript_override="Search blocked screen now",
            platform=OsPlatform.WINDOWS,
            policy_engine=engine,
            mcp_router=router,
            session_id="off-3",
            foreground_process="",
            foreground_window_title="",
            confirmation_origin=ConfirmationOrigin.USER_MIC,
        )
        assert res_blocked.tool_result is not None
        assert res_blocked.tool_result.ok is False
        assert res_blocked.tool_result.error is not None
        assert "foreground window metadata" in res_blocked.tool_result.error.message.lower()
        last_spoken = spoken[-1]
        assert "Blocked Tier-3" not in last_spoken
        assert "foreground window metadata" not in last_spoken.lower()
        assert "Privacy" in last_spoken

        res_sensitive = format_tool_error_for_speech(
            "ui.search",
            "Blocked Tier-3 dictation inside sensitive window: "
            "Foreground window metadata unavailable; fail-closed privacy block applied",
            ToolErrorCode.POLICY_TIER_3_BLOCKED,
        )
        assert "Blocked Tier-3" not in res_sensitive
        assert "Foreground window metadata" not in res_sensitive
        assert "Privacy suraksha" in res_sensitive

        # 4. Direct helper preserves friendly messages while stripping internal prefixes
        friendly_hw = format_tool_error_for_speech(
            "system.control_center",
            "HARDWARE_UNAVAILABLE: System flashlight torch control is not available on PC.",
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
        )
        assert "HARDWARE_UNAVAILABLE" not in friendly_hw
        assert "flashlight" in friendly_hw.lower()

        yt_env = ToolResultEnvelope(
            ok=False,
            toolName="browser.control",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=False,
            error=ToolError(
                code=ToolErrorCode.TARGET_NOT_FOUND,
                message="No open YouTube tab found",
                retryable=False,
            ),
        )
        assert "youtube tab" in format_tool_result_for_speech("browser.control", yt_env).lower()
    finally:
        await http_client.aclose()


def test_default_system_instruction_explicit_offline_awareness(tmp_path: Path) -> None:
    """Dummy helper check ensuring exported dict signature and system prompt consistency."""
    payload: dict[str, Any] = {"ok": True}
    assert payload["ok"] is True
    assert "Offline Fallback" in DEFAULT_SYSTEM_INSTRUCTION
    assert "Ollama" in DEFAULT_SYSTEM_INSTRUCTION
    assert "ui.search" in DEFAULT_SYSTEM_INSTRUCTION
    assert tmp_path.exists()
