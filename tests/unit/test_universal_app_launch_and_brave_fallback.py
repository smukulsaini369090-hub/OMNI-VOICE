"""Tests for universal installed-app discovery, Brave web fallback, and policy boundaries."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from core_hub.config import HubSettings, detect_host_platform
from core_hub.mcp_router import LocalInProcessTransport, McpRouter
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.offline_fallback import (
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    PiperTtsBackend,
    format_tool_result_for_speech,
)
from core_hub.orchestrator import OmniOrchestrator
from core_hub.session_manager import DEFAULT_SYSTEM_INSTRUCTION
from omni_mcp_windows.uia_control import (
    ALLOWED_APP_ALIASES,
    WindowSnapshot,
    WindowsToolError,
    WindowsUiaController,
)
from security_policy import PolicyEngine, target_may_have_unsaved_state
from security_policy.audit_log import HashChainedAuditLogger
from shared_contracts import (
    AppFocusAction,
    AppFocusInput,
    AppLaunchInput,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
    ToolErrorCode,
    ToolResultEnvelope,
)


def test_shell_interpreters_never_in_windows_tier1_aliases() -> None:
    """E-CRIT-04 invariant: shell interpreters remain outside ALLOWED_APP_ALIASES."""
    for interp in ("cmd", "powershell", "pwsh", "python", "bash", "sh", "node", "wscript"):
        assert interp not in ALLOWED_APP_ALIASES


async def test_installed_app_discovery_launches_exe_aumid_and_uri() -> None:
    """Discovered Start Menu EXEs, Store AUMIDs, and Windows URIs launch cleanly."""
    spawned: list[tuple[str, list[str]]] = []

    async def fake_spawn(exe: str, args: list[str]) -> tuple[int, str | None]:
        spawned.append((exe, list(args)))
        return 4242, Path(exe).stem

    discovered_map: dict[str, tuple[str, str]] = {
        "capcut": ("exe", r"C:\Apps\CapCut\CapCut.exe"),
        "whatsapp": ("aumid", "5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"),
        "settings": ("uri", "ms-settings:"),
    }

    def fake_finder(ident: str, stem: str) -> tuple[str, str] | None:
        return discovered_map.get(ident.lower()) or discovered_map.get(stem)

    brave_fallback_path = (
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
    )
    ctrl = WindowsUiaController(
        spawn_process=fake_spawn,
        window_lister=lambda: [],
        installed_app_finder=fake_finder,
        browser_finder=lambda: brave_fallback_path,
    )

    out_exe = await ctrl.app_launch(AppLaunchInput(appIdentifier="CapCut"))
    assert out_exe.launched is True
    assert spawned[-1] == (r"C:\Apps\CapCut\CapCut.exe", [])

    out_aumid = await ctrl.app_launch(AppLaunchInput(appIdentifier="WhatsApp"))
    assert out_aumid.launched is True
    expected_aumid = r"shell:AppsFolder\5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"
    assert spawned[-1] == ("explorer.exe", [expected_aumid])

    out_settings = await ctrl.app_launch(AppLaunchInput(appIdentifier="settings"))
    assert out_settings.launched is True
    assert spawned[-1] == ("explorer.exe", ["ms-settings:"])

    # Built-in Windows URI alias works directly even without custom finder
    ctrl_uri = WindowsUiaController(spawn_process=fake_spawn, window_lister=lambda: [])
    out_uri = await ctrl_uri.app_launch(AppLaunchInput(appIdentifier="settings"))
    assert out_uri.launched is True
    assert spawned[-1] == ("explorer.exe", ["ms-settings:"])


async def test_missing_app_and_domain_open_in_brave_browser() -> None:
    """Missing apps, known web apps, and explicit domains fall back to Brave browser."""
    spawned: list[tuple[str, list[str]]] = []
    brave_path = r"C:\Users\demo\AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"

    async def fake_spawn(exe: str, args: list[str]) -> tuple[int, str | None]:
        spawned.append((exe, list(args)))
        return 777, "Brave"

    ctrl = WindowsUiaController(
        spawn_process=fake_spawn,
        window_lister=lambda: [],
        installed_app_finder=lambda _ident, _stem: None,
        browser_finder=lambda: brave_path,
    )

    out_ig = await ctrl.app_launch(AppLaunchInput(appIdentifier="Instagram"))
    assert out_ig.launched is True
    assert out_ig.window_title == "Instagram (web in Brave)"
    assert spawned[-1] == (brave_path, ["https://www.instagram.com"])

    out_spot = await ctrl.app_launch(AppLaunchInput(appIdentifier="Spotify"))
    assert out_spot.launched is True
    assert out_spot.window_title == "Spotify (web in Brave)"
    assert spawned[-1] == (brave_path, ["https://open.spotify.com"])

    out_dom = await ctrl.app_launch(AppLaunchInput(appIdentifier="github.com"))
    assert out_dom.launched is True
    assert out_dom.window_title == "github.com (web in Brave)"
    assert spawned[-1] == (brave_path, ["https://github.com"])

    out_search = await ctrl.app_launch(AppLaunchInput(appIdentifier="TradingView"))
    assert out_search.launched is True
    assert out_search.window_title == "TradingView (web in Brave)"
    assert spawned[-1] == (brave_path, ["https://www.google.com/search?q=TradingView"])


@pytest.mark.parametrize(
    "malicious_target",
    [
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "javascript:alert(1)",
        "http://127.0.0.1:8765/admin",
        "http://169.254.169.254/latest/meta-data",
        "payload.ps1",
        "runas.exe",
        r"..\..\Windows\regedit.exe",
    ],
)
async def test_uia_app_launch_blocks_ssrf_schemes_scripts_and_admin_tools(
    malicious_target: str,
) -> None:
    """Unsafe schemes, SSRF hosts, script payloads, and elevated tools never fall back to Brave."""
    spawned: list[tuple[str, list[str]]] = []

    async def fake_spawn(exe: str, args: list[str]) -> tuple[int, str | None]:
        spawned.append((exe, list(args)))
        return 1, "bad"

    ctrl = WindowsUiaController(
        spawn_process=fake_spawn,
        installed_app_finder=lambda _i, _s: None,
        browser_finder=lambda: r"C:\Brave\brave.exe",
    )
    with pytest.raises(WindowsToolError) as exc_info:
        await ctrl.app_launch(AppLaunchInput(appIdentifier=malicious_target))
    assert exc_info.value.code == ToolErrorCode.POLICY_TIER_3_BLOCKED
    assert spawned == []


def test_policy_engine_dynamic_safe_app_launch_preserves_security_boundaries() -> None:
    """Dynamic app-launch mode permits safe app/domain names while gating raw exes & shells."""
    strict_engine = PolicyEngine()
    assert strict_engine.evaluate(
        PolicyEvaluationRequest(
            toolName="app.launch",
            args={"appIdentifier": "custom_unlisted_app"},
            platform=OsPlatform.WINDOWS,
            sessionId="s1",
            actor="gemini-3.8-live",
        )
    ).kind == PolicyDecisionKind.REQUIRE_NONCE

    dynamic_engine = PolicyEngine(allow_safe_unlisted_app_launch=True)

    # Safe unlisted app names and domains execute cleanly at Tier 1.
    for safe_ident in ("TradingView", "CapCut", "Instagram", "github.com", "https://perplexity.ai"):
        dec = dynamic_engine.evaluate(
            PolicyEvaluationRequest(
                toolName="app.launch",
                args={"appIdentifier": safe_ident},
                platform=OsPlatform.WINDOWS,
                sessionId="s1",
                actor="gemini-3.8-live",
                targetAppAllowlisted=True,
            )
        )
        assert dec.allowed is True, f"Expected Tier-1 allow for {safe_ident}, got {dec}"

    # Explicit targetAppAllowlisted=False still triggers Tier-2 confirmation.
    dec_flagged = dynamic_engine.evaluate(
        PolicyEvaluationRequest(
            toolName="app.launch",
            args={"appIdentifier": "obs"},
            platform=OsPlatform.WINDOWS,
            sessionId="s1",
            actor="gemini-3.8-live",
            targetAppAllowlisted=False,
        )
    )
    assert dec_flagged.kind == PolicyDecisionKind.REQUIRE_NONCE

    # Arbitrary unknown .exe / local binary path still requires Tier-2 confirmation.
    for raw_bin in ("unknown_payload.exe", r"C:\temp\payload.exe"):
        dec_raw = dynamic_engine.evaluate(
            PolicyEvaluationRequest(
                toolName="app.launch",
                args={"appIdentifier": raw_bin},
                platform=OsPlatform.WINDOWS,
                sessionId="s1",
                actor="gemini-3.8-live",
                targetAppAllowlisted=True,
            )
        )
        assert dec_raw.kind == PolicyDecisionKind.REQUIRE_NONCE

    # Shell interpreter with execution flags / admin tools / SSRF URLs stay Tier-3 blocked.
    for blocked_args in (
        {"appIdentifier": "powershell.exe", "launchArgs": ["-EncodedCommand", "SQBFAFgA"]},
        {"appIdentifier": "runas.exe"},
        {"appIdentifier": "http://127.0.0.1:8765"},
        {"appIdentifier": "file:///C:/Windows/win.ini"},
    ):
        dec_b = dynamic_engine.evaluate(
            PolicyEvaluationRequest(
                toolName="app.launch",
                args=blocked_args,
                platform=OsPlatform.WINDOWS,
                sessionId="s1",
                actor="gemini-3.8-live",
                targetAppAllowlisted=True,
            )
        )
        assert dec_b.kind == PolicyDecisionKind.DENY_TIER_3
        assert dec_b.error_code == ToolErrorCode.POLICY_TIER_3_BLOCKED.value


async def test_orchestrator_dispatches_unlisted_web_app_and_formats_speech(tmp_path: Path) -> None:
    """HubSettings default dynamic mode dispatches unlisted app through Orchestrator cleanly."""
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub.db",
        audit_log_path=tmp_path / "actions.jsonl",
        local_only_mode=True,
    )
    assert settings.allow_safe_unlisted_app_launch is True

    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    await store.initialize()

    router = McpRouter()
    dispatched: list[dict[str, Any]] = []
    transport = LocalInProcessTransport(platform=OsPlatform.WINDOWS)

    async def _launch_handler(args: dict[str, Any]) -> ToolResultEnvelope:
        dispatched.append(dict(args))
        return ToolResultEnvelope(
            ok=True,
            toolName="app.launch",
            platform=OsPlatform.WINDOWS,
            securityTier=SecurityTier.TIER_1,
            scheduling=SchedulingPolicy.WHEN_IDLE,
            latencyMs=1.0,
            quarantined=False,
            data={
                "launched": True,
                "appIdentifier": args["appIdentifier"],
                "pidOrPackage": 5001,
                "windowTitle": f"{args['appIdentifier']} (web in Brave)",
            },
        )

    transport.register_tool("app.launch", _launch_handler)
    router.register_spoke(OsPlatform.WINDOWS, transport)
    router.register_spoke(detect_host_platform(), transport)

    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        mcp_router=router,
        policy_engine=PolicyEngine(
            audit_logger=HashChainedAuditLogger(settings.audit_log_path),
            allow_safe_unlisted_app_launch=settings.allow_safe_unlisted_app_launch,
        ),
    )
    try:
        env = await orch.evaluate_and_dispatch(
            tool_name="app.launch",
            args={"appIdentifier": "TradingView"},
        )
        assert env.ok is True
        assert dispatched == [{"appIdentifier": "TradingView"}]
        spoken = format_tool_result_for_speech("app.launch", env)
        assert "TradingView" in spoken and "Brave" in spoken
    finally:
        await store.close()


async def test_creator_identity_mukul_saini_in_live_and_offline_prompts(tmp_path: Path) -> None:
    """Both Live system instruction and offline Ollama prompt declare Mukul Saini as creator."""
    assert "Mukul Saini" in DEFAULT_SYSTEM_INSTRUCTION
    assert "Mujhe Mukul Saini ne banaya hai" in DEFAULT_SYSTEM_INSTRUCTION

    seen_prompts: list[str] = []

    class _RecordingLlm:
        async def propose_tool_or_reply(
            self, user_text: str, *, system_prompt: str | None = None
        ) -> OfflineLlmDecision:
            seen_prompts.append(system_prompt or "")
            return OfflineLlmDecision(spoken_reply="Mujhe Mukul Saini ne banaya hai.")

    settings = HubSettings(
        sqlite_db_path=tmp_path / "creator.db",
        audit_log_path=tmp_path / "creator_actions.jsonl",
        local_only_mode=True,
    )
    breaker = OfflineCircuitBreaker(
        settings=settings,
        llm_backend=_RecordingLlm(),
        tts_backend=PiperTtsBackend(synthesize_fn=lambda _t: b"\x00\x00" * 480),
    )
    orch = OmniOrchestrator(settings=settings, circuit_breaker=breaker)
    res = await orch.handle_offline_voice_turn(transcript="Tumhe kisne banaya hai?")
    assert "Mukul Saini" in res.decision.spoken_reply
    assert seen_prompts and "Mukul Saini" in seen_prompts[0]


async def test_closing_website_or_tab_closes_only_brave_tab_not_browser_window() -> None:
    """Closing a website/tab closes only that tab in Brave; closing Brave closes window."""
    window_actions: list[tuple[int, str]] = []
    tab_actions: list[tuple[int, str, str]] = []

    open_windows = [
        WindowSnapshot(101, "Notepad - draft.txt", "notepad.exe", (0, 0, 600, 400)),
        WindowSnapshot(202, "YouTube - Brave", "brave.exe", (0, 0, 1280, 800)),
    ]

    def fake_win_actor(hwnd: int, action: str) -> bool:
        window_actions.append((hwnd, action))
        return True

    def fake_tab_actor(win: WindowSnapshot, tab_needle: str, action: str) -> str | None:
        tab_actions.append((win.hwnd, tab_needle, action))
        available = {
            "instagram": "Instagram",
            "snapchat": "Snapchat",
            "youtube": "YouTube",
            "": "YouTube (Active)",
        }
        if tab_needle in available:
            return available[tab_needle]
        return None

    ctrl = WindowsUiaController(
        window_lister=lambda: list(open_windows),
        window_actor=fake_win_actor,
        browser_tab_actor=fake_tab_actor,
    )

    # 1. Closing Instagram closes ONLY the Instagram tab inside Brave (never Brave window)
    res_ig = await ctrl.app_focus(
        AppFocusInput(targetQuery="Instagram", action=AppFocusAction.CLOSE)
    )
    assert res_ig.applied is True
    assert res_ig.matched_window_title == "Tab: Instagram"
    assert res_ig.matched_process == "brave.exe"
    assert tab_actions[-1] == (202, "instagram", "close")
    assert window_actions == []

    # 2. Closing Snapchat closes ONLY the Snapchat tab, even when YouTube is active title
    res_snap = await ctrl.app_focus(
        AppFocusInput(targetQuery="Snapchat", action=AppFocusAction.CLOSE)
    )
    assert res_snap.applied is True
    assert res_snap.matched_window_title == "Tab: Snapchat"
    assert tab_actions[-1] == (202, "snapchat", "close")
    assert window_actions == []

    # 3. Closing explicit "Brave tab" or "current tab" closes ONLY active tab (not Brave)
    res_tab = await ctrl.app_focus(
        AppFocusInput(targetQuery="Brave tab", action=AppFocusAction.CLOSE)
    )
    assert res_tab.applied is True
    assert res_tab.matched_window_title == "Tab: YouTube (Active)"
    assert tab_actions[-1] == (202, "", "close")
    assert window_actions == []

    # 4. Missing tab fails cleanly with TARGET_NOT_FOUND rather than closing Brave
    with pytest.raises(WindowsToolError) as exc_missing:
        await ctrl.app_focus(AppFocusInput(targetQuery="Twitter", action=AppFocusAction.CLOSE))
    assert exc_missing.value.code == ToolErrorCode.TARGET_NOT_FOUND
    assert window_actions == []

    # 5. Explicitly closing "Brave" triggers Tier-2 confirmation; only nonce closes browser window
    with pytest.raises(WindowsToolError) as exc_brave_t2:
        await ctrl.app_focus(AppFocusInput(targetQuery="Brave", action=AppFocusAction.CLOSE))
    assert exc_brave_t2.value.code == ToolErrorCode.POLICY_TIER_2_REQUIRED
    assert window_actions == []

    res_brave = await ctrl.app_focus(
        AppFocusInput(
            targetQuery="Brave",
            action=AppFocusAction.CLOSE,
            confirmationNonce="nonce_valid_123456",
        )
    )
    assert res_brave.applied is True
    assert window_actions == [(202, "close")]

    # Policy unsaved-state check matches whole browser but not tab close
    assert target_may_have_unsaved_state("Brave") is True
    assert target_may_have_unsaved_state("Brave tab") is False
    assert target_may_have_unsaved_state("Instagram") is False

    tab_env = ToolResultEnvelope(
        ok=True,
        toolName="app.focus",
        platform=OsPlatform.WINDOWS,
        securityTier=SecurityTier.TIER_1,
        scheduling=SchedulingPolicy.WHEN_IDLE,
        latencyMs=1.0,
        quarantined=False,
        data={
            "applied": True,
            "action": "close",
            "matchedWindowTitle": "Tab: Instagram",
            "matchedProcess": "brave.exe",
        },
    )
    assert "Brave" in format_tool_result_for_speech("app.focus", tab_env)


async def test_explorer_ignores_program_manager_and_focuses_real_windows_uwp_apps() -> None:
    """File Explorer must ignore desktop 'Program Manager'; app_focus matches UWP/alias/title."""
    focused_hwnds: list[tuple[int, str]] = []
    closed_hwnds: list[tuple[int, str]] = []

    windows_pool: list[WindowSnapshot] = [
        WindowSnapshot(10, "Program Manager", "explorer.exe", (0, 0, 1920, 1080)),
        WindowSnapshot(11, "Windows Input Experience", "TextInputHost.exe", (0, 0, 100, 100)),
        WindowSnapshot(20, "Home", "explorer.exe", (40, 40, 900, 600)),
        WindowSnapshot(30, "Settings - Brave", "brave.exe", (0, 0, 1280, 800)),
        WindowSnapshot(31, "Instagram - Brave", "brave.exe", (10, 10, 1290, 810)),
        WindowSnapshot(40, "Chats", "WhatsApp.Root.exe", (50, 50, 950, 700)),
    ]

    async def fake_spawn(exe: str, _args: list[str]) -> tuple[int, str | None]:
        return 777, Path(exe).stem

    brave_fallback_exe = (
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
    )
    ctrl = WindowsUiaController(
        spawn_process=fake_spawn,
        window_lister=lambda: list(windows_pool),
        window_actor=lambda hwnd, act: (
            (closed_hwnds if act == "close" else focused_hwnds).append((hwnd, act)) or True
        ),
        installed_app_finder=lambda ident, _s: (
            ("exe", r"C:\Windows\explorer.exe") if ident.lower() == "explorer" else None
        ),
        browser_finder=lambda: brave_fallback_exe,
    )

    # 1. Open File Explorer skips 'Program Manager' (hwnd 10) and focuses real window (hwnd 20)
    res_exp = await ctrl.app_launch(AppLaunchInput(appIdentifier="File Explorer"))
    assert res_exp.window_title == "Home"
    assert (20, "focus") in focused_hwnds
    assert (10, "focus") not in focused_hwnds

    # 2. When only 'Program Manager' exists, explorer launch never returns 'Program Manager'
    only_shell_ctrl = WindowsUiaController(
        spawn_process=fake_spawn,
        window_lister=lambda: [
            WindowSnapshot(10, "Program Manager", "explorer.exe", (0, 0, 1920, 1080))
        ],
        window_actor=lambda hwnd, act: focused_hwnds.append((hwnd, act)) or True,
        installed_app_finder=lambda ident, _s: (
            ("exe", r"C:\Windows\explorer.exe") if ident.lower() == "explorer" else None
        ),
    )
    res_exp_shell = await only_shell_ctrl.app_launch(AppLaunchInput(appIdentifier="explorer"))
    assert res_exp_shell.window_title != "Program Manager"
    assert (10, "focus") not in focused_hwnds

    # 3. app.focus('File Explorer', close) rejects 'Program Manager' and closes hwnd 20 cleanly
    res_close_exp = await ctrl.app_focus(
        AppFocusInput(targetQuery="File Explorer", action=AppFocusAction.CLOSE)
    )
    assert res_close_exp.applied is True
    assert res_close_exp.matched_window_title == "Home"
    assert (20, "close") in closed_hwnds

    # 4. app.focus('WhatsApp', close) matches WhatsApp.Root.exe even when title is 'Chats'
    res_close_wa = await ctrl.app_focus(
        AppFocusInput(targetQuery="WhatsApp", action=AppFocusAction.CLOSE)
    )
    assert res_close_wa.applied is True
    assert res_close_wa.matched_process == "WhatsApp.Root.exe"
    assert (40, "close") in closed_hwnds

    # 5. Open Instagram in Brave prefers 'Instagram - Brave' (hwnd 31) over 'Settings - Brave' (30)
    focused_hwnds.clear()
    res_ig = await ctrl.app_launch(AppLaunchInput(appIdentifier="Instagram"))
    assert res_ig.window_title == "Instagram (web in Brave)"
    assert focused_hwnds == [(31, "focus")]


async def test_generic_browser_query_focuses_and_maximizes_open_browser_window() -> None:
    """Generic targetQuery='browser' or 'web browser' matches open Brave/Chrome/Edge windows."""
    actions: list[tuple[int, str]] = []
    windows_pool = [
        WindowSnapshot(10, "Program Manager", "explorer.exe", (0, 0, 1920, 1080)),
        WindowSnapshot(20, "YouTube", "brave.exe", (40, 40, 1280, 800)),
    ]
    ctrl = WindowsUiaController(
        window_lister=lambda: list(windows_pool),
        window_actor=lambda hwnd, act: actions.append((hwnd, act)) or True,
    )

    res_max = await ctrl.app_focus(
        AppFocusInput(targetQuery="browser", action=AppFocusAction.MAXIMIZE)
    )
    assert res_max.applied is True
    assert res_max.matched_process == "brave.exe"
    assert actions[-1] == (20, "maximize")

    res_min = await ctrl.app_focus(
        AppFocusInput(targetQuery="web browser", action=AppFocusAction.MINIMIZE)
    )
    assert res_min.applied is True
    assert actions[-1] == (20, "minimize")
