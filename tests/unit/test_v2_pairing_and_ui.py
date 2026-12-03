"""TDD unit tests for v2.0 Android QR pairing, TLS cert delivery, admin routes & Console UX."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.pairing import (
    PairingWindowManager,
    build_pairing_qr_bundle,
    compute_ca_sha256_fingerprint,
    detect_lan_ipv4_candidates,
    generate_qr_svg_geometry,
)
from shared_contracts import MCP_PROTOCOL_VERSION

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from generate_dev_certs import generate_dev_certs  # noqa: E402


def test_pairing_qr_geometry_ca_fingerprint_and_ttl_manager(tmp_path: Path) -> None:
    out = generate_dev_certs(out_dir=tmp_path / "certs")
    fp = compute_ca_sha256_fingerprint(out.ca_cert_path)
    assert len(fp.split(":")) == 32

    now = [100.0]
    mgr = PairingWindowManager(clock=lambda: now[0])
    assert mgr.is_active() is False
    mgr.enable(ttl_seconds=300)
    assert mgr.is_active() is True
    assert mgr.remaining_seconds() == 300.0
    now[0] = 401.0
    assert mgr.is_active() is False
    assert mgr.remaining_seconds() == 0.0

    bundle = build_pairing_qr_bundle(
        port=8765,
        bearer_token="test_bearer_token_123456",
        ca_cert_path=out.ca_cert_path,
        selected_ip="192.168.1.42",
        tls_enabled=True,
    )
    assert bundle["payload"]["hubUrl"] == "https://192.168.1.42:8765"
    assert bundle["payload"]["caSha256Fingerprint"] == fp
    assert bundle["qr"]["pathData"].startswith("M")
    assert "viewBox" in bundle["qr"]
    geo = generate_qr_svg_geometry(json.dumps(bundle["payload"]))
    assert "<svg" in geo["rawSvg"]
    assert isinstance(detect_lan_ipv4_candidates(), list)


async def test_pairing_ca_endpoint_admin_controls_and_memories_api(tmp_path: Path) -> None:
    import asyncio

    cert_res = generate_dev_certs(out_dir=tmp_path / "certs")
    shutdown_called: list[bool] = []
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub.db",
        audit_log_path=tmp_path / "actions.jsonl",
        streamable_http_bearer_token="top_secret_bearer_token_999",
        ca_cert_path=cert_res.ca_cert_path,
        auto_register_host_spoke=False,
    )
    app = create_app(
        settings=settings,
        probe_keys_on_start=False,
        shutdown_handler=lambda: shutdown_called.append(True),
    )
    auth = {"Authorization": "Bearer top_secret_bearer_token_999"}

    async with app.router.lifespan_context(app), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1:8765",
    ) as client:
        # CA download forbidden until pairing enabled
        r_denied = await client.get("/pairing/ca.crt")
        assert r_denied.status_code == 403

        # /pairing/payload always requires Bearer
        assert (await client.get("/pairing/payload")).status_code == 401
        r_payload = await client.get("/pairing/payload?host=100.64.1.9", headers=auth)
        assert r_payload.status_code == 200
        assert r_payload.json()["payload"]["hubUrl"] == "https://100.64.1.9:8765"

        # Enable pairing -> ca.crt becomes downloadable -> disable returns 403
        r_en = await client.post("/admin/pairing/enable", headers=auth)
        assert r_en.status_code == 200 and r_en.json()["pairingActive"] is True
        r_ca = await client.get("/pairing/ca.crt")
        assert r_ca.status_code == 200 and "BEGIN CERTIFICATE" in r_ca.text

        await client.post("/admin/pairing/disable", headers=auth)
        assert (await client.get("/pairing/ca.crt")).status_code == 403

        # Admin controls
        r_ctrl = await client.post(
            "/admin/control",
            headers=auth,
            json={"action": "toggle_mute", "value": True},
        )
        assert r_ctrl.status_code == 200 and r_ctrl.json()["muted"] is True

        # Memories CRUD
        r_add = await client.post(
            "/admin/memories",
            headers=auth,
            json={"key": "city", "value": "Mumbai", "category": "city"},
        )
        assert r_add.status_code == 200 and r_add.json()["saved"] is True
        r_list = await client.get("/admin/memories", headers=auth)
        assert r_list.status_code == 200
        assert len(r_list.json()["memories"]) == 1
        assert r_list.json()["memories"][0]["value"] == "Mumbai"
        assert (await client.delete("/admin/memories/city", headers=auth)).json()["deleted"] is True
        assert (await client.get("/admin/memories", headers=auth)).json()["memories"] == []

        # Shutdown endpoint returns 200 safely using injectable callback
        r_sd = await client.post("/admin/shutdown", headers=auth)
        assert r_sd.status_code == 200 and r_sd.json()["shuttingDown"] is True
        await asyncio.sleep(0.25)
        assert shutdown_called == [True]

        # Console HTML enforces v2.0 UI controls & zero anti-slop regressions
        html = (await client.get("/", headers={"Accept": "text/html"})).text
        assert "pair-android-btn" in html
        assert "pairing-modal" in html
        assert "export-transcript-btn" in html
        assert "memory-panel" in html
        assert "linear-gradient" not in html.lower()
        assert "animate-pulse" not in html.lower()
        assert "innerHTML" not in html

        # MCP protocol header health check remains untouched
        assert (await client.get("/health")).json()["mcpProtocolVersion"] == MCP_PROTOCOL_VERSION


async def test_lifespan_cleanup_sse_cancel_and_pairing_tls_accuracy_and_set_local_only(
    tmp_path: Path,
) -> None:
    """HIGH-01, HIGH-03, NEW-LIVE-01: Accurate tlsEnabled, lifespan cleanup, fast local toggle."""
    import time as _t
    from unittest.mock import patch

    from core_hub.orchestrator import OmniOrchestrator

    cert_res = generate_dev_certs(out_dir=tmp_path / "certs")
    settings = HubSettings(
        sqlite_db_path=tmp_path / "hub_http.db",
        audit_log_path=tmp_path / "hub_http.jsonl",
        streamable_http_bearer_token="top_secret_bearer_token_999",
        ca_cert_path=cert_res.ca_cert_path,
        auto_register_host_spoke=False,
        enable_hotkeys=True,
    )

    class _SlowCloseLive:
        def __init__(self) -> None:
            self._conn = True
            self.active_model = "gemini-3.8-live"

        @property
        def connected(self) -> bool:
            return self._conn

        async def close(self) -> None:
            await asyncio.sleep(5.0)
            self._conn = False

        async def send_context_update(self, **_kw: Any) -> None:
            return None

    # NEW-LIVE-01: set_local_only(True) returns within <0.8s even if live close hangs
    orch = OmniOrchestrator(settings=settings)
    orch._live_client = _SlowCloseLive()  # type: ignore[assignment]
    t0 = _t.perf_counter()
    await orch.set_local_only(True)
    assert (_t.perf_counter() - t0) < 0.8
    assert orch.circuit_breaker.is_open is True
    await orch.close()

    # HIGH-01: plain HTTP server with certs on disk must report tlsEnabled=False
    app_http = create_app(
        settings=settings.model_copy(update={"enable_hotkeys": False}),
        probe_keys_on_start=False,
    )
    auth = {"Authorization": "Bearer top_secret_bearer_token_999"}
    async with app_http.router.lifespan_context(app_http), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_http),
        base_url="http://127.0.0.1:8765",
    ) as client:
        h = (await client.get("/health")).json()
        assert h["tlsEnabled"] is False
        p = (await client.get("/pairing/payload?host=100.64.1.9", headers=auth)).json()
        assert p["tlsEnabled"] is False

    # HIGH-03: exception during late startup still closes orchestrator cleanly
    closed_flag: list[bool] = []
    orch2 = OmniOrchestrator(settings=settings.model_copy(update={"enable_hotkeys": True}))
    orig_close = orch2.close

    async def _track_close() -> None:
        closed_flag.append(True)
        await orig_close()

    orch2.close = _track_close  # type: ignore[method-assign]
    app_fail = create_app(
        settings=settings.model_copy(update={"enable_hotkeys": True}),
        orchestrator=orch2,
        probe_keys_on_start=False,
    )
    with patch(
        "core_hub.app.DesktopHotkeyManager.start",
        side_effect=RuntimeError("hotkey boom"),
    ):
        try:
            async with app_fail.router.lifespan_context(app_fail):
                pass
        except RuntimeError:
            pass
    assert closed_flag == [True]


def _relative_luminance(hex_color: str) -> float:
    raw = hex_color.lstrip("#")
    r, g, b = (int(raw[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


class _ConsoleAttrParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.by_id: dict[str, tuple[str, dict[str, str]]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k: (v or "") for k, v in attrs}
        elem_id = attr_map.get("id")
        if elem_id:
            self.by_id[elem_id] = (tag, attr_map)


def test_console_hardening_accessibility_resilience_and_pairing_ui() -> None:
    """HIGH-31, MED-10, F-08..F-13, UU-3: WCAG AA contrast, ARIA, 44px mobile, WS/feeds."""
    from core_hub.console import render_operator_console_html

    html = render_operator_console_html()

    # 1. WCAG AA contrast >= 4.5:1 for --text-muted against all dark surfaces
    muted_match = re.search(r"--text-muted:\s*(#[0-9a-fA-F]{6})", html)
    assert muted_match is not None
    muted_hex = muted_match.group(1)
    for bg_hex in ("#0d0f12", "#14171c", "#1b1f26"):
        assert _contrast_ratio(muted_hex, bg_hex) >= 4.5

    # 2. Accessibility attributes on inputs, RMS progressbar, action-log, focus-visible
    parser = _ConsoleAttrParser()
    parser.feed(html)
    for input_id in ("quick-command-input", "bearer-input", "mem-key-input", "mem-val-input"):
        _, attrs = parser.by_id[input_id]
        assert attrs.get("aria-label", "").strip() != ""
    assert parser.by_id["rms-track"][1].get("role") == "progressbar"
    assert parser.by_id["action-log"][1].get("aria-live") == "polite"
    assert ".nav-item:focus-visible" in html or "a:focus-visible" in html

    # 3. Mobile touch targets >= 44px (no inline fixed 28px/30px height overriding CSS)
    assert 'style="height: 28px' not in html
    assert 'style="height: 30px' not in html
    assert 'delBtn.style.height = "30px"' not in html
    assert "@media (pointer: coarse), (max-width: 900px)" in html
    assert "min-height: 44px" in html

    # 4. WS exponential backoff + 1008 handling + stale socket guard + pagehide
    assert "reconnectTimer" in html
    assert "reconnectAttempt" in html
    assert "ev.code === 1008" in html
    assert "if (uiSocket !== ws) return;" in html
    assert "pagehide" in html
    assert "setTimeout(connectUiSocket, 1500)" not in html

    # 5. Bounded feeds + recentNotifications preserved in applyStatePayload + monotonic timers
    assert "MAX_FEED_ITEMS" in html
    assert "data.recentNotifications" in html
    assert "performance.now()" in html
    assert "pairingDeadlinePerfMs" in html
    assert "tier2DeadlinePerfMs" in html
    assert '(msg.type === "error")' in html or 'msg.type === "error"' in html

    # 6. Pairing modal focus trap, CA link gating, and TLS mismatch warning
    assert "previousModalFocus" in html
    assert "listenerTlsMismatch" in html
    assert "certSanMatchesIp" in html
    assert "aria-disabled" in html
    assert "if (!resp.ok)" in html
    assert "field-pair" in html


def test_cross_surface_spatial_design_system_and_android_material3_parity() -> None:
    """Verify DESIGN_SYSTEM.md, offline spatial glass console tokens, and Android Material 3 UI."""
    from core_hub.console import render_operator_console_html

    spec_path = REPO_ROOT / "docs" / "DESIGN_SYSTEM.md"
    assert spec_path.is_file(), "docs/DESIGN_SYSTEM.md must exist"
    spec_text = spec_path.read_text(encoding="utf-8")
    for token in ("#080C14", "#38BDF8", "#9AA3B2", "prefers-reduced-motion"):
        assert token in spec_text

    html = render_operator_console_html("2.5.0")
    assert "innerHTML" not in html
    # Zero external CDN font/script fetches (offline localhost invariant)
    assert "fonts.googleapis.com" not in html
    assert "cdnjs." not in html
    assert "cdn.jsdelivr.net" not in html
    # Spatial glassmorphism, scroll-padding, and real-time voice orb tokens
    assert "--glass-bg:" in html
    assert "backdrop-filter: blur(" in html
    assert "scroll-padding-top:" in html
    assert "voice-orb-ring" in html
    assert "prefers-reduced-motion: reduce" in html
    assert html.index(".tab-btn {") < html.index("@media (pointer: coarse), (max-width: 900px)")
    assert "trapModalTab" in html

    muted_match = re.search(r"--text-muted:\s*(#[0-9a-fA-F]{6})", html)
    assert muted_match is not None
    muted_hex = muted_match.group(1)
    for bg_hex in ("#080c14", "#121826", "#192234"):
        assert _contrast_ratio(muted_hex, bg_hex) >= 4.5

    android_res = REPO_ROOT / "mcp-adapters" / "android" / "app" / "src" / "main" / "res" / "values"
    colors_xml = (android_res / "colors.xml").read_text(encoding="utf-8")
    themes_xml = (android_res / "themes.xml").read_text(encoding="utf-8")
    main_kt = (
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
        / "MainActivity.kt"
    ).read_text(encoding="utf-8")

    assert "omni_bg_obsidian" in colors_xml
    assert "@color/omni_accent_sky" in themes_xml
    assert "R.color.omni_surface_glass" in main_kt
    assert "ACCESSIBILITY_LIVE_REGION_POLITE" in main_kt
    assert "ANIMATOR_DURATION_SCALE" in main_kt

