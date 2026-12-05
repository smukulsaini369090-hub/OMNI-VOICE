"""Security hardening regression suite: CSP, headers, LAN recon gating, rate-limit & WS auth."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.rate_limit import SlidingWindowRateLimiter
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


def _make_settings(
    tmp_path: Path,
    *,
    lan_rl: int = 120,
    max_auth_fail: int = 15,
) -> HubSettings:
    return HubSettings(
        sqlite_db_path=tmp_path / "sec_test.db",
        secret_vault_path=None,
        audit_log_path=tmp_path / "sec_actions.jsonl",
        streamable_http_bearer_token="sec-hardening-bearer-token-998877",
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
        enable_desktop_audio=False,
        auto_connect_live=False,
        enable_background_triage=False,
        enable_hotkeys=False,
        local_only_mode=True,
        lan_rate_limit_requests=lan_rl,
        max_auth_failures_per_minute=max_auth_fail,
    )


def _make_app(settings: HubSettings) -> FastAPI:
    return create_app(
        settings=settings,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )


def test_http_security_headers_and_strict_sha256_csp_without_unsafe_inline_scripts(
    tmp_path: Path,
) -> None:
    """Console & HUD emit strict SHA-256 script CSP, clickjacking headers, and no-store."""
    app = _make_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        for path in ("/", "/hud"):
            resp = client.get(path, headers={"Accept": "text/html"})
            assert resp.status_code == 200
            assert resp.headers.get("x-content-type-options") == "nosniff"
            assert resp.headers.get("x-frame-options") == "DENY"
            assert resp.headers.get("referrer-policy") == "no-referrer"
            assert resp.headers.get("cross-origin-resource-policy") == "same-origin"
            assert resp.headers.get("cache-control") == "no-store"
            csp = resp.headers.get("content-security-policy", "")
            assert "frame-ancestors 'none'" in csp
            assert "object-src 'none'" in csp
            assert "base-uri 'none'" in csp
            assert "'sha256-" in csp
            script_directive = next(
                (part.strip() for part in csp.split(";") if part.strip().startswith("script-src")),
                "",
            )
            assert "'unsafe-inline'" not in script_directive
            assert "'unsafe-eval'" not in script_directive


@pytest.mark.asyncio
async def test_non_loopback_recon_gating_and_minimal_health_sanitization(tmp_path: Path) -> None:
    """Non-loopback clients cannot scrape /, /hud, /docs, /openapi.json or sensitive /health."""
    settings = _make_settings(tmp_path)
    app = _make_app(settings)
    lan_transport = httpx.ASGITransport(app=app, client=("192.168.1.50", 45123))
    bearer = {"Authorization": f"Bearer {settings.streamable_http_bearer_token}"}

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=lan_transport,
            base_url="https://192.168.1.10:8765",
        ) as client,
    ):
        for locked_path in ("/", "/hud", "/docs", "/openapi.json"):
            denied = await client.get(locked_path, headers={"Accept": "text/html"})
            assert denied.status_code == 403

        # Unauthenticated LAN /health returns ONLY minimal status/version/protocol for discovery
        min_health = await client.get("/health")
        assert min_health.status_code == 200
        m_json = min_health.json()
        assert m_json["status"] == "ok"
        assert "version" in m_json
        assert "mcpProtocolVersion" in m_json
        for sensitive_key in ("keys", "activeModel", "audio", "hotkeyStatus", "desktopSession"):
            assert sensitive_key not in m_json

        # Authenticated LAN client receives full telemetry & Console/Docs access
        ok_health = await client.get("/health", headers=bearer)
        assert ok_health.status_code == 200
        assert "keys" in ok_health.json()
        assert "audio" in ok_health.json()

        ok_root = await client.get("/", headers={"Accept": "text/html", **bearer})
        assert ok_root.status_code == 200


def test_production_mode_rejects_testserver_and_ws_query_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without PYTEST_CURRENT_TEST, test hosts lose loopback privilege & WS ?token= fails."""
    settings = _make_settings(tmp_path)
    app = _make_app(settings)

    # First verify WS query-param token is rejected even inside test client
    with TestClient(app) as client:
        with (
            pytest.raises(WebSocketDisconnect) as exc_info,
            client.websocket_connect(
                f"/ws/audio?token={settings.streamable_http_bearer_token}"
            ),
        ):
            pass
        assert exc_info.value.code == 1008

        # Now simulate production environment where PYTEST_CURRENT_TEST is absent
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
        assert "PYTEST_CURRENT_TEST" not in os.environ
        denied_root = client.get("/", headers={"Accept": "text/html"})
        assert denied_root.status_code == 403


@pytest.mark.asyncio
async def test_sliding_window_rate_limiter_and_auth_brute_force_lockout(tmp_path: Path) -> None:
    """Excessive LAN requests and repeated 401 auth failures trigger HTTP 429 Retry-After."""
    fake_now = [100.0]
    rl = SlidingWindowRateLimiter(
        window_s=10.0,
        lan_max_requests=3,
        max_auth_failures=2,
        lockout_s=30.0,
        clock=lambda: fake_now[0],
    )
    assert rl.check_request("192.168.1.99", is_loopback=False).allowed is True
    assert rl.check_request("192.168.1.99", is_loopback=False).allowed is True
    assert rl.check_request("192.168.1.99", is_loopback=False).allowed is True
    denied = rl.check_request("192.168.1.99", is_loopback=False)
    assert denied.allowed is False
    assert denied.retry_after_s >= 1

    # End-to-end middleware 429 lockout on repeated invalid Bearer tokens from a LAN IP
    app = _make_app(_make_settings(tmp_path, lan_rl=50, max_auth_fail=3))
    lan_transport = httpx.ASGITransport(app=app, client=("192.168.1.77", 55001))
    bad_headers = {"Authorization": "Bearer wrong-token", "MCP-Protocol-Version": "2025-03-26"}
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=lan_transport,
            base_url="https://192.168.1.10:8765",
        ) as client,
    ):
        for _ in range(3):
            r = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers=bad_headers,
            )
            assert r.status_code == 401
        locked = await client.get("/health")
        assert locked.status_code == 429
        assert int(locked.headers.get("retry-after", "0")) >= 1
