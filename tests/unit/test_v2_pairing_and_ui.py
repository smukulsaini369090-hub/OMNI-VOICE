"""TDD unit tests for v2.0 Android QR pairing, TLS cert delivery, admin routes & Console UX."""

from __future__ import annotations

import json
import sys
from pathlib import Path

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
