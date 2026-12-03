"""TDD tests for Deliverable 2: 1-Click Android Pairing TLS Auto-Certs & SAN matching."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.live_client import LiveSessionClient
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.orchestrator import OmniOrchestrator
from core_hub.pairing import ensure_pairing_tls_certs, inspect_server_cert_sans
from core_hub.tls_certs import generate_dev_certs
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from shared_contracts import OsPlatform


def test_ensure_pairing_tls_certs_creates_reuses_and_regenerates_on_ip_or_expiry(
    tmp_path: Path,
) -> None:
    """Auto-cert engine creates certs, reuses matching SANs, and rotates on drift or expiry."""
    certs_dir = tmp_path / "certs"
    first = ensure_pairing_tls_certs(certs_dir, candidate_ips=["192.168.1.44", "100.64.5.9"])
    assert first["regenerated"] is True
    assert first["reason"] == "missing"
    assert "192.168.1.44" in first["sanIps"]
    assert "100.64.5.9" in first["sanIps"]
    assert (certs_dir / "ca.crt").is_file()
    assert (certs_dir / "server.crt").is_file()

    # server.crt must include leaf + issuing CA fullchain so Android bootstrap PIN checks verify
    chain = x509.load_pem_x509_certificates((certs_dir / "server.crt").read_bytes())
    ca_cert_obj = x509.load_pem_x509_certificate((certs_dir / "ca.crt").read_bytes())
    assert len(chain) == 2
    chain[0].verify_directly_issued_by(ca_cert_obj)
    assert chain[1].fingerprint(hashes.SHA256()) == ca_cert_obj.fingerprint(hashes.SHA256())

    sans = inspect_server_cert_sans(certs_dir / "server.crt")
    assert "192.168.1.44" in sans
    assert "100.64.5.9" in sans
    assert "127.0.0.1" in sans

    ca_bytes_before = (certs_dir / "ca.crt").read_bytes()

    # Re-run with identical IPs -> MUST reuse existing certs cleanly
    second = ensure_pairing_tls_certs(certs_dir, candidate_ips=["192.168.1.44", "100.64.5.9"])
    assert second["regenerated"] is False
    assert second["reason"] == "up_to_date"
    assert (certs_dir / "ca.crt").read_bytes() == ca_bytes_before

    # New LAN/Tailscale IP -> MUST regenerate server.crt seamlessly while preserving existing CA
    third = ensure_pairing_tls_certs(
        certs_dir, candidate_ips=["192.168.1.44", "100.64.5.9", "100.64.88.12"]
    )
    assert third["regenerated"] is True
    assert third["reason"] == "san_mismatch"
    assert "100.64.88.12" in inspect_server_cert_sans(certs_dir / "server.crt")
    assert (certs_dir / "ca.crt").read_bytes() == ca_bytes_before

    # Near-expiry server cert (<= 7 days remaining) -> MUST auto-renew
    generate_dev_certs(out_dir=certs_dir, san_ips=["192.168.1.44"], valid_days=3)
    fourth = ensure_pairing_tls_certs(certs_dir, candidate_ips=["192.168.1.44"])
    assert fourth["regenerated"] is True
    assert fourth["reason"] == "expiring_soon"

    # Malformed server cert -> fails safely by regenerating clean chain
    bad_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired-dummy")])
    expired_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(bad_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now - timedelta(days=1))
        .sign(private_key=bad_key, algorithm=hashes.SHA256())
    )
    (certs_dir / "server.crt").write_bytes(expired_cert.public_bytes(serialization.Encoding.PEM))
    fifth = ensure_pairing_tls_certs(certs_dir, candidate_ips=["192.168.1.44"])
    assert fifth["regenerated"] is True


def test_post_pairing_ensure_certs_endpoint_with_csrf_and_qr_bundle(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """POST /api/pairing/ensure-certs generates certs cleanly and returns QR + SAN match."""
    certs_dir = tmp_path / "hub-certs"
    monkeypatch.setattr(
        "core_hub.pairing.detect_lan_ipv4_candidates",
        lambda: ["192.168.77.15"],
    )

    class _NoopLive(LiveSessionClient):
        def __init__(self) -> None:
            self._connected = False
            self._active_model = "gemini-3.8-live"

        @property
        def connected(self) -> bool:
            return self._connected

        @property
        def active_model(self) -> str | None:
            return self._active_model

        async def connect(self, **_kwargs: Any) -> None:
            pass

        async def close(self) -> None:
            pass

    settings = HubSettings(
        host_platform=OsPlatform.WINDOWS,
        sqlite_db_path=tmp_path / "pairing.db",
        secret_vault_path=tmp_path / "vault.bin",
        ca_cert_path=certs_dir / "ca.crt",
        auto_register_host_spoke=False,
        auto_connect_live=False,
        enable_desktop_audio=False,
        enable_hotkeys=False,
        enable_background_triage=False,
    )
    orch = OmniOrchestrator(
        settings=settings,
        live_client=_NoopLive(),
        memory_store=AsyncSQLiteMemoryStore(settings.sqlite_db_path),
    )
    app = create_app(settings=settings, orchestrator=orch, probe_keys_on_start=False)

    with TestClient(app) as client:
        csrf_bad = client.post(
            "/api/pairing/ensure-certs",
            headers={"Origin": "https://evil.example"},
            json={},
        )
        assert csrf_bad.status_code == 403

        resp = client.post("/api/pairing/ensure-certs", json={})
        assert resp.status_code == 200
        body = resp.json()
        assert body["ensureResult"]["regenerated"] is True
        assert body["caAvailable"] is True
        assert body["certSanMatchesIp"] is True
        assert body["selectedIp"] == "192.168.77.15"
        assert (certs_dir / "ca.crt").is_file()
        assert (certs_dir / "server.crt").is_file()
        assert body["qr"]["pathData"]
