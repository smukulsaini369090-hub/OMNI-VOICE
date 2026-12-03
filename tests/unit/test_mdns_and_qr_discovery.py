"""Unit tests for pure-stdlib Core Hub mDNS broadcast, live TLS SAN reload, and discovery config."""

from __future__ import annotations

import asyncio
import socket
import ssl
import struct
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.pairing import (
    compute_ca_sha256_fingerprint,
    ensure_pairing_tls_certs,
    inspect_server_cert_sans,
)
from cryptography import x509
from fastapi.testclient import TestClient


def test_dns_name_codec_roundtrip_and_pointer_loop_guard() -> None:
    from core_hub.mdns_advertiser import (
        decode_dns_name,
        decode_txt_rdata,
        encode_dns_name,
        encode_txt_rdata,
    )

    wire = encode_dns_name("_omnivoice._tcp.local.")
    assert wire.endswith(b"\x00")
    decoded, next_offset = decode_dns_name(wire, 0)
    assert decoded == "_omnivoice._tcp.local"
    assert next_offset == len(wire)

    # Compression pointer loop (self-referential 0xC000) must raise ValueError cleanly.
    loop_packet = struct.pack("!H", 0xC000)
    with pytest.raises(ValueError, match="pointer|loop|compression"):
        decode_dns_name(loop_packet, 0)

    txt_wire = encode_txt_rdata(
        {
            "v": "1",
            "path": "/mcp",
            "ws": "/ws/audio",
            "tls": "1",
            "fp": "aa" * 32,
        }
    )
    parsed_txt = decode_txt_rdata(txt_wire)
    assert parsed_txt["path"] == "/mcp"
    assert parsed_txt["ws"] == "/ws/audio"
    assert parsed_txt["tls"] == "1"
    assert parsed_txt["fp"] == "aa" * 32


def test_mdns_response_packet_encodes_ptr_srv_txt_and_a_records() -> None:
    from core_hub.mdns_advertiser import (
        DNS_TYPE_A,
        DNS_TYPE_PTR,
        DNS_TYPE_SRV,
        DNS_TYPE_TXT,
        SERVICE_TYPE_FQDN,
        build_mdns_query_packet,
        build_mdns_response_packet,
        parse_mdns_queries,
        parse_mdns_response_records,
    )

    query_pkt = build_mdns_query_packet(SERVICE_TYPE_FQDN, qtype=DNS_TYPE_PTR, unicast=True)
    queries = parse_mdns_queries(query_pkt)
    assert queries == [("_omnivoice._tcp.local", DNS_TYPE_PTR, True)]

    fp_hex = "ab" * 32
    resp_pkt = build_mdns_response_packet(
        instance_fqdn="OMNI-VOICE-PC._omnivoice._tcp.local.",
        host_fqdn="omni-pc.local.",
        port=8765,
        ipv4_addresses=("192.168.1.44", "10.46.59.235"),
        txt_attributes={
            "v": "1",
            "ver": "2.5.1",
            "tls": "1",
            "path": "/mcp",
            "ws": "/ws/audio",
            "fp": fp_hex,
        },
        ttl=120,
    )
    records = parse_mdns_response_records(resp_pkt)
    rtypes = {rec["type"] for rec in records}
    assert {DNS_TYPE_PTR, DNS_TYPE_SRV, DNS_TYPE_TXT, DNS_TYPE_A}.issubset(rtypes)

    srv = next(rec for rec in records if rec["type"] == DNS_TYPE_SRV)
    assert srv["port"] == 8765
    assert srv["target"] == "omni-pc.local"

    txt = next(rec for rec in records if rec["type"] == DNS_TYPE_TXT)
    assert txt["txt"]["fp"] == fp_hex
    assert txt["txt"]["tls"] == "1"

    a_ips = {rec["ip"] for rec in records if rec["type"] == DNS_TYPE_A}
    assert a_ips == {"192.168.1.44", "10.46.59.235"}


@pytest.mark.asyncio
async def test_mdns_advertiser_replies_to_ptr_and_handles_ip_drift(tmp_path: Path) -> None:
    from core_hub.mdns_advertiser import (
        DNS_TYPE_A,
        DNS_TYPE_PTR,
        DNS_TYPE_SRV,
        SERVICE_TYPE_FQDN,
        MdnsHubAdvertiser,
        build_mdns_query_packet,
        parse_mdns_response_records,
    )

    certs_dir = tmp_path / "certs"
    ensure_pairing_tls_certs(certs_dir)
    ca_cert = certs_dir / "ca.crt"
    expected_fp = compute_ca_sha256_fingerprint(ca_cert).replace(":", "").lower()

    current_ips: list[tuple[str, ...]] = [("192.168.1.25",)]
    ip_change_events: list[tuple[str, ...]] = []

    advertiser = MdnsHubAdvertiser(
        port=8765,
        ca_cert_path=ca_cert,
        tls_enabled=True,
        version="2.6.0",
        ip_provider=lambda: current_ips[0],
        on_ip_change=lambda ips: ip_change_events.append(ips),
        bind_host="127.0.0.1",
        mdns_port=0,
        multicast_target=("127.0.0.1", 0),
        refresh_interval_s=0.05,
        join_multicast=False,
    )
    await advertiser.start()
    try:
        snap = advertiser.snapshot()
        assert snap["active"] is True
        assert snap["port"] == 8765
        assert snap["caSha256Fingerprint"] == expected_fp
        bound_port = advertiser.bound_port
        assert bound_port is not None and bound_port > 0

        # Send a real UDP unicast-bit PTR query over loopback and receive the mDNS answer.
        client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client_sock.settimeout(2.0)
        try:
            query = build_mdns_query_packet(SERVICE_TYPE_FQDN, qtype=DNS_TYPE_PTR, unicast=True)
            client_sock.sendto(query, ("127.0.0.1", bound_port))
            raw_reply, _ = await asyncio.to_thread(client_sock.recvfrom, 4096)
        finally:
            client_sock.close()

        records = parse_mdns_response_records(raw_reply)
        srv = next(rec for rec in records if rec["type"] == DNS_TYPE_SRV)
        assert srv["port"] == 8765
        assert {rec["ip"] for rec in records if rec["type"] == DNS_TYPE_A} == {"192.168.1.25"}

        # Simulate switching Wi-Fi -> Hotspot IP drift.
        current_ips[0] = ("10.46.59.235",)
        await asyncio.sleep(0.18)
        assert ("10.46.59.235",) in ip_change_events
        assert advertiser.snapshot()["advertisedIps"] == ["10.46.59.235"]
    finally:
        await advertiser.stop()
        assert advertiser.snapshot()["active"] is False


@pytest.mark.asyncio
async def test_mdns_advertiser_bind_failure_degrades_gracefully(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from core_hub.mdns_advertiser import MdnsHubAdvertiser

    class FailingSocket:
        def setsockopt(self, *args: Any, **kwargs: Any) -> None:
            return None

        def setblocking(self, flag: bool) -> None:
            return None

        def bind(self, addr: tuple[str, int]) -> None:
            raise OSError("Address already in use")

        def close(self) -> None:
            return None

    advertiser = MdnsHubAdvertiser(
        port=8765,
        ca_cert_path=None,
        tls_enabled=True,
        version="2.6.0",
        ip_provider=lambda: ("127.0.0.1",),
        bind_host="127.0.0.1",
        mdns_port=0,
        join_multicast=False,
        socket_factory=FailingSocket,  # type: ignore[arg-type]
    )
    await advertiser.start()
    snap = advertiser.snapshot()
    assert snap["active"] is False
    assert snap["lastError"] is not None
    await advertiser.stop()


@pytest.mark.asyncio
async def test_live_ssl_context_reloads_new_server_cert_sans_in_memory(tmp_path: Path) -> None:
    from core_hub.mdns_advertiser import (
        clear_active_ssl_contexts,
        register_active_ssl_context,
        reload_active_ssl_context,
    )

    certs_dir = tmp_path / "certs"
    ensure_pairing_tls_certs(certs_dir, candidate_ips=("192.168.50.10",))
    ca_file = certs_dir / "ca.crt"
    srv_file = certs_dir / "server.crt"
    key_file = certs_dir / "server.key"

    assert "192.168.50.10" in inspect_server_cert_sans(srv_file)

    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ssl.load_cert_chain(certfile=str(srv_file), keyfile=str(key_file))

    clear_active_ssl_contexts()
    register_active_ssl_context(server_ssl, certfile=srv_file, keyfile=key_file)
    try:
        async def handle_client(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            await reader.read(16)
            writer.write(b"OK")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle_client, "127.0.0.1", 0, ssl=server_ssl)
        port = int(server.sockets[0].getsockname()[1])
        try:
            # Regenerate server.crt with new hotspot IP keeping ca.crt, then reload SSLContext.
            ensure_pairing_tls_certs(certs_dir, candidate_ips=("10.46.59.235",))
            reloaded = reload_active_ssl_context()
            assert reloaded >= 1

            client_ssl = ssl.create_default_context(cafile=str(ca_file))
            reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client_ssl)
            try:
                peercert_der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(peercert_der)
                san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                ip_strs = {str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress)}
                assert "10.46.59.235" in ip_strs
                writer.write(b"ping")
                await writer.drain()
                assert await reader.readexactly(2) == b"OK"
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
    finally:
        clear_active_ssl_contexts()


def test_hub_settings_mdns_env_and_health_endpoint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("OMNI_HUB_PORT", "8899")
    monkeypatch.setenv("OMNI_ENABLE_MDNS", "false")
    monkeypatch.setenv("OMNI_MDNS_REFRESH_S", "22.5")
    monkeypatch.setenv("OMNI_SQLITE_DB_PATH", str(tmp_path / "hub.db"))
    monkeypatch.setenv("OMNI_AUDIT_LOG_PATH", str(tmp_path / "actions.jsonl"))

    cfg = HubSettings.from_env(dotenv_path=tmp_path / "nonexistent.env")
    assert cfg.hub_port == 8899
    assert cfg.enable_mdns_discovery is False
    assert cfg.mdns_refresh_interval_s == 22.5

    app = create_app(
        settings=HubSettings(
            sqlite_db_path=tmp_path / "hub2.db",
            audit_log_path=tmp_path / "actions2.jsonl",
            enable_mdns_discovery=False,
        ),
        probe_keys_on_start=False,
    )
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        payload = resp.json()
        assert "mdns" in payload
        assert payload["mdns"]["serviceType"] == "_omnivoice._tcp"
        assert payload["mdns"]["active"] is False
