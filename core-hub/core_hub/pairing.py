"""LAN/Tailscale IPv4 discovery, SHA-256 CA fingerprinting, QR SVG geometry & pairing TTL."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import socket
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil  # type: ignore[import-untyped]
import segno
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from core_hub.tls_certs import generate_dev_certs

_VIRTUAL_ADAPTER_HINTS: tuple[str, ...] = (
    "vethernet",
    "wsl",
    "hyper-v",
    "vmware",
    "virtualbox",
    "docker",
    "vbox",
    "loopback",
)


def _score_ipv4_candidate(if_name: str, addr: str, default_route_ip: str | None) -> tuple[int, str]:
    """Rank active non-loopback IPv4 candidates: physical LAN & Tailscale first."""
    ip_obj = ipaddress.IPv4Address(addr)
    lower_if = if_name.lower()
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
        return (99, addr)
    if default_route_ip and addr == default_route_ip:
        return (0, addr)
    # Tailscale CGNAT range 100.64.0.0/10
    if ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
        return (1, addr)
    is_virtual = any(hint in lower_if for hint in _VIRTUAL_ADAPTER_HINTS)
    if not is_virtual and ip_obj.is_private:
        if "wi-fi" in lower_if or "wifi" in lower_if or "wlan" in lower_if:
            return (2, addr)
        return (3, addr)
    if not is_virtual:
        return (4, addr)
    return (10, addr)


def detect_lan_ipv4_candidates() -> list[str]:
    """Return ordered list of active LAN / Tailscale IPv4 addresses on this host."""
    default_ip: str | None = None
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("192.0.2.1", 80))
        cand = sock.getsockname()[0]
        if cand and not cand.startswith("127."):
            default_ip = cand

    scored: dict[str, tuple[int, str]] = {}
    with contextlib.suppress(Exception):
        for if_name, addrs in psutil.net_if_addrs().items():
            for snic in addrs:
                if snic.family != socket.AF_INET or not snic.address:
                    continue
                try:
                    ip_obj = ipaddress.IPv4Address(snic.address)
                except ValueError:
                    continue
                if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
                    continue
                rank = _score_ipv4_candidate(if_name, snic.address, default_ip)
                prev = scored.get(snic.address)
                if prev is None or rank < prev:
                    scored[snic.address] = rank

    if default_ip and default_ip not in scored:
        scored[default_ip] = (0, default_ip)

    ordered = sorted(scored.items(), key=lambda kv: kv[1])
    return [ip for ip, _ in ordered]


def compute_ca_sha256_fingerprint(ca_cert_path: Path) -> str:
    """Compute colon-separated uppercase SHA-256 fingerprint of a PEM CA certificate."""
    pem_bytes = ca_cert_path.read_bytes()
    cert = x509.load_pem_x509_certificate(pem_bytes)
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def inspect_server_cert_sans(server_cert_path: Path) -> tuple[str, ...]:
    """Return SubjectAlternativeName IP/DNS entries baked into server.crt, if readable."""
    if not server_cert_path.is_file():
        return ()
    try:
        cert = x509.load_pem_x509_certificate(server_cert_path.read_bytes())
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans: list[str] = [str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress)]
        sans.extend(str(dns) for dns in ext.value.get_values_for_type(x509.DNSName))
        return tuple(sans)
    except Exception:
        return ()


def _validate_pairing_host(host_ip: str) -> str:
    clean = host_ip.strip() or "127.0.0.1"
    raw = clean.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(raw)
        return f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
    except ValueError:
        pass
    if any(ch in clean for ch in ("/", "@", "?", "#", "\\", " ", "\t", "\r", "\n")):
        raise ValueError(f"Invalid pairing host: {host_ip!r}")
    if not all(c.isalnum() or c in ".-" for c in clean):
        raise ValueError(f"Invalid pairing hostname characters: {host_ip!r}")
    return clean


def build_pairing_payload(
    *,
    host_ip: str,
    port: int,
    bearer_token: str,
    ca_cert_path: Path | None = None,
    tls_enabled: bool = True,
) -> dict[str, Any]:
    """Construct strict Android pairing JSON payload for 1-scan / 1-paste onboarding."""
    clean_ip = _validate_pairing_host(host_ip)
    fingerprint = ""
    has_ca = ca_cert_path is not None and ca_cert_path.is_file()
    if has_ca and ca_cert_path is not None:
        with contextlib.suppress(Exception):
            fingerprint = compute_ca_sha256_fingerprint(ca_cert_path)
    scheme = "https" if (tls_enabled or has_ca) else "http"
    return {
        "hubUrl": f"{scheme}://{clean_ip}:{int(port)}",
        "bearerToken": bearer_token,
        "caSha256Fingerprint": fingerprint,
        "caCertPath": "/pairing/ca.crt",
    }


def generate_qr_svg_geometry(payload_json: str, *, border: int = 2) -> dict[str, Any]:
    """Encode payload string into pure SVG QR path geometry for zero-innerHTML DOM rendering."""
    qr = segno.make_qr(payload_json, error="M")
    width, height = qr.symbol_size(scale=1, border=border)
    commands: list[str] = []
    for r_idx, row in enumerate(qr.matrix):
        y = r_idx + border
        c_idx = 0
        row_len = len(row)
        while c_idx < row_len:
            if row[c_idx]:
                start_x = c_idx + border
                run = 1
                while c_idx + run < row_len and row[c_idx + run]:
                    run += 1
                commands.append(f"M{start_x} {y}h{run}v1h-{run}z")
                c_idx += run
            else:
                c_idx += 1
    return {
        "viewBox": f"0 0 {width} {height}",
        "matrixSize": width,
        "pathData": "".join(commands),
        "rawSvg": qr.svg_inline(scale=6, border=border, dark="#0d0f12", light="#f3f4f6"),
    }


class PairingWindowManager:
    """Explicit opt-in short-lived window guarding LAN dev-CA download endpoints."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._expires_at: float | None = None
        self._ttl_seconds: int = 300

    def enable(self, *, ttl_seconds: int = 300) -> float:
        """Open pairing window for `ttl_seconds` (capped cleanly between 30s and 900s)."""
        bounded = max(30, min(900, int(ttl_seconds)))
        self._ttl_seconds = bounded
        self._expires_at = self._clock() + float(bounded)
        return float(bounded)

    def disable(self) -> None:
        """Immediately close the pairing window."""
        self._expires_at = None

    def is_active(self) -> bool:
        """Return True only while pairing window is open and unexpired."""
        if self._expires_at is None:
            return False
        if self._clock() >= self._expires_at:
            self._expires_at = None
            return False
        return True

    def remaining_seconds(self) -> float:
        """Return remaining seconds on the active pairing window (0.0 when closed)."""
        if not self.is_active() or self._expires_at is None:
            return 0.0
        return round(max(0.0, self._expires_at - self._clock()), 1)

    def status(self) -> dict[str, Any]:
        """Return concise pairing window telemetry dictionary."""
        active = self.is_active()
        return {
            "pairingActive": active,
            "pairingRemainingS": self.remaining_seconds(),
            "ttlSeconds": self._ttl_seconds,
        }


def build_pairing_qr_bundle(
    *,
    port: int,
    bearer_token: str,
    ca_cert_path: Path | None,
    selected_ip: str | None = None,
    tls_enabled: bool = False,
) -> dict[str, Any]:
    """Assemble full loopback Operator Console pairing response with QR SVG geometry."""
    candidates = detect_lan_ipv4_candidates()
    chosen_ip = (
        selected_ip.strip()
        if selected_ip and selected_ip.strip()
        else (candidates[0] if candidates else "127.0.0.1")
    )
    payload = build_pairing_payload(
        host_ip=chosen_ip,
        port=port,
        bearer_token=bearer_token,
        ca_cert_path=ca_cert_path,
        tls_enabled=tls_enabled,
    )
    payload_json = json.dumps(payload, separators=(",", ":"))
    qr = generate_qr_svg_geometry(payload_json)
    server_cert = ca_cert_path.parent / "server.crt" if ca_cert_path else Path("certs/server.crt")
    sans = inspect_server_cert_sans(server_cert)
    has_ca = bool(ca_cert_path and ca_cert_path.is_file())
    return {
        "candidates": candidates,
        "selectedIp": chosen_ip,
        "tlsEnabled": tls_enabled,
        "listenerTlsActive": tls_enabled,
        "listenerTlsMismatch": bool(not tls_enabled and has_ca),
        "caAvailable": has_ca,
        "certSanMatchesIp": chosen_ip in sans if sans else False,
        "payload": payload,
        "payloadJson": payload_json,
        "qr": {
            "viewBox": qr["viewBox"],
            "matrixSize": qr["matrixSize"],
            "pathData": qr["pathData"],
        },
    }


def _cert_remaining_days(cert_path: Path, now: datetime) -> float | None:
    if not cert_path.is_file():
        return None
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return (cert.not_valid_after_utc - now).total_seconds() / 86400.0
    except Exception:
        return None


def ensure_pairing_tls_certs(
    certs_dir: Path,
    *,
    candidate_ips: Sequence[str] | None = None,
    min_remaining_days: int = 7,
    valid_days: int = 365,
) -> dict[str, Any]:
    """Ensure certs/ dev CA & TLS server certs exist, are unexpired, and match active SAN IPs."""
    resolved_dir = Path(certs_dir)
    ips_raw = (
        list(candidate_ips) if candidate_ips is not None else detect_lan_ipv4_candidates()
    )
    san_ips = list(dict.fromkeys(ip.strip() for ip in ips_raw if ip and ip.strip()))

    ca_crt = resolved_dir / "ca.crt"
    ca_key = resolved_dir / "ca.key"
    srv_crt = resolved_dir / "server.crt"
    srv_key = resolved_dir / "server.key"

    now = datetime.now(UTC)
    reason = "up_to_date"
    needs_regen = False
    ca_valid = False

    if ca_crt.is_file() and ca_key.is_file():
        ca_rem = _cert_remaining_days(ca_crt, now)
        if ca_rem is not None and ca_rem > float(min_remaining_days):
            ca_valid = True

    if not ca_valid:
        needs_regen = True
        reason = "expiring_soon" if (ca_crt.is_file() and ca_key.is_file()) else "missing"
    elif not (srv_crt.is_file() and srv_key.is_file()):
        needs_regen = True
        reason = "missing"
    else:
        srv_rem = _cert_remaining_days(srv_crt, now)
        if srv_rem is None or srv_rem <= float(min_remaining_days):
            needs_regen = True
            reason = "expiring_soon"
        else:
            existing_sans = set(inspect_server_cert_sans(srv_crt))
            expected_sans = {"127.0.0.1", "localhost", *san_ips}
            if not expected_sans.issubset(existing_sans):
                needs_regen = True
                reason = "san_mismatch"
            else:
                try:
                    chain_certs = x509.load_pem_x509_certificates(srv_crt.read_bytes())
                    ca_obj = x509.load_pem_x509_certificate(ca_crt.read_bytes())
                    if len(chain_certs) < 2:
                        chain_certs[0].verify_directly_issued_by(ca_obj)
                        srv_crt.write_bytes(
                            chain_certs[0].public_bytes(serialization.Encoding.PEM)
                            + ca_obj.public_bytes(serialization.Encoding.PEM)
                        )
                except Exception:
                    needs_regen = True
                    reason = "invalid_chain"

    if needs_regen:
        generate_dev_certs(
            out_dir=resolved_dir,
            san_ips=san_ips,
            valid_days=valid_days,
            reuse_existing_ca=ca_valid,
        )

    final_sans = list(inspect_server_cert_sans(srv_crt))
    fingerprint = ""
    with contextlib.suppress(Exception):
        fingerprint = compute_ca_sha256_fingerprint(ca_crt)
    expires_utc = ""
    with contextlib.suppress(Exception):
        cert_obj = x509.load_pem_x509_certificate(srv_crt.read_bytes())
        expires_utc = (
            cert_obj.not_valid_after_utc.isoformat(timespec="seconds").replace("+00:00", "Z")
        )
    if not expires_utc:
        expires_utc = (
            (now + timedelta(days=valid_days))
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )

    return {
        "regenerated": needs_regen,
        "reason": reason,
        "certDir": str(resolved_dir),
        "sanIps": final_sans,
        "caFingerprint": fingerprint,
        "expiresUtc": expires_utc,
    }
