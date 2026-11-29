"""Generate local ECDSA P-256 dev CA, TLS server cert, and optional Android mTLS bundle."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_DEFAULT_OUT_DIR: Final[Path] = Path("certs")
_DEFAULT_VALID_DAYS: Final[int] = 365

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True, slots=True)
class GeneratedCertBundle:
    """Paths to generated local development TLS/mTLS certificate artifacts."""

    out_dir: Path
    ca_cert_path: Path
    ca_key_path: Path
    server_cert_path: Path
    server_key_path: Path
    client_cert_path: Path | None = None
    client_key_path: Path | None = None
    client_p12_path: Path | None = None

    def to_dict(self) -> dict[str, str | None]:
        """Serialize bundle artifact paths into a JSON-friendly dictionary."""
        return {
            "outDir": str(self.out_dir),
            "caCert": str(self.ca_cert_path),
            "caKey": str(self.ca_key_path),
            "serverCert": str(self.server_cert_path),
            "serverKey": str(self.server_key_path),
            "clientCert": str(self.client_cert_path) if self.client_cert_path else None,
            "clientKey": str(self.client_key_path) if self.client_key_path else None,
            "clientP12": str(self.client_p12_path) if self.client_p12_path else None,
        }


def _parse_san_ips(san_ips: Sequence[str]) -> list[IpAddress]:
    ips: list[IpAddress] = [
        ipaddress.IPv4Address("127.0.0.1"),
        ipaddress.IPv6Address("::1"),
    ]
    seen: set[IpAddress] = set(ips)
    for raw in san_ips:
        cleaned = raw.strip()
        if not cleaned:
            raise ValueError("Invalid SAN IP address: value must not be empty")
        try:
            parsed = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid SAN IP address: {raw!r}") from exc
        if parsed not in seen:
            seen.add(parsed)
            ips.append(parsed)
    return ips


def _parse_san_dns(san_dns: Sequence[str]) -> list[str]:
    names: list[str] = ["localhost"]
    seen: set[str] = {"localhost"}
    for raw in san_dns:
        cleaned = raw.strip()
        if (
            not cleaned
            or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
            or "/" in cleaned
        ):
            raise ValueError(f"Invalid SAN DNS name: {raw!r}")
        lowered = cleaned.lower()
        if lowered not in seen:
            seen.add(lowered)
            names.append(cleaned)
    return names


def _generate_p256_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _write_pem_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_pem_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    pem_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem_bytes)
    if os.name == "posix":
        os.chmod(path, 0o600)


def _build_ca_certificate(
    ca_key: ec.EllipticCurvePrivateKey,
    *,
    now: datetime,
    valid_days: int,
) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OMNI-VOICE Dev"),
            x509.NameAttribute(NameOID.COMMON_NAME, "OMNI-VOICE Local Dev CA"),
        ]
    )
    ca_pub = ca_key.public_key()
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_pub)
    ca_valid_days = max(valid_days, 825)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=ca_valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
    )
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())


def _build_leaf_certificate(
    *,
    common_name: str,
    leaf_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    extended_key_usage: x509.ObjectIdentifier,
    now: datetime,
    valid_days: int,
    san_entries: Sequence[x509.GeneralName] = (),
) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OMNI-VOICE Dev"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    leaf_pub = leaf_key.public_key()
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=True,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([extended_key_usage]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_pub), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
    )
    if san_entries:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(list(san_entries)),
            critical=False,
        )
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())


def generate_dev_certs(
    *,
    out_dir: Path = _DEFAULT_OUT_DIR,
    san_ips: Sequence[str] = (),
    san_dns: Sequence[str] = (),
    include_android_client: bool = False,
    p12_password: str | None = None,
    valid_days: int = _DEFAULT_VALID_DAYS,
) -> GeneratedCertBundle:
    """Generate an ECDSA P-256 dev CA, TLS server cert/key, and optional Android mTLS bundle."""
    if valid_days <= 0:
        raise ValueError(f"valid_days must be positive, got {valid_days}")

    parsed_dns = _parse_san_dns(san_dns)
    parsed_ips = _parse_san_ips(san_ips)
    san_entries: list[x509.GeneralName] = [
        *(x509.DNSName(name) for name in parsed_dns),
        *(x509.IPAddress(addr) for addr in parsed_ips),
    ]

    resolved_out = Path(out_dir)
    resolved_out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)

    ca_key = _generate_p256_key()
    ca_cert = _build_ca_certificate(ca_key, now=now, valid_days=valid_days)

    server_key = _generate_p256_key()
    server_cert = _build_leaf_certificate(
        common_name=parsed_dns[0],
        leaf_key=server_key,
        ca_cert=ca_cert,
        ca_key=ca_key,
        extended_key_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        now=now,
        valid_days=valid_days,
        san_entries=san_entries,
    )

    ca_cert_path = resolved_out / "ca.crt"
    ca_key_path = resolved_out / "ca.key"
    server_cert_path = resolved_out / "server.crt"
    server_key_path = resolved_out / "server.key"

    _write_pem_cert(ca_cert_path, ca_cert)
    _write_pem_key(ca_key_path, ca_key)
    _write_pem_cert(server_cert_path, server_cert)
    _write_pem_key(server_key_path, server_key)

    client_cert_path: Path | None = None
    client_key_path: Path | None = None
    client_p12_path: Path | None = None

    if include_android_client:
        client_key = _generate_p256_key()
        client_cert = _build_leaf_certificate(
            common_name="omni-voice-android-spoke",
            leaf_key=client_key,
            ca_cert=ca_cert,
            ca_key=ca_key,
            extended_key_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
            now=now,
            valid_days=valid_days,
        )

        client_cert_path = resolved_out / "android-client.crt"
        client_key_path = resolved_out / "android-client.key"
        client_p12_path = resolved_out / "android-client.p12"

        _write_pem_cert(client_cert_path, client_cert)
        _write_pem_key(client_key_path, client_key)

        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(p12_password.encode("utf-8"))
            if p12_password
            else serialization.NoEncryption()
        )
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=b"omni-voice-android-spoke",
            key=client_key,
            cert=client_cert,
            cas=[ca_cert],
            encryption_algorithm=encryption,
        )
        client_p12_path.write_bytes(p12_bytes)
        if os.name == "posix":
            os.chmod(client_p12_path, 0o600)

    return GeneratedCertBundle(
        out_dir=resolved_out,
        ca_cert_path=ca_cert_path,
        ca_key_path=ca_key_path,
        server_cert_path=server_cert_path,
        server_key_path=server_key_path,
        client_cert_path=client_cert_path,
        client_key_path=client_key_path,
        client_p12_path=client_p12_path,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint generating local dev TLS certificates and printing JSON paths."""
    parser = argparse.ArgumentParser(
        description=(
            "Generate ECDSA P-256 dev CA, server TLS cert, and optional Android mTLS bundle."
        )
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=_DEFAULT_OUT_DIR,
        help="Output directory for generated PEM and PKCS#12 files (default: ./certs).",
    )
    parser.add_argument(
        "--san-ip",
        action="append",
        default=[],
        help="Additional IP SAN (repeatable, e.g. Tailscale IP 100.64.x.y).",
    )
    parser.add_argument(
        "--san-dns",
        action="append",
        default=[],
        help="Additional DNS SAN (repeatable, e.g. hub.tailnet.ts.net).",
    )
    parser.add_argument(
        "--android-client",
        action="store_true",
        help="Also generate Android mTLS client certificate, private key, and PKCS#12 bundle.",
    )
    parser.add_argument(
        "--p12-password",
        default=None,
        help="Optional password protecting android-client.p12 (defaults to unencrypted).",
    )
    parser.add_argument(
        "--valid-days",
        type=int,
        default=_DEFAULT_VALID_DAYS,
        help="Certificate validity lifetime in days (default: 365).",
    )
    args = parser.parse_args(argv)

    bundle = generate_dev_certs(
        out_dir=args.out_dir,
        san_ips=args.san_ip,
        san_dns=args.san_dns,
        include_android_client=args.android_client,
        p12_password=args.p12_password,
        valid_days=args.valid_days,
    )
    sys.stdout.write(json.dumps(bundle.to_dict(), indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
