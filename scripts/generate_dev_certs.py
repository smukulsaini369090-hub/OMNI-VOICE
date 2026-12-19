"""Generate local ECDSA P-256 dev CA, TLS server cert, and optional Android mTLS bundle."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from core_hub.tls_certs import GeneratedCertBundle

_REPO_ROOT = Path(__file__).resolve().parents[1]
_WORKSPACE_SRC_DIRS: tuple[Path, ...] = (
    _REPO_ROOT / "shared-contracts",
    _REPO_ROOT / "security-policy",
    _REPO_ROOT / "audio-pipeline",
    _REPO_ROOT / "core-hub",
    _REPO_ROOT / "workers",
    _REPO_ROOT / "mcp-adapters" / "windows",
    _REPO_ROOT / "mcp-adapters" / "macos",
    _REPO_ROOT / "mcp-adapters" / "linux",
)
_DEFAULT_OUT_DIR = Path("certs")
_DEFAULT_VALID_DAYS = 365

__all__ = ["GeneratedCertBundle", "generate_dev_certs", "main"]


def _tls_certs_module() -> Any:
    for src_dir in reversed(_WORKSPACE_SRC_DIRS):
        src_str = str(src_dir)
        if src_str not in sys.path:
            sys.path.insert(0, src_str)
    return importlib.import_module("core_hub.tls_certs")


def __getattr__(name: str) -> Any:
    if name == "GeneratedCertBundle":
        return _tls_certs_module().GeneratedCertBundle
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
    mod = _tls_certs_module()
    result: GeneratedCertBundle = mod.generate_dev_certs(
        out_dir=out_dir,
        san_ips=san_ips,
        san_dns=san_dns,
        include_android_client=include_android_client,
        p12_password=p12_password,
        valid_days=valid_days,
    )
    return result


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
