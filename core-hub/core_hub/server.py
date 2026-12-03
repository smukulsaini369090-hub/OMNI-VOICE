"""Uvicorn launcher registering live SSLContext for dynamic SAN hot-reloading."""

from __future__ import annotations

import argparse
import os
import ssl
import sys
from collections.abc import Callable
from pathlib import Path

import uvicorn

from core_hub.mdns_advertiser import clear_active_ssl_contexts, register_active_ssl_context


def build_uvicorn_config(argv: list[str] | None = None) -> uvicorn.Config:
    """Parse CLI args compatible with uvicorn flags and wire ssl_context_factory."""
    parser = argparse.ArgumentParser(description="OMNI-VOICE Core Hub Uvicorn TLS Server")
    parser.add_argument("app", nargs="?", default="core_hub.app:create_app")
    parser.add_argument("--factory", action="store_true")
    parser.add_argument("--no-proxy-headers", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--env-file", default=None)
    parser.add_argument("--ssl-certfile", default=None)
    parser.add_argument("--ssl-keyfile", default=None)
    args = parser.parse_args(argv)

    os.environ["OMNI_HUB_PORT"] = str(args.port)
    certfile = Path(args.ssl_certfile).resolve() if args.ssl_certfile else None
    keyfile = Path(args.ssl_keyfile).resolve() if args.ssl_keyfile else None

    def _ssl_context_factory(
        _config: uvicorn.Config,
        default_factory: Callable[[], ssl.SSLContext],
    ) -> ssl.SSLContext:
        ctx = default_factory()
        if certfile is not None and keyfile is not None:
            register_active_ssl_context(ctx, certfile=certfile, keyfile=keyfile)
        return ctx

    use_ssl_factory = certfile is not None and keyfile is not None
    return uvicorn.Config(
        args.app,
        factory=args.factory,
        proxy_headers=not args.no_proxy_headers,
        host=args.host,
        port=args.port,
        env_file=args.env_file,
        ssl_certfile=str(certfile) if certfile is not None else None,
        ssl_keyfile=str(keyfile) if keyfile is not None else None,
        ssl_context_factory=_ssl_context_factory if use_ssl_factory else None,
    )


def main(argv: list[str] | None = None) -> int:
    """Run Core Hub via Uvicorn with dynamic in-memory TLS cert-chain reload support."""
    config = build_uvicorn_config(argv)
    server = uvicorn.Server(config)
    try:
        server.run()
    finally:
        clear_active_ssl_contexts()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
