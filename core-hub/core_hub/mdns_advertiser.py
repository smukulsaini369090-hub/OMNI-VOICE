"""Pure-stdlib RFC 6762/6763 mDNS responder and live TLS SAN context reload helper."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import socket
import ssl
import struct
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import structlog

from core_hub.pairing import compute_ca_sha256_fingerprint, detect_lan_ipv4_candidates

_LOGGER = structlog.get_logger(__name__)

MDNS_MCAST_IPV4 = "224.0.0.251"
MDNS_PORT = 5353
SERVICE_TYPE_BASE = "_omnivoice._tcp"
SERVICE_TYPE_FQDN = "_omnivoice._tcp.local."
DNS_SD_ENUM_FQDN = "_services._dns-sd._udp.local."
DEFAULT_TTL_SECONDS = 120

DNS_TYPE_A = 1
DNS_TYPE_PTR = 12
DNS_TYPE_TXT = 16
DNS_TYPE_SRV = 33
DNS_TYPE_ANY = 255
DNS_CLASS_IN = 1
DNS_CLASS_CACHE_FLUSH = 0x8001

_SAFE_LABEL_RE = re.compile(r"[^a-z0-9-]+")
_SSL_REGISTRY_LOCK = threading.Lock()
_ACTIVE_SSL_CONTEXTS: list[tuple[ssl.SSLContext, Path, Path]] = []


def register_active_ssl_context(
    ctx: ssl.SSLContext,
    *,
    certfile: Path,
    keyfile: Path,
) -> None:
    """Register the active server SSLContext for hot cert-chain reloads on LAN IP drift."""
    with _SSL_REGISTRY_LOCK:
        for existing_ctx, _, _ in _ACTIVE_SSL_CONTEXTS:
            if existing_ctx is ctx:
                return
        _ACTIVE_SSL_CONTEXTS.append((ctx, certfile, keyfile))


def clear_active_ssl_contexts() -> None:
    """Clear registered active SSLContext references (used cleanly during teardown/tests)."""
    with _SSL_REGISTRY_LOCK:
        _ACTIVE_SSL_CONTEXTS.clear()


def reload_active_ssl_context() -> int:
    """Reload server cert chains on active SSLContexts after SAN regeneration."""
    with _SSL_REGISTRY_LOCK:
        entries = list(_ACTIVE_SSL_CONTEXTS)
    reloaded = 0
    for ctx, certfile, keyfile in entries:
        if not certfile.is_file() or not keyfile.is_file():
            continue
        try:
            ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
            reloaded += 1
        except (OSError, ssl.SSLError) as exc:
            _LOGGER.warning(
                "tls.hot_reload_failed",
                certfile=str(certfile),
                error=str(exc),
            )
    if reloaded:
        _LOGGER.info("tls.hot_reloaded", contexts=reloaded)
    return reloaded


def _sanitize_dns_host_label(raw: str) -> str:
    cleaned = _SAFE_LABEL_RE.sub("-", raw.strip().lower()).strip("-")
    if not cleaned:
        cleaned = "omni-voice-hub"
    return cleaned[:63].strip("-") or "omni-voice-hub"


def _sanitize_instance_label(raw: str) -> str:
    cleaned = "".join(ch for ch in raw.strip() if 32 <= ord(ch) < 127 and ch != ".")
    cleaned = cleaned or "OMNI-VOICE-Hub"
    encoded = cleaned.encode("utf-8")[:63]
    return encoded.decode("utf-8", errors="ignore").strip() or "OMNI-VOICE-Hub"


def encode_dns_name(name: str) -> bytes:
    """Encode an uncompressed DNS domain name into wire labels terminated by root 0x00."""
    stripped = name.strip().rstrip(".")
    if not stripped:
        return b"\x00"
    parts = [part for part in stripped.split(".") if part]
    out = bytearray()
    for part in parts:
        raw = part.encode("utf-8")
        if not (1 <= len(raw) <= 63):
            raise ValueError(f"Invalid DNS label length ({len(raw)}) in {name!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise ValueError(f"DNS name exceeds 255 wire bytes: {name!r}")
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name with compression-pointer cycle protection."""
    labels: list[str] = []
    pos = offset
    next_offset: int | None = None
    visited: set[int] = set()
    pkt_len = len(packet)

    while True:
        if pos >= pkt_len:
            raise ValueError("Truncated DNS name in packet")
        if pos in visited:
            raise ValueError("DNS compression pointer loop detected")
        visited.add(pos)

        length = packet[pos]
        if length == 0:
            if next_offset is None:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= pkt_len:
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            if pointer >= pkt_len:
                raise ValueError("Out-of-bounds DNS compression pointer")
            if next_offset is None:
                next_offset = pos + 2
            pos = pointer
            continue
        if (length & 0xC0) != 0:
            raise ValueError(f"Unsupported DNS label prefix 0x{length:02x}")
        pos += 1
        if pos + length > pkt_len:
            raise ValueError("Truncated DNS label payload")
        labels.append(packet[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length

    return ".".join(labels), (next_offset if next_offset is not None else pos + 1)


def encode_txt_rdata(attrs: Mapping[str, str]) -> bytes:
    """Encode key=value TXT strings per RFC 6763 Section 6."""
    if not attrs:
        return b"\x00"
    out = bytearray()
    for key, value in attrs.items():
        entry = f"{key}={value}".encode()
        if len(entry) > 255:
            entry = entry[:255]
        out.append(len(entry))
        out.extend(entry)
    return bytes(out)


def decode_txt_rdata(rdata: bytes) -> dict[str, str]:
    """Decode RFC 6763 length-prefixed TXT strings into key/value map."""
    result: dict[str, str] = {}
    pos = 0
    total = len(rdata)
    while pos < total:
        length = rdata[pos]
        pos += 1
        if length == 0 or pos + length > total:
            break
        item = rdata[pos : pos + length].decode("utf-8", errors="replace")
        pos += length
        if "=" in item:
            k, v = item.split("=", 1)
            result[k] = v
        elif item:
            result[item] = ""
    return result


def build_mdns_query_packet(
    qname: str,
    *,
    qtype: int = DNS_TYPE_PTR,
    unicast: bool = False,
) -> bytes:
    """Build an RFC 6762 mDNS query packet for active querying and unit tests."""
    qclass = DNS_CLASS_IN | (0x8000 if unicast else 0x0000)
    header = struct.pack("!HHHHHH", 0, 0x0000, 1, 0, 0, 0)
    return header + encode_dns_name(qname) + struct.pack("!HH", qtype, qclass)


def parse_mdns_queries(packet: bytes) -> list[tuple[str, int, bool]]:
    """Parse mDNS question entries into (lowercase_qname, qtype, unicast_requested)."""
    if len(packet) < 12:
        raise ValueError("Packet too short for DNS header")
    _tx_id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) != 0:
        return []
    offset = 12
    queries: list[tuple[str, int, bool]] = []
    for _ in range(qdcount):
        qname, offset = decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("Truncated DNS question trailer")
        qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        unicast_requested = bool(qclass & 0x8000)
        queries.append((qname.lower().rstrip("."), qtype, unicast_requested))
    return queries


def _pack_rr(
    name: str,
    rtype: int,
    rclass: int,
    ttl: int,
    rdata: bytes,
) -> bytes:
    return (
        encode_dns_name(name)
        + struct.pack("!HHIH", rtype, rclass, max(0, ttl), len(rdata))
        + rdata
    )


def build_mdns_response_packet(
    *,
    instance_fqdn: str,
    host_fqdn: str,
    port: int,
    ipv4_addresses: tuple[str, ...],
    txt_attributes: Mapping[str, str],
    ttl: int = DEFAULT_TTL_SECONDS,
    service_type_fqdn: str = SERVICE_TYPE_FQDN,
    include_enum_ptr: bool = False,
) -> bytes:
    """Build an RFC 6762 mDNS response carrying PTR, SRV, TXT, and A records."""
    records: list[bytes] = []
    if include_enum_ptr:
        records.append(
            _pack_rr(
                DNS_SD_ENUM_FQDN,
                DNS_TYPE_PTR,
                DNS_CLASS_IN,
                ttl,
                encode_dns_name(service_type_fqdn),
            )
        )
    records.append(
        _pack_rr(
            service_type_fqdn,
            DNS_TYPE_PTR,
            DNS_CLASS_IN,
            ttl,
            encode_dns_name(instance_fqdn),
        )
    )
    srv_rdata = struct.pack("!HHH", 0, 0, port) + encode_dns_name(host_fqdn)
    records.append(
        _pack_rr(
            instance_fqdn,
            DNS_TYPE_SRV,
            DNS_CLASS_CACHE_FLUSH,
            ttl,
            srv_rdata,
        )
    )
    records.append(
        _pack_rr(
            instance_fqdn,
            DNS_TYPE_TXT,
            DNS_CLASS_CACHE_FLUSH,
            ttl,
            encode_txt_rdata(txt_attributes),
        )
    )
    for ip_str in ipv4_addresses:
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ipaddress.AddressValueError:
            continue
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            continue
        records.append(
            _pack_rr(
                host_fqdn,
                DNS_TYPE_A,
                DNS_CLASS_CACHE_FLUSH,
                ttl,
                ip_obj.packed,
            )
        )

    header = struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
    return header + b"".join(records)


def parse_mdns_response_records(packet: bytes) -> list[dict[str, Any]]:
    """Decode answer/authority/additional resource records from an mDNS response packet."""
    if len(packet) < 12:
        raise ValueError("Packet too short for DNS header")
    _tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) == 0:
        raise ValueError("Packet is not a DNS response")
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_dns_name(packet, offset)
        offset += 4

    parsed: list[dict[str, Any]] = []
    total_rr = ancount + nscount + arcount
    for _ in range(total_rr):
        name, offset = decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("Truncated DNS resource record header")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("Truncated DNS RDATA")
        rdata_start = offset
        rdata = packet[offset : offset + rdlength]
        offset += rdlength

        entry: dict[str, Any] = {
            "name": name,
            "type": rtype,
            "class": rclass,
            "ttl": ttl,
        }
        if rtype == DNS_TYPE_PTR:
            target, _ = decode_dns_name(packet, rdata_start)
            entry["target"] = target
        elif rtype == DNS_TYPE_SRV and rdlength >= 6:
            priority, weight, srv_port = struct.unpack("!HHH", rdata[:6])
            target, _ = decode_dns_name(packet, rdata_start + 6)
            entry["priority"] = priority
            entry["weight"] = weight
            entry["port"] = srv_port
            entry["target"] = target
        elif rtype == DNS_TYPE_TXT:
            entry["txt"] = decode_txt_rdata(rdata)
        elif rtype == DNS_TYPE_A and rdlength == 4:
            entry["ip"] = str(ipaddress.IPv4Address(rdata))
        parsed.append(entry)
    return parsed


class _MdnsDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, advertiser: MdnsHubAdvertiser) -> None:
        self._advertiser = advertiser

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._advertiser.handle_datagram(data, addr)


class MdnsHubAdvertiser:
    """Async RFC 6762/6763 UDP 5353 responder and LAN IP drift monitor for Core Hub."""

    def __init__(
        self,
        *,
        port: int,
        ca_cert_path: Path | None,
        tls_enabled: bool,
        version: str,
        service_label: str | None = None,
        ip_provider: Callable[[], Sequence[str]] = detect_lan_ipv4_candidates,
        on_ip_change: Callable[[tuple[str, ...]], Any] | None = None,
        bind_host: str = "",
        mdns_port: int = MDNS_PORT,
        multicast_target: tuple[str, int] = (MDNS_MCAST_IPV4, MDNS_PORT),
        refresh_interval_s: float = 15.0,
        join_multicast: bool = True,
        socket_factory: Callable[[], socket.socket] | None = None,
    ) -> None:
        self._port = int(port)
        self._ca_cert_path = ca_cert_path
        self._tls_enabled = tls_enabled
        self._version = version
        raw_host = socket.gethostname() or "omni-pc"
        self._instance_label = _sanitize_instance_label(
            service_label or f"OMNI-VOICE-{raw_host}"
        )
        self._instance_fqdn = f"{self._instance_label}.{SERVICE_TYPE_FQDN}"
        self._host_fqdn = f"{_sanitize_dns_host_label(raw_host)}.local."
        self._ip_provider = ip_provider
        self._on_ip_change = on_ip_change
        self._bind_host = bind_host
        self._mdns_port = int(mdns_port)
        self._multicast_target = multicast_target
        self._refresh_interval_s = max(0.05, float(refresh_interval_s))
        self._join_multicast = join_multicast
        self._socket_factory = socket_factory or (
            lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        )

        self._sock: socket.socket | None = None
        self._transport: asyncio.DatagramTransport | None = None
        self._refresh_task: asyncio.Task[None] | None = None
        self._announce_task: asyncio.Task[None] | None = None
        self._active = False
        self._last_error: str | None = None
        self._current_ips: tuple[str, ...] = ()
        self._joined_mcast_ifaces: set[str] = set()

    @property
    def bound_port(self) -> int | None:
        if self._sock is None:
            return None
        try:
            sockname = self._sock.getsockname()
            return int(sockname[1])
        except OSError:
            return None

    def _current_fingerprint_hex(self) -> str:
        if self._ca_cert_path is None or not self._ca_cert_path.is_file():
            return ""
        try:
            return compute_ca_sha256_fingerprint(self._ca_cert_path).replace(":", "").lower()
        except Exception:  # noqa: BLE001
            return ""

    def _refresh_ips_snapshot(self) -> tuple[str, ...]:
        raw = self._ip_provider()
        cleaned = tuple(dict.fromkeys(str(ip).strip() for ip in raw if str(ip).strip()))
        self._current_ips = cleaned
        return cleaned

    def _build_packet(
        self,
        *,
        ttl: int = DEFAULT_TTL_SECONDS,
        include_enum_ptr: bool = False,
    ) -> bytes:
        ips = self._current_ips or self._refresh_ips_snapshot()
        fp_hex = self._current_fingerprint_hex()
        txt_attrs: dict[str, str] = {
            "v": "1",
            "ver": self._version,
            "tls": "1" if self._tls_enabled else "0",
            "path": "/mcp",
            "ws": "/ws/audio",
        }
        if fp_hex:
            txt_attrs["fp"] = fp_hex
        return build_mdns_response_packet(
            instance_fqdn=self._instance_fqdn,
            host_fqdn=self._host_fqdn,
            port=self._port,
            ipv4_addresses=ips,
            txt_attributes=txt_attrs,
            ttl=ttl,
            include_enum_ptr=include_enum_ptr,
        )

    def _join_multicast_memberships(self, ips: tuple[str, ...]) -> None:
        if not self._join_multicast or self._sock is None:
            return
        mcast_bytes = socket.inet_aton(MDNS_MCAST_IPV4)
        candidate_iface_bytes: list[tuple[str, bytes]] = [("inaddr_any", b"\x00\x00\x00\x00")]
        for ip in ips:
            try:
                candidate_iface_bytes.append((ip, socket.inet_aton(ip)))
            except OSError:
                continue
        for iface_key, iface_bytes in candidate_iface_bytes:
            if iface_key in self._joined_mcast_ifaces:
                continue
            try:
                mreq = struct.pack("=4s4s", mcast_bytes, iface_bytes)
                self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                self._joined_mcast_ifaces.add(iface_key)
            except OSError:
                continue

    def _send_multicast_packet(self, packet: bytes) -> None:
        if self._sock is None:
            return
        mcast_host, mcast_port = self._multicast_target
        effective_port = mcast_port or self.bound_port or MDNS_PORT
        target = (mcast_host, effective_port)
        if not self._join_multicast:
            with contextlib.suppress(OSError):
                self._sock.sendto(packet, target)
            return

        sent_any = False
        for iface_ip in self._current_ips:
            try:
                self._sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_MULTICAST_IF,
                    socket.inet_aton(iface_ip),
                )
                self._sock.sendto(packet, target)
                sent_any = True
            except OSError:
                continue
        if not sent_any:
            with contextlib.suppress(OSError):
                self._sock.sendto(packet, target)

    def handle_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        """Inspect an incoming UDP mDNS query and answer if OMNI-VOICE matches."""
        if not self._active or self._sock is None:
            return
        try:
            queries = parse_mdns_queries(data)
        except ValueError:
            return
        if not queries:
            return

        service_type_norm = SERVICE_TYPE_FQDN.rstrip(".").lower()
        instance_norm = self._instance_fqdn.rstrip(".").lower()
        host_norm = self._host_fqdn.rstrip(".").lower()
        enum_norm = DNS_SD_ENUM_FQDN.rstrip(".").lower()

        matched = False
        wants_unicast = False
        include_enum = False
        for qname, qtype, unicast in queries:
            if qname == enum_norm and qtype in (DNS_TYPE_PTR, DNS_TYPE_ANY):
                matched = True
                include_enum = True
                wants_unicast = wants_unicast or unicast
            elif qname in {service_type_norm, instance_norm, host_norm}:
                matched = True
                wants_unicast = wants_unicast or unicast

        if not matched:
            return

        response_pkt = self._build_packet(
            ttl=DEFAULT_TTL_SECONDS,
            include_enum_ptr=include_enum,
        )
        if wants_unicast and self._transport is not None:
            with contextlib.suppress(OSError):
                self._transport.sendto(response_pkt, addr)
        self._send_multicast_packet(response_pkt)

    async def start(self) -> None:
        """Bind mDNS UDP socket, announce service, and start LAN IP change watcher."""
        if self._active:
            return
        self._refresh_ips_snapshot()
        sock = self._socket_factory()
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                with contextlib.suppress(OSError):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.setblocking(False)
            sock.bind((self._bind_host, self._mdns_port))
            if self._join_multicast:
                with contextlib.suppress(OSError):
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                with contextlib.suppress(OSError):
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        except OSError as exc:
            with contextlib.suppress(OSError):
                sock.close()
            self._last_error = str(exc)
            self._active = False
            _LOGGER.warning("mdns.bind_failed", error=str(exc), port=self._mdns_port)
            return

        self._sock = sock
        self._join_multicast_memberships(self._current_ips)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _MdnsDatagramProtocol(self),
            sock=sock,
        )
        self._transport = transport
        self._active = True
        self._last_error = None
        self._send_multicast_packet(self._build_packet(ttl=DEFAULT_TTL_SECONDS))
        self._announce_task = asyncio.create_task(self._initial_announce_burst())
        self._refresh_task = asyncio.create_task(self._watch_ip_drift_loop())
        _LOGGER.info(
            "mdns.started",
            instance=self._instance_fqdn,
            port=self._port,
            ips=list(self._current_ips),
        )

    async def _initial_announce_burst(self) -> None:
        for _ in range(2):
            await asyncio.sleep(0.25)
            if not self._active:
                return
            self._send_multicast_packet(self._build_packet(ttl=DEFAULT_TTL_SECONDS))

    async def _watch_ip_drift_loop(self) -> None:
        while self._active:
            await asyncio.sleep(self._refresh_interval_s)
            if not self._active:
                return
            previous = self._current_ips
            updated = await asyncio.to_thread(self._refresh_ips_snapshot)
            if updated != previous:
                _LOGGER.info(
                    "mdns.lan_ips_changed",
                    previous=list(previous),
                    updated=list(updated),
                )
                self._join_multicast_memberships(updated)
                if self._on_ip_change is not None:
                    try:
                        maybe_coro = self._on_ip_change(updated)
                        if asyncio.iscoroutine(maybe_coro):
                            await maybe_coro
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.warning("mdns.on_ip_change_failed", error=str(exc))
                self._send_multicast_packet(self._build_packet(ttl=DEFAULT_TTL_SECONDS))

    async def stop(self) -> None:
        """Send mDNS TTL=0 goodbye packet and close sockets/tasks cleanly."""
        was_active = self._active
        self._active = False
        for task in (self._announce_task, self._refresh_task):
            if task is not None:
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
        self._announce_task = None
        self._refresh_task = None

        if was_active and self._sock is not None:
            self._send_multicast_packet(self._build_packet(ttl=0))

        if self._transport is not None:
            with contextlib.suppress(Exception):
                self._transport.close()
            self._transport = None
        self._sock = None
        self._joined_mcast_ifaces.clear()

    def snapshot(self) -> dict[str, Any]:
        """Return diagnostic mDNS broadcaster status for /health and Operator Console."""
        return {
            "active": self._active,
            "serviceType": SERVICE_TYPE_BASE,
            "instanceName": self._instance_label,
            "port": self._port,
            "advertisedIps": list(self._current_ips),
            "caSha256Fingerprint": self._current_fingerprint_hex() or None,
            "lastError": self._last_error,
        }
