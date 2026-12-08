"""Pure-stdlib asyncio HTTP/CONNECT DNS-Pinning Anti-Rebinding Egress Proxy + Channel-A Vault Injection."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from typing import Any, Dict, List, Optional, Tuple

from ..ifc import host_matches_allowlist

DENIED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),   # Loopback
    ipaddress.ip_network("169.254.0.0/16"), # IMDS / Link-local
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def validate_ip_is_public(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    for net in DENIED_NETWORKS:
        if addr in net:
            return False
    return True


def resolve_and_pin_host(host: str, port: int, resolver=socket.getaddrinfo) -> Tuple[str, int]:
    """Resolve hostname once and validate EVERY returned IP is public before returning pinned IP (anti-DNS-rebinding)."""
    infos = resolver(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise PermissionError(f"DNS lookup returned zero addresses for {host}")
    pinned_ip = None
    for family, _, _, _, sockaddr in infos:
        ip = sockaddr[0]
        if not validate_ip_is_public(ip):
            raise PermissionError(f"DNS resolved {host} -> forbidden non-public/IMDS address {ip}")
        if pinned_ip is None:
            pinned_ip = ip
    assert pinned_ip is not None
    return pinned_ip, port


class DnsPinningEgressProxy:
    def __init__(
        self,
        allow_domains: List[str] | None = None,
        vault_secrets: Dict[str, Dict[str, str]] | None = None,
        resolver=socket.getaddrinfo,
    ):
        self.allow_domains = list(allow_domains or ["github.com"])
        self.vault_secrets = dict(vault_secrets or {})
        self.resolver = resolver
        self.server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0

    def check_target(self, host: str, port: int) -> Tuple[str, int]:
        if not host_matches_allowlist(host, self.allow_domains):
            raise PermissionError(f"Host {host} not in egress allowDomains")
        return resolve_and_pin_host(host, port, resolver=self.resolver)

    def inject_channel_a_headers(self, host: str, raw_header_block: bytes) -> bytes:
        text = raw_header_block.decode("latin-1")

        def _repl(m: re.Match[str]) -> str:
            alias = m.group(1)
            entry = self.vault_secrets.get(alias)
            if not entry:
                raise PermissionError(f"Unknown vault alias {alias}")
            if not host_matches_allowlist(host, [entry.get("allowedHost", "")]):
                raise PermissionError(f"Vault alias {alias} not bound to host {host}")
            return entry["secret"]

        swapped = re.sub(r"\{\{vault:([a-zA-Z0-9_-]+)\}\}", _repl, text)
        return swapped.encode("latin-1")

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _handle_client(self, client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        try:
            head = await client_r.readuntil(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            first = lines[0].split(" ")
            method, target = first[0].upper(), first[1]

            if method == "CONNECT":
                host, port_s = target.split(":", 1) if ":" in target else (target, "443")
                port = int(port_s)
            else:
                from urllib.parse import urlsplit
                u = urlsplit(target)
                host = u.hostname or ""
                port = u.port or (443 if u.scheme == "https" else 80)

            pinned_ip, pinned_port = self.check_target(host, port)
            rem_r, rem_w = await asyncio.open_connection(pinned_ip, pinned_port)

            if method == "CONNECT":
                client_w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_w.drain()
            else:
                swapped_head = self.inject_channel_a_headers(host, head)
                rem_w.write(swapped_head)
                await rem_w.drain()

            await asyncio.gather(self._pipe(client_r, rem_w), self._pipe(rem_r, client_w))
        except PermissionError as exc:
            msg = f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(str(exc))}\r\nConnection: close\r\n\r\n{exc}".encode("utf-8")
            client_w.write(msg)
            await client_w.drain()
        except Exception as exc:
            msg = f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(str(exc))}\r\nConnection: close\r\n\r\n{exc}".encode("utf-8")
            client_w.write(msg)
            await client_w.drain()
        finally:
            try:
                client_w.close()
            except Exception:
                pass

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self.server = await asyncio.start_server(self._handle_client, host, port)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
