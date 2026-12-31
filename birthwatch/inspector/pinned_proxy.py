"""Ephemeral loopback HTTP/HTTPS CONNECT proxy with SSRF blocking and DNS pinning.

Chromium connects to this local proxy instead of resolving DNS directly, so:
- Every TCP destination (HTTP, HTTPS CONNECT, subresources, WebSockets, JS redirects)
  is checked by BirthWatch's IP/hostname/port guards before dialing.
- Upstream sockets dial the pre-validated IP directly (zero DNS rebinding TOCTOU).
- Loopback, private networks, cloud metadata endpoints, and non-80/443 ports are
  blocked at the transport layer even if Chromium tries to bypass L7 interception.
"""

from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from birthwatch.safety import (
    FetchSafetyError,
    is_allowed_method,
    validate_and_resolve_url,
)

_HEADER_MAX_BYTES = 16 * 1024
_DEFAULT_CONN_TIMEOUT_S = 8.0
_DEFAULT_RELAY_IDLE_TIMEOUT_S = 15.0
_DEFAULT_MAX_TUNNEL_BYTES = 12 * 1024 * 1024  # 12 MiB per connection
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
    }
)
_REQ_LINE_RE = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/1\.[01]$")


class PinnedForwardProxy:
    """In-process async HTTP/HTTPS CONNECT proxy bound strictly to 127.0.0.1:0."""

    def __init__(
        self,
        *,
        conn_timeout_s: float = _DEFAULT_CONN_TIMEOUT_S,
        idle_timeout_s: float = _DEFAULT_RELAY_IDLE_TIMEOUT_S,
        max_tunnel_bytes: int = _DEFAULT_MAX_TUNNEL_BYTES,
    ) -> None:
        self.conn_timeout_s = conn_timeout_s
        self.idle_timeout_s = idle_timeout_s
        self.max_tunnel_bytes = max_tunnel_bytes
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.blocked_targets: list[dict[str, str]] = []
        self.allowed_connections: int = 0

    @property
    def server_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, host="127.0.0.1", port=0
        )
        sockets = self._server.sockets
        if not sockets:
            raise RuntimeError("PinnedForwardProxy failed to bind a local socket.")
        self.port = int(sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except (asyncio.TimeoutError, OSError):
                pass
            self._server = None

    def _record_block(self, target: str, exc: FetchSafetyError) -> None:
        if len(self.blocked_targets) < 50:
            self.blocked_targets.append(
                {
                    "target": target[:200],
                    "code": exc.code.value,
                    "reason": str(exc)[:200],
                }
            )

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: str = "",
    ) -> None:
        payload = body.encode("utf-8", errors="replace")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        try:
            writer.write(head + payload)
            await writer.drain()
        except OSError:
            pass

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        budget: list[int],
    ) -> None:
        try:
            while True:
                data = await asyncio.wait_for(
                    reader.read(16384), timeout=self.idle_timeout_s
                )
                if not data:
                    break
                budget[0] += len(data)
                if budget[0] > self.max_tunnel_bytes:
                    break
                writer.write(data)
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            try:
                if not writer.is_closing():
                    writer.close()
            except OSError:
                pass

    async def _dial_pinned(
        self, target_url: str
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, object]:
        # Run blocking DNS lookup off the event loop with strict safety checks.
        resolved = await asyncio.to_thread(
            validate_and_resolve_url, target_url, dns_timeout_s=5.0
        )
        pinned_ip = resolved.resolved_addresses[0][0]
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(pinned_ip, resolved.port),
            timeout=self.conn_timeout_s,
        )
        self.allowed_connections += 1
        return reader, writer, resolved

    async def _handle_connect(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        authority: str,
    ) -> None:
        # Drain remaining headers up to CRLFCRLF.
        try:
            await asyncio.wait_for(
                client_reader.readuntil(b"\r\n\r\n"), timeout=self.conn_timeout_s
            )
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            await self._send_error(client_writer, 400, "Bad Request")
            return

        synthetic_url = f"https://{authority}/"
        try:
            up_reader, up_writer, _ = await self._dial_pinned(synthetic_url)
        except FetchSafetyError as exc:
            self._record_block(authority, exc)
            await self._send_error(client_writer, 403, "Forbidden", f"Blocked: {exc.code.value}")
            return
        except (asyncio.TimeoutError, OSError):
            await self._send_error(client_writer, 502, "Bad Gateway")
            return

        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            budget = [0]
            await asyncio.gather(
                self._pipe(client_reader, up_writer, budget),
                self._pipe(up_reader, client_writer, budget),
                return_exceptions=True,
            )
        finally:
            try:
                up_writer.close()
            except OSError:
                pass

    async def _handle_http_forward(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        method: str,
        target_url: str,
        raw_headers: list[bytes],
    ) -> None:
        if not is_allowed_method(method):
            await self._send_error(
                client_writer, 405, "Method Not Allowed", "Read-only inspection blocks form submits."
            )
            return

        try:
            up_reader, up_writer, resolved = await self._dial_pinned(target_url)
        except FetchSafetyError as exc:
            self._record_block(target_url, exc)
            await self._send_error(client_writer, 403, "Forbidden", f"Blocked: {exc.code.value}")
            return
        except (asyncio.TimeoutError, OSError):
            await self._send_error(client_writer, 502, "Bad Gateway")
            return

        try:
            default_port = 443 if resolved.scheme == "https" else 80
            host_val = (
                resolved.hostname
                if resolved.port == default_port
                else f"{resolved.hostname}:{resolved.port}"
            )
            fwd_lines = [
                f"{method} {resolved.path_and_query} HTTP/1.1".encode("ascii"),
                f"Host: {host_val}".encode("ascii"),
                b"Connection: close",
            ]
            for line in raw_headers:
                if b":" not in line:
                    continue
                name = line.split(b":", 1)[0].strip().lower().decode("latin-1")
                if name in _HOP_BY_HOP_HEADERS or name == "host":
                    continue
                fwd_lines.append(line)
            fwd_lines.append(b"\r\n")
            up_writer.write(b"\r\n".join(fwd_lines))
            await up_writer.drain()

            budget = [0]
            await self._pipe(up_reader, client_writer, budget)
        finally:
            try:
                up_writer.close()
            except OSError:
                pass

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            try:
                line = await asyncio.wait_for(
                    client_reader.readline(), timeout=self.conn_timeout_s
                )
            except (asyncio.TimeoutError, OSError):
                return

            if not line or len(line) > _HEADER_MAX_BYTES:
                return

            try:
                req_text = line.decode("latin-1").strip()
            except UnicodeDecodeError:
                return

            match = _REQ_LINE_RE.match(req_text)
            if not match:
                await self._send_error(client_writer, 400, "Bad Request")
                return

            method, target = match.group(1), match.group(2)
            if method == "CONNECT":
                await self._handle_connect(client_reader, client_writer, target)
                return

            headers: list[bytes] = []
            total = len(line)
            while True:
                h_line = await asyncio.wait_for(
                    client_reader.readline(), timeout=self.conn_timeout_s
                )
                if not h_line or h_line in (b"\r\n", b"\n"):
                    break
                total += len(h_line)
                if total > _HEADER_MAX_BYTES:
                    await self._send_error(client_writer, 431, "Request Header Fields Too Large")
                    return
                headers.append(h_line.rstrip(b"\r\n"))

            await self._handle_http_forward(
                client_reader, client_writer, method, target, headers
            )
        finally:
            try:
                if not client_writer.is_closing():
                    client_writer.close()
                    await asyncio.wait_for(client_writer.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, OSError):
                pass


@asynccontextmanager
async def pinned_proxy_session() -> AsyncIterator[PinnedForwardProxy]:
    """Start an ephemeral pinned loopback proxy and always clean it up on exit."""
    proxy = PinnedForwardProxy()
    await proxy.start()
    try:
        yield proxy
    finally:
        await proxy.close()
