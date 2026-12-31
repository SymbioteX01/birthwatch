"""Pinned, read-only HTTP/HTTPS fetcher enforcing all BirthWatch safety limits."""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Sequence

from .errors import FetchSafetyError, SafetyErrorCode
from .response_guard import assert_not_download, is_allowed_method
from .url_validator import (
    DEFAULT_ALLOWED_PORTS,
    DEFAULT_ALLOWED_PROTOCOLS,
    DEFAULT_DNS_TIMEOUT_S,
    DEFAULT_MAX_URL_LENGTH,
    DnsRecord,
    DnsResolver,
    ResolvedTarget,
    default_dns_resolver,
    validate_and_resolve_url,
)

DEFAULT_MAX_REDIRECTS: int = 8
DEFAULT_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024  # 2 MiB
DEFAULT_REQUEST_TIMEOUT_S: float = 10.0
DEFAULT_TOTAL_TIMEOUT_S: float = 20.0
DEFAULT_USER_AGENT: str = "BirthWatch-Inspector/0.1 (+passive-link-check)"
_READ_CHUNK_BYTES: int = 16 * 1024
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class RedirectHop:
    hop: int
    from_url: str
    to_url: str
    status_code: int
    downgraded_to_http: bool


@dataclass(frozen=True)
class RawHttpResponse:
    """Transport return shape used by both real pinned HTTP(S) and unit test transports."""

    status_code: int
    headers: Mapping[str, str]
    read_chunk: Callable[[int], bytes]
    close: Callable[[], None]


@dataclass(frozen=True)
class SafeFetchResult:
    initial_url: str
    final_url: str
    status_code: int
    headers: Mapping[str, str]
    body: bytes
    byte_length: int
    redirects: tuple[RedirectHop, ...]
    resolved_addresses: tuple[DnsRecord, ...]
    downgraded_to_http: bool


TransportFn = Callable[[ResolvedTarget, str, Mapping[str, str], float], RawHttpResponse]


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP directly (zero second DNS lookup)."""

    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(host=pinned_ip, port=port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)


def _build_default_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS context, loading certifi's CA bundle when available on Windows."""
    try:
        import certifi  # type: ignore[import-not-found]

        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP and verifies TLS against the hostname (SNI)."""

    def __init__(
        self,
        pinned_ip: str,
        server_hostname: str,
        port: int,
        timeout: float,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ssl_ctx = context or _build_default_ssl_context()
        ssl_ctx.check_hostname = True
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        super().__init__(host=server_hostname, port=port, timeout=timeout, context=ssl_ctx)
        self.pinned_ip = pinned_ip
        self.server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.server_hostname)
        except Exception:
            raw_sock.close()
            raise


def _get_header_ci(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def _default_pinned_transport(
    target: ResolvedTarget,
    method: str,
    headers: Mapping[str, str],
    timeout_s: float,
) -> RawHttpResponse:
    pinned_ip = target.resolved_addresses[0][0]
    default_port = 443 if target.scheme == "https" else 80
    host_label = f"[{target.hostname}]" if (target.is_ip_literal and ":" in target.hostname) else target.hostname
    host_header = host_label if target.port == default_port else f"{host_label}:{target.port}"

    conn: http.client.HTTPConnection
    if target.scheme == "https":
        conn = PinnedHTTPSConnection(
            pinned_ip=pinned_ip,
            server_hostname=target.hostname,
            port=target.port,
            timeout=timeout_s,
        )
    else:
        conn = PinnedHTTPConnection(
            pinned_ip=pinned_ip,
            port=target.port,
            timeout=timeout_s,
        )

    req_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
        "Accept-Encoding": "identity",
        "Connection": "close",
        **dict(headers),
        "Host": host_header,
    }

    try:
        conn.request(method, target.path_and_query, headers=req_headers)
        res = conn.getresponse()
    except (socket.timeout, TimeoutError) as exc:
        conn.close()
        raise FetchSafetyError(
            SafetyErrorCode.REQUEST_TIMEOUT,
            f'Request to "{target.hostname}" timed out after {timeout_s:.2f}s.',
            {"url": target.href, "timeout_s": timeout_s},
        ) from exc
    except OSError as exc:
        conn.close()
        raise FetchSafetyError(
            SafetyErrorCode.NETWORK_ERROR,
            f'Network error while fetching "{target.hostname}".',
            {"url": target.href, "cause": str(exc)},
        ) from exc

    header_map = {k: v for k, v in res.getheaders()}

    def _read_chunk(size: int) -> bytes:
        try:
            if conn.sock is not None:
                conn.sock.settimeout(timeout_s)
            return res.read(size)
        except (socket.timeout, TimeoutError) as exc:
            raise FetchSafetyError(
                SafetyErrorCode.REQUEST_TIMEOUT,
                f'Timed out reading response from "{target.hostname}".',
                {"url": target.href},
            ) from exc

    def _close() -> None:
        try:
            res.close()
        finally:
            conn.close()

    return RawHttpResponse(
        status_code=res.status,
        headers=header_map,
        read_chunk=_read_chunk,
        close=_close,
    )


def safe_fetch(
    initial_url: str,
    *,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    total_timeout_s: float = DEFAULT_TOTAL_TIMEOUT_S,
    dns_timeout_s: float = DEFAULT_DNS_TIMEOUT_S,
    allowed_protocols: Sequence[str] = DEFAULT_ALLOWED_PROTOCOLS,
    allowed_ports: Sequence[int] = DEFAULT_ALLOWED_PORTS,
    max_url_length: int = DEFAULT_MAX_URL_LENGTH,
    resolver: DnsResolver = default_dns_resolver,
    transport_fn: TransportFn = _default_pinned_transport,
) -> SafeFetchResult:
    """Safely fetch an HTTP/HTTPS page with SSRF blocking, DNS pinning, redirect checks, and limits."""
    norm_method = str(method or "").strip().upper()
    if not is_allowed_method(norm_method):
        raise FetchSafetyError(
            SafetyErrorCode.METHOD_NOT_ALLOWED,
            f'HTTP method "{norm_method}" is not allowed during passive inspection. Only GET and HEAD are permitted.',
            {"method": norm_method},
        )

    deadline = time.monotonic() + total_timeout_s
    visited: set[str] = set()
    redirects: list[RedirectHop] = []
    current_raw = initial_url
    base_url: Optional[str] = None
    extra_headers = dict(headers or {})

    for hop in range(max_redirects + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchSafetyError(
                SafetyErrorCode.TOTAL_TIMEOUT,
                f"Inspection exceeded total time limit of {total_timeout_s:.2f}s.",
                {"total_timeout_s": total_timeout_s, "hop": hop},
            )

        target = validate_and_resolve_url(
            current_raw,
            resolver=resolver,
            dns_timeout_s=min(dns_timeout_s, remaining),
            allowed_protocols=allowed_protocols,
            allowed_ports=allowed_ports,
            max_url_length=max_url_length,
            base_url=base_url,
        )

        if target.href in visited:
            raise FetchSafetyError(
                SafetyErrorCode.REDIRECT_LOOP,
                f'Redirect loop detected involving "{target.href}".',
                {"url": target.href, "hops": len(redirects)},
            )
        visited.add(target.href)

        remaining_after_dns = deadline - time.monotonic()
        if remaining_after_dns <= 0:
            raise FetchSafetyError(
                SafetyErrorCode.TOTAL_TIMEOUT,
                f"Inspection exceeded total time limit of {total_timeout_s:.2f}s.",
                {"total_timeout_s": total_timeout_s, "hop": hop},
            )

        hop_timeout = min(request_timeout_s, remaining_after_dns)
        raw_res = transport_fn(target, norm_method, extra_headers, hop_timeout)
        try:
            if raw_res.status_code in _REDIRECT_STATUS_CODES:
                location = _get_header_ci(raw_res.headers, "location")
                if not location or not location.strip():
                    raise FetchSafetyError(
                        SafetyErrorCode.INVALID_REDIRECT,
                        f'Redirect response ({raw_res.status_code}) from "{target.href}" was missing a Location header.',
                        {"from_url": target.href, "status_code": raw_res.status_code},
                    )
                if hop >= max_redirects:
                    raise FetchSafetyError(
                        SafetyErrorCode.TOO_MANY_REDIRECTS,
                        f"Exceeded maximum redirect limit of {max_redirects} hops.",
                        {"max_redirects": max_redirects, "hops": len(redirects)},
                    )

                rem_next = deadline - time.monotonic()
                if rem_next <= 0:
                    raise FetchSafetyError(
                        SafetyErrorCode.TOTAL_TIMEOUT,
                        f"Inspection exceeded total time limit of {total_timeout_s:.2f}s.",
                        {"total_timeout_s": total_timeout_s, "hop": hop},
                    )

                next_target = validate_and_resolve_url(
                    location,
                    resolver=resolver,
                    dns_timeout_s=min(dns_timeout_s, rem_next),
                    allowed_protocols=allowed_protocols,
                    allowed_ports=allowed_ports,
                    max_url_length=max_url_length,
                    base_url=target.href,
                )
                redirects.append(
                    RedirectHop(
                        hop=hop + 1,
                        from_url=target.href,
                        to_url=next_target.href,
                        status_code=raw_res.status_code,
                        downgraded_to_http=(target.scheme == "https" and next_target.scheme == "http"),
                    )
                )
                current_raw = next_target.href
                base_url = None
                continue

            # Block downloads before reading body bytes.
            assert_not_download(raw_res.headers, target.href)

            # Reject immediately when declared Content-Length exceeds cap.
            raw_len = _get_header_ci(raw_res.headers, "content-length")
            if raw_len is not None:
                try:
                    declared_len = int(raw_len.strip())
                except ValueError:
                    declared_len = -1
                if declared_len > max_response_bytes:
                    raise FetchSafetyError(
                        SafetyErrorCode.RESPONSE_TOO_LARGE,
                        f"Response exceeded maximum allowed size of {max_response_bytes} bytes.",
                        {
                            "url": target.href,
                            "content_length": declared_len,
                            "max_response_bytes": max_response_bytes,
                        },
                    )

            if norm_method == "HEAD":
                body = b""
            else:
                chunks: list[bytes] = []
                total_bytes = 0
                while True:
                    if time.monotonic() >= deadline:
                        raise FetchSafetyError(
                            SafetyErrorCode.TOTAL_TIMEOUT,
                            f"Inspection exceeded total time limit of {total_timeout_s:.2f}s while reading body.",
                            {"total_timeout_s": total_timeout_s, "url": target.href},
                        )
                    to_read = min(_READ_CHUNK_BYTES, max_response_bytes - total_bytes + 1)
                    chunk = raw_res.read_chunk(to_read)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_response_bytes:
                        raise FetchSafetyError(
                            SafetyErrorCode.RESPONSE_TOO_LARGE,
                            f"Response stream exceeded maximum allowed size of {max_response_bytes} bytes.",
                            {
                                "url": target.href,
                                "received_bytes": total_bytes,
                                "max_response_bytes": max_response_bytes,
                            },
                        )
                    chunks.append(chunk)
                body = b"".join(chunks)

            return SafeFetchResult(
                initial_url=initial_url.strip(),
                final_url=target.href,
                status_code=raw_res.status_code,
                headers=dict(raw_res.headers),
                body=body,
                byte_length=len(body),
                redirects=tuple(redirects),
                resolved_addresses=target.resolved_addresses,
                downgraded_to_http=any(r.downgraded_to_http for r in redirects),
            )
        finally:
            raw_res.close()

    raise FetchSafetyError(
        SafetyErrorCode.TOO_MANY_REDIRECTS,
        f"Exceeded maximum redirect limit of {max_redirects} hops.",
        {"max_redirects": max_redirects},
    )
