"""URL syntax validation, DNS resolution, and address pinning."""

from __future__ import annotations

import concurrent.futures
import re
import socket
from dataclasses import dataclass
from typing import Callable, Optional, Sequence
from urllib.parse import urljoin, urlsplit, urlunsplit

from .errors import FetchSafetyError, SafetyErrorCode
from .ip_guard import IpClassification, classify_hostname, classify_ip

DEFAULT_ALLOWED_PROTOCOLS: tuple[str, ...] = ("http", "https")
DEFAULT_ALLOWED_PORTS: tuple[int, ...] = (80, 443)
DEFAULT_MAX_URL_LENGTH: int = 2048
DEFAULT_DNS_TIMEOUT_S: float = 5.0

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")

DnsRecord = tuple[str, int]  # (ip_address, socket_family: 4 or 6)
DnsResolver = Callable[[str], Sequence[DnsRecord | str]]


@dataclass(frozen=True)
class ValidatedUrl:
    href: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    is_ip_literal: bool
    ip_classification: Optional[IpClassification]


@dataclass(frozen=True)
class ResolvedTarget:
    href: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    is_ip_literal: bool
    ip_classification: Optional[IpClassification]
    resolved_addresses: tuple[DnsRecord, ...]


def _extract_raw_host(authority: str) -> str:
    if authority.startswith("["):
        end_idx = authority.find("]")
        return authority[: end_idx + 1] if end_idx >= 0 else authority
    if ":" in authority:
        return authority.rsplit(":", 1)[0]
    return authority


def validate_url_syntax(
    raw_url: str,
    *,
    allowed_protocols: Sequence[str] = DEFAULT_ALLOWED_PROTOCOLS,
    allowed_ports: Sequence[int] = DEFAULT_ALLOWED_PORTS,
    max_url_length: int = DEFAULT_MAX_URL_LENGTH,
    base_url: Optional[str] = None,
) -> ValidatedUrl:
    """Validate URL syntax, scheme, authority, userinfo, port, and hostname before any I/O."""
    if not isinstance(raw_url, str):
        raise FetchSafetyError(SafetyErrorCode.INVALID_URL, "URL must be a text string.")

    trimmed = raw_url.strip()
    if not trimmed:
        raise FetchSafetyError(SafetyErrorCode.INVALID_URL, "Please provide a URL.")

    if len(trimmed) > max_url_length:
        raise FetchSafetyError(
            SafetyErrorCode.URL_TOO_LONG,
            f"URL exceeds maximum allowed length of {max_url_length} characters.",
            {"length": len(trimmed), "max_url_length": max_url_length},
        )

    if _CONTROL_CHAR_RE.search(trimmed):
        raise FetchSafetyError(
            SafetyErrorCode.CONTROL_CHAR,
            "URL contains invalid control characters.",
        )

    if base_url is None:
        if trimmed.startswith("//"):
            raise FetchSafetyError(
                SafetyErrorCode.INVALID_PROTOCOL,
                "Protocol-relative URLs are not allowed. Use http:// or https://.",
            )
        scheme_match = _SCHEME_PREFIX_RE.match(trimmed)
        if not scheme_match:
            raise FetchSafetyError(
                SafetyErrorCode.INVALID_PROTOCOL,
                "URL must start with http:// or https://.",
            )
        scheme = scheme_match.group(1).lower()
        if scheme not in allowed_protocols:
            raise FetchSafetyError(
                SafetyErrorCode.INVALID_PROTOCOL,
                f'Protocol "{scheme}:" is not allowed. Only http:// and https:// links can be inspected.',
                {"protocol": f"{scheme}:"},
            )
        after_scheme = trimmed[scheme_match.end() :]
        if not after_scheme.startswith("//"):
            raise FetchSafetyError(
                SafetyErrorCode.INVALID_URL,
                'URL must include "//" after the protocol.',
            )
        raw_authority = re.split(r"[/?#]", after_scheme[2:], maxsplit=1)[0]
        if not raw_authority or "\\" in raw_authority or any(ch.isspace() for ch in raw_authority):
            raise FetchSafetyError(
                SafetyErrorCode.INVALID_URL,
                "URL host authority contains invalid characters.",
            )
        if "@" in raw_authority:
            raise FetchSafetyError(
                SafetyErrorCode.USERINFO_FORBIDDEN,
                "URLs with embedded usernames or passwords are blocked for safety.",
            )
        candidate = trimmed
    else:
        before_path = re.split(r"[?#]", trimmed, maxsplit=1)[0]
        if "\\" in before_path or trimmed.startswith("\\"):
            raise FetchSafetyError(
                SafetyErrorCode.INVALID_REDIRECT,
                "Redirect target contains invalid backslash characters.",
            )
        if trimmed.startswith("//"):
            raw_authority = re.split(r"[/?#]", trimmed[2:], maxsplit=1)[0]
            if "@" in raw_authority:
                raise FetchSafetyError(
                    SafetyErrorCode.USERINFO_FORBIDDEN,
                    "Redirect URLs with embedded credentials are blocked for safety.",
                )
        scheme_match = _SCHEME_PREFIX_RE.match(trimmed)
        if scheme_match:
            scheme = scheme_match.group(1).lower()
            if scheme not in allowed_protocols:
                raise FetchSafetyError(
                    SafetyErrorCode.INVALID_PROTOCOL,
                    f'Redirect protocol "{scheme}:" is not allowed.',
                    {"protocol": f"{scheme}:"},
                )
            after_scheme = trimmed[scheme_match.end() :]
            if not after_scheme.startswith("//"):
                raise FetchSafetyError(
                    SafetyErrorCode.INVALID_REDIRECT,
                    'Redirect URL must include "//" after the protocol.',
                )
            raw_authority = re.split(r"[/?#]", after_scheme[2:], maxsplit=1)[0]
            if "@" in raw_authority:
                raise FetchSafetyError(
                    SafetyErrorCode.USERINFO_FORBIDDEN,
                    "Redirect URLs with embedded credentials are blocked for safety.",
                )
        candidate = urljoin(base_url, trimmed)
        if len(candidate) > max_url_length:
            raise FetchSafetyError(
                SafetyErrorCode.URL_TOO_LONG,
                f"Resolved redirect URL exceeds maximum length of {max_url_length} characters.",
                {"length": len(candidate), "max_url_length": max_url_length},
            )

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise FetchSafetyError(SafetyErrorCode.INVALID_URL, "URL could not be parsed.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in allowed_protocols:
        raise FetchSafetyError(
            SafetyErrorCode.INVALID_PROTOCOL,
            f'Protocol "{scheme}:" is not allowed. Only http:// and https:// links can be inspected.',
            {"protocol": f"{scheme}:"},
        )

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise FetchSafetyError(
            SafetyErrorCode.USERINFO_FORBIDDEN,
            "URLs with embedded usernames or passwords are blocked for safety.",
        )

    if not parsed.netloc or "\\" in parsed.netloc:
        raise FetchSafetyError(SafetyErrorCode.INVALID_URL, "URL is missing a valid host.")

    # Reject dangling empty port like "http://example.com:"
    if parsed.netloc.endswith(":") and not parsed.netloc.endswith("]"):
        raise FetchSafetyError(SafetyErrorCode.PORT_NOT_ALLOWED, "URL has an empty port.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise FetchSafetyError(SafetyErrorCode.PORT_NOT_ALLOWED, "URL port is invalid.") from exc

    default_port = 443 if scheme == "https" else 80
    effective_port = explicit_port if explicit_port is not None else default_port
    if not (1 <= effective_port <= 65535) or effective_port not in allowed_ports:
        raise FetchSafetyError(
            SafetyErrorCode.PORT_NOT_ALLOWED,
            f"Port {effective_port} is not allowed. Allowed ports: {', '.join(map(str, allowed_ports))}.",
            {"port": effective_port, "allowed_ports": tuple(allowed_ports)},
        )

    raw_host = _extract_raw_host(parsed.netloc)
    host_check = classify_hostname(raw_host)
    if host_check.blocked:
        code = SafetyErrorCode.BLOCKED_IP if host_check.is_ip_literal else SafetyErrorCode.BLOCKED_HOSTNAME
        raise FetchSafetyError(
            code,
            f'Destination "{raw_host}" is blocked ({host_check.reason}).',
            {
                "hostname": host_check.normalized_hostname,
                "reason": host_check.reason,
                "cidr": host_check.ip_classification.cidr if host_check.ip_classification else None,
            },
        )

    # Canonical netloc (omit default port, bracket IPv6 literals)
    if host_check.is_ip_literal and ":" in host_check.normalized_hostname:
        netloc_host = f"[{host_check.normalized_hostname}]"
    else:
        netloc_host = host_check.normalized_hostname
    canonical_netloc = netloc_host if effective_port == default_port else f"{netloc_host}:{effective_port}"

    path = parsed.path or "/"
    canonical_href = urlunsplit((scheme, canonical_netloc, path, parsed.query, ""))
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path

    return ValidatedUrl(
        href=canonical_href,
        scheme=scheme,
        hostname=host_check.normalized_hostname,
        port=effective_port,
        path_and_query=path_and_query,
        is_ip_literal=host_check.is_ip_literal,
        ip_classification=host_check.ip_classification,
    )


def default_dns_resolver(hostname: str) -> list[DnsRecord]:
    """Resolve all A and AAAA records for a hostname."""
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    seen: set[str] = set()
    records: list[DnsRecord] = []
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip = sockaddr[0]
        if ip in seen:
            continue
        seen.add(ip)
        ip_family = 6 if family == socket.AF_INET6 else 4
        records.append((ip, ip_family))
    return records


def _resolve_with_timeout(
    resolver: DnsResolver,
    hostname: str,
    timeout_s: float,
) -> Sequence[DnsRecord | str]:
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(resolver, hostname)
    try:
        return future.result(timeout=timeout_s)
    except concurrent.futures.TimeoutError as exc:
        future.cancel()
        raise FetchSafetyError(
            SafetyErrorCode.DNS_TIMEOUT,
            f'DNS lookup for "{hostname}" timed out after {timeout_s:.2f}s.',
            {"hostname": hostname, "dns_timeout_s": timeout_s},
        ) from exc
    finally:
        # Never block waiting on a stuck OS getaddrinfo thread.
        executor.shutdown(wait=False, cancel_futures=True)


def validate_and_resolve_url(
    raw_url: str,
    *,
    resolver: DnsResolver = default_dns_resolver,
    dns_timeout_s: float = DEFAULT_DNS_TIMEOUT_S,
    allowed_protocols: Sequence[str] = DEFAULT_ALLOWED_PROTOCOLS,
    allowed_ports: Sequence[int] = DEFAULT_ALLOWED_PORTS,
    max_url_length: int = DEFAULT_MAX_URL_LENGTH,
    base_url: Optional[str] = None,
) -> ResolvedTarget:
    """Validate URL syntax AND verify every DNS-resolved IP address is public unicast."""
    validated = validate_url_syntax(
        raw_url,
        allowed_protocols=allowed_protocols,
        allowed_ports=allowed_ports,
        max_url_length=max_url_length,
        base_url=base_url,
    )

    if validated.is_ip_literal:
        ip_info = classify_ip(validated.hostname)
        if ip_info.blocked:
            raise FetchSafetyError(
                SafetyErrorCode.BLOCKED_IP,
                f'Destination IP "{ip_info.ip}" is blocked ({ip_info.reason}).',
                {"ip": ip_info.ip, "reason": ip_info.reason, "cidr": ip_info.cidr},
            )
        return ResolvedTarget(
            href=validated.href,
            scheme=validated.scheme,
            hostname=validated.hostname,
            port=validated.port,
            path_and_query=validated.path_and_query,
            is_ip_literal=True,
            ip_classification=ip_info,
            resolved_addresses=((ip_info.ip, ip_info.family),),
        )

    try:
        records = _resolve_with_timeout(resolver, validated.hostname, dns_timeout_s)
    except FetchSafetyError:
        raise
    except OSError as exc:
        raise FetchSafetyError(
            SafetyErrorCode.DNS_RESOLUTION_FAILED,
            f'Could not resolve host "{validated.hostname}".',
            {"hostname": validated.hostname, "cause": str(exc)},
        ) from exc
    except Exception as exc:  # pragma: no cover - defensive fail-closed
        raise FetchSafetyError(
            SafetyErrorCode.DNS_RESOLUTION_FAILED,
            f'Could not resolve host "{validated.hostname}".',
            {"hostname": validated.hostname, "cause": type(exc).__name__},
        ) from exc

    if not records:
        raise FetchSafetyError(
            SafetyErrorCode.NO_ADDRESSES_RESOLVED,
            f'No IP addresses resolved for "{validated.hostname}".',
            {"hostname": validated.hostname},
        )

    verified: list[DnsRecord] = []
    for entry in records:
        addr = entry if isinstance(entry, str) else entry[0]
        ip_info = classify_ip(addr)
        if ip_info.blocked:
            raise FetchSafetyError(
                SafetyErrorCode.BLOCKED_IP,
                f'Host "{validated.hostname}" resolved to blocked address "{ip_info.ip}" ({ip_info.reason}).',
                {
                    "hostname": validated.hostname,
                    "ip": ip_info.ip,
                    "reason": ip_info.reason,
                    "cidr": ip_info.cidr,
                },
            )
        verified.append((ip_info.ip, ip_info.family))

    return ResolvedTarget(
        href=validated.href,
        scheme=validated.scheme,
        hostname=validated.hostname,
        port=validated.port,
        path_and_query=validated.path_and_query,
        is_ip_literal=False,
        ip_classification=None,
        resolved_addresses=tuple(verified),
    )
