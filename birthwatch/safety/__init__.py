"""Public exports and frozen safety policy for BirthWatch."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import FetchSafetyError, SafetyErrorCode
from .ip_guard import (
    HostnameClassification,
    IpClassification,
    ParsedIpv4,
    classify_hostname,
    classify_ip,
    parse_ipv4_any,
    parse_ipv6,
)
from .response_guard import (
    ALLOWED_NAVIGATION_CONTENT_TYPES,
    BLOCKED_DOWNLOAD_EXTENSIONS,
    BLOCKED_DOWNLOAD_MIME_PREFIXES,
    HeaderCheckResult,
    UntrustedPageData,
    assert_not_download,
    evaluate_response_headers,
    is_allowed_method,
    sanitize_untrusted_text,
    wrap_untrusted_page_data,
)
from .safe_fetch import (
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_S,
    DEFAULT_TOTAL_TIMEOUT_S,
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    RawHttpResponse,
    RedirectHop,
    SafeFetchResult,
    safe_fetch,
)
from .url_validator import (
    DEFAULT_ALLOWED_PORTS,
    DEFAULT_ALLOWED_PROTOCOLS,
    DEFAULT_DNS_TIMEOUT_S,
    DEFAULT_MAX_URL_LENGTH,
    ResolvedTarget,
    ValidatedUrl,
    default_dns_resolver,
    validate_and_resolve_url,
    validate_url_syntax,
)


@dataclass(frozen=True)
class SafetyPolicy:
    allowed_protocols: tuple[str, ...] = DEFAULT_ALLOWED_PROTOCOLS
    allowed_ports: tuple[int, ...] = DEFAULT_ALLOWED_PORTS
    allowed_methods: tuple[str, ...] = ("GET", "HEAD")
    max_url_length: int = DEFAULT_MAX_URL_LENGTH
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    dns_timeout_s: float = DEFAULT_DNS_TIMEOUT_S
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S
    total_timeout_s: float = DEFAULT_TOTAL_TIMEOUT_S
    allow_downloads: bool = False
    allow_form_input: bool = False
    allow_form_submission: bool = False
    allow_vulnerability_scanning: bool = False
    treat_page_text_as_untrusted_data: bool = True


SAFETY_POLICY = SafetyPolicy()

__all__ = [
    "SAFETY_POLICY",
    "SafetyPolicy",
    "SafetyErrorCode",
    "FetchSafetyError",
    "ALLOWED_NAVIGATION_CONTENT_TYPES",
    "BLOCKED_DOWNLOAD_MIME_PREFIXES",
    "BLOCKED_DOWNLOAD_EXTENSIONS",
    "ParsedIpv4",
    "IpClassification",
    "HostnameClassification",
    "ValidatedUrl",
    "ResolvedTarget",
    "HeaderCheckResult",
    "UntrustedPageData",
    "RedirectHop",
    "RawHttpResponse",
    "SafeFetchResult",
    "PinnedHTTPConnection",
    "PinnedHTTPSConnection",
    "parse_ipv4_any",
    "parse_ipv6",
    "classify_ip",
    "classify_hostname",
    "validate_url_syntax",
    "default_dns_resolver",
    "validate_and_resolve_url",
    "evaluate_response_headers",
    "assert_not_download",
    "is_allowed_method",
    "sanitize_untrusted_text",
    "wrap_untrusted_page_data",
    "safe_fetch",
]
