"""Error codes and exception types for BirthWatch fetch safety."""

from __future__ import annotations

from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping


class SafetyErrorCode(str, Enum):
    INVALID_URL = "INVALID_URL"
    URL_TOO_LONG = "URL_TOO_LONG"
    CONTROL_CHAR = "CONTROL_CHAR"
    INVALID_PROTOCOL = "INVALID_PROTOCOL"
    USERINFO_FORBIDDEN = "USERINFO_FORBIDDEN"
    PORT_NOT_ALLOWED = "PORT_NOT_ALLOWED"
    BLOCKED_HOSTNAME = "BLOCKED_HOSTNAME"
    BLOCKED_IP = "BLOCKED_IP"
    DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED"
    DNS_TIMEOUT = "DNS_TIMEOUT"
    NO_ADDRESSES_RESOLVED = "NO_ADDRESSES_RESOLVED"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    TOO_MANY_REDIRECTS = "TOO_MANY_REDIRECTS"
    REDIRECT_LOOP = "REDIRECT_LOOP"
    INVALID_REDIRECT = "INVALID_REDIRECT"
    DOWNLOAD_BLOCKED = "DOWNLOAD_BLOCKED"
    RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
    REQUEST_TIMEOUT = "REQUEST_TIMEOUT"
    TOTAL_TIMEOUT = "TOTAL_TIMEOUT"
    NETWORK_ERROR = "NETWORK_ERROR"


class FetchSafetyError(Exception):
    """Raised whenever a fetch or URL violates BirthWatch safety invariants."""

    def __init__(
        self,
        code: SafetyErrorCode,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details: Mapping[str, Any] = MappingProxyType(dict(details or {}))
