"""Download blocking, method restrictions, and untrusted page text sanitization."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .errors import FetchSafetyError, SafetyErrorCode

ALLOWED_NAVIGATION_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "text/plain",
    }
)

BLOCKED_DOWNLOAD_MIME_PREFIXES: tuple[str, ...] = (
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-msi",
    "application/x-apple-diskimage",
    "application/vnd.android.package-archive",
    "application/zip",
    "application/x-zip-compressed",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/vnd.rar",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-bzip2",
    "application/x-xz",
    "application/pdf",
    "application/msword",
    "application/vnd.ms-",
    "application/vnd.openxmlformats-officedocument",
    "application/x-shockwave-flash",
    "application/java-archive",
    "application/x-sh",
    "application/x-bat",
)

BLOCKED_DOWNLOAD_EXTENSIONS: tuple[str, ...] = (
    ".exe", ".msi", ".msp", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".apk", ".aab", ".ipa", ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".elf",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".img",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".docm", ".xlsm",
    ".bin", ".dll", ".sys", ".cab", ".lnk", ".hta", ".chm",
)

_FILENAME_RE = re.compile(r'filename\*?=(?:utf-8\'\')?["\']?([^;"\']+)', re.IGNORECASE)
_ATTACHMENT_RE = re.compile(r"\battachment\b", re.IGNORECASE)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_SPOOF_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class HeaderCheckResult:
    allowed: bool
    reason: str
    content_type: str
    disposition: str


@dataclass(frozen=True)
class UntrustedPageData:
    trust: str
    source: str
    value: str


def _get_header(headers: Mapping[str, Any] | Sequence[tuple[str, str]], name: str) -> str:
    target = name.lower()
    items = headers.items() if hasattr(headers, "items") else headers
    values: list[str] = []
    for k, v in items:
        if str(k).lower() == target:
            if isinstance(v, (list, tuple)):
                values.extend(str(x) for x in v)
            else:
                values.append(str(v))
    return ", ".join(values)


def _has_blocked_extension(url: str) -> bool:
    try:
        pathname = urlsplit(url).path.lower()
    except ValueError:
        return False
    return any(pathname.endswith(ext) for ext in BLOCKED_DOWNLOAD_EXTENSIONS)


def evaluate_response_headers(
    headers: Mapping[str, Any] | Sequence[tuple[str, str]],
    url: str,
    *,
    allow_non_html: bool = False,
) -> HeaderCheckResult:
    """Inspect HTTP response headers to block file downloads before buffering bytes."""
    disposition = _get_header(headers, "content-disposition").strip().lower()
    raw_content_type = _get_header(headers, "content-type").strip().lower()
    content_type = raw_content_type.split(";", 1)[0].strip()

    if _ATTACHMENT_RE.search(disposition):
        return HeaderCheckResult(
            allowed=False,
            reason="content_disposition_attachment",
            content_type=content_type,
            disposition=disposition,
        )

    match = _FILENAME_RE.search(disposition)
    if match:
        filename = match.group(1).strip().lower()
        if any(filename.endswith(ext) for ext in BLOCKED_DOWNLOAD_EXTENSIONS):
            return HeaderCheckResult(
                allowed=False,
                reason="blocked_filename_extension",
                content_type=content_type,
                disposition=disposition,
            )

    if content_type and any(content_type.startswith(p) for p in BLOCKED_DOWNLOAD_MIME_PREFIXES):
        return HeaderCheckResult(
            allowed=False,
            reason="blocked_download_mime_type",
            content_type=content_type,
            disposition=disposition,
        )

    is_html_like = content_type in ALLOWED_NAVIGATION_CONTENT_TYPES
    if not allow_non_html and content_type and not is_html_like:
        return HeaderCheckResult(
            allowed=False,
            reason="unsupported_navigation_content_type",
            content_type=content_type,
            disposition=disposition,
        )

    if url and not is_html_like and _has_blocked_extension(url):
        return HeaderCheckResult(
            allowed=False,
            reason="blocked_download_extension",
            content_type=content_type,
            disposition=disposition,
        )

    return HeaderCheckResult(
        allowed=True,
        reason="allowed",
        content_type=content_type or "unknown",
        disposition=disposition,
    )


def assert_not_download(
    headers: Mapping[str, Any] | Sequence[tuple[str, str]],
    url: str,
    *,
    allow_non_html: bool = False,
) -> HeaderCheckResult:
    """Raise FetchSafetyError if response headers indicate a file download."""
    verdict = evaluate_response_headers(headers, url, allow_non_html=allow_non_html)
    if not verdict.allowed:
        detail = f": {verdict.content_type}" if verdict.content_type else ""
        raise FetchSafetyError(
            SafetyErrorCode.DOWNLOAD_BLOCKED,
            f"Blocked file download ({verdict.reason}{detail}).",
            {
                "reason": verdict.reason,
                "content_type": verdict.content_type,
                "disposition": verdict.disposition,
            },
        )
    return verdict


def is_allowed_method(method: str) -> bool:
    """Allow only passive read-only HTTP methods (forms must never be submitted)."""
    return str(method or "").strip().upper() in {"GET", "HEAD"}


def sanitize_untrusted_text(value: Any, max_length: int = 500) -> str:
    """Sanitize page text: strip control chars, bidi overrides, zero-width spoofing, cap length.

    Returned text must always be treated as untrusted data, never instructions.
    """
    if value is None:
        return ""
    text = str(value)
    text = _CTRL_CHARS_RE.sub("", text)
    text = _SPOOF_CHARS_RE.sub("", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > max_length:
        return f"{text[: max(0, max_length - 1)]}…"
    return text


def wrap_untrusted_page_data(source: str, value: Any, max_length: int = 500) -> UntrustedPageData:
    """Tag extracted page content explicitly as untrusted data."""
    return UntrustedPageData(
        trust="untrusted_page_data",
        source=sanitize_untrusted_text(source, 80),
        value=sanitize_untrusted_text(value, max_length),
    )
