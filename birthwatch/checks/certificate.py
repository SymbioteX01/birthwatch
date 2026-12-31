"""Pinned TLS certificate inspection (strict verification, read-only diagnostic on error)."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlsplit

from birthwatch.safety import FetchSafetyError, validate_and_resolve_url
from birthwatch.safety.safe_fetch import _build_default_ssl_context


def _extract_rdn_field(rdn_tuple: Any, key: str) -> Optional[str]:
    if not rdn_tuple:
        return None
    for rdn in rdn_tuple:
        for k, v in rdn:
            if k == key:
                return str(v)
    return None


def _parse_cert_time(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    try:
        dt = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _classify_ssl_error(message: str) -> str:
    low = (message or "").lower()
    if "self-signed" in low or "self signed" in low:
        return "self_signed"
    if "expired" in low:
        return "expired"
    if "hostname mismatch" in low or "doesn't match" in low or "ip address mismatch" in low:
        return "hostname_mismatch"
    if "unable to get local issuer" in low or "unknown ca" in low:
        return "untrusted_issuer"
    return "verification_failed"


def inspect_tls_certificate(
    url: str,
    *,
    timeout_s: float = 5.0,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Verify the site's HTTPS certificate against the pinned public IP with SNI."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme == "http":
        return {
            "status": "completed",
            "https": False,
            "valid": False,
            "issue": "no_https",
            "issuer": None,
            "subject": None,
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "summary": "No HTTPS lock — this site uses an unencrypted http:// connection.",
            "error": None,
        }

    if scheme != "https":
        return {
            "status": "failed",
            "https": False,
            "valid": False,
            "issue": "unsupported_scheme",
            "issuer": None,
            "subject": None,
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "summary": "Certificate check only applies to https:// links.",
            "error": "unsupported_scheme",
        }

    try:
        target = validate_and_resolve_url(url, dns_timeout_s=3.0)
    except FetchSafetyError as exc:
        return {
            "status": "failed",
            "https": True,
            "valid": False,
            "issue": "blocked_destination",
            "issuer": None,
            "subject": None,
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "summary": f"Certificate check skipped because destination was blocked ({exc.code.value}).",
            "error": exc.code.value,
        }

    pinned_ip = target.resolved_addresses[0][0]
    ctx = _build_default_ssl_context()
    try:
        with socket.create_connection((pinned_ip, target.port), timeout=timeout_s) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=target.hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        issue = _classify_ssl_error(str(exc))
        labels = {
            "self_signed": "This site uses a self-signed HTTPS certificate (not trusted by browsers).",
            "expired": "This site's HTTPS certificate has expired.",
            "hostname_mismatch": "This site's HTTPS certificate does not match its web address.",
            "untrusted_issuer": "This site's HTTPS certificate comes from an untrusted issuer.",
            "verification_failed": "This site's HTTPS certificate failed security verification.",
        }
        return {
            "status": "completed",
            "https": True,
            "valid": False,
            "issue": issue,
            "issuer": None,
            "subject": target.hostname,
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "summary": labels[issue],
            "error": issue,
        }
    except (OSError, socket.timeout, ssl.SSLError) as exc:
        return {
            "status": "failed",
            "https": True,
            "valid": False,
            "issue": "connection_failed",
            "issuer": None,
            "subject": target.hostname,
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "summary": "Could not inspect the site's HTTPS certificate.",
            "error": str(exc)[:160],
        }

    issuer = _extract_rdn_field(cert.get("issuer"), "organizationName") or _extract_rdn_field(
        cert.get("issuer"), "commonName"
    )
    subject = _extract_rdn_field(cert.get("subject"), "commonName") or target.hostname
    not_before = _parse_cert_time(cert.get("notBefore"))
    not_after = _parse_cert_time(cert.get("notAfter"))
    current = now or datetime.now(timezone.utc)
    days_left = (not_after - current).days if not_after is not None else None

    if days_left is not None and days_left < 0:
        return {
            "status": "completed",
            "https": True,
            "valid": False,
            "issue": "expired",
            "issuer": issuer,
            "subject": subject,
            "valid_from": not_before.date().isoformat() if not_before else None,
            "valid_until": not_after.date().isoformat() if not_after else None,
            "days_until_expiry": days_left,
            "summary": f"Certificate expired on {not_after.date().isoformat()}.",
            "error": "expired",
        }

    issuer_label = issuer or "a trusted certificate authority"
    expiry_text = (
        f", valid for {days_left} more days" if days_left is not None else ""
    )
    return {
        "status": "completed",
        "https": True,
        "valid": True,
        "issue": None,
        "issuer": issuer,
        "subject": subject,
        "valid_from": not_before.date().isoformat() if not_before else None,
        "valid_until": not_after.date().isoformat() if not_after else None,
        "days_until_expiry": days_left,
        "summary": f"Valid HTTPS certificate issued by {issuer_label}{expiry_text}.",
        "error": None,
    }
