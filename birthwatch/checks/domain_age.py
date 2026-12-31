"""Domain age check via RDAP using pinned HTTPS connections."""

from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from birthwatch.safety import (
    FetchSafetyError,
    PinnedHTTPSConnection,
    classify_ip,
    validate_and_resolve_url,
)

# Common multi-label public suffixes so registrable domains resolve cleanly offline.
_MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
        "co.in", "org.in", "gov.in", "ac.in", "net.in", "nic.in", "edu.in",
        "com.au", "net.au", "org.au", "gov.au", "edu.au",
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
        "co.nz", "gov.nz", "co.za", "com.br", "com.cn", "com.sg", "com.mx",
    }
)

# Shared hosting suffixes stay separate for cross-domain redirect warnings,
# though RDAP records live on the parent domain itself (e.g. vercel.app).
_SHARED_HOSTING_SUFFIXES: frozenset[str] = frozenset(
    {"vercel.app", "github.io", "netlify.app", "onrender.com", "pages.dev"}
)


def extract_rdap_domain(hostname: str) -> str:
    """Return the parent domain accepted by RDAP (e.g. app.vercel.app -> vercel.app)."""
    domain = extract_registrable_domain(hostname)
    parts = domain.split(".")
    if len(parts) == 3 and ".".join(parts[-2:]) in _SHARED_HOSTING_SUFFIXES:
        return ".".join(parts[-2:])
    return domain


def extract_registrable_domain(hostname: str) -> str:
    """Return the registrable root domain (e.g. sub.bank.co.in -> bank.co.in)."""
    host = (hostname or "").lower().strip().rstrip(".")
    if not host or ":" in host:
        return host
    if not classify_ip(host).blocked or host.replace(".", "").isdigit():
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if (last_two in _MULTI_PART_SUFFIXES or last_two in _SHARED_HOSTING_SUFFIXES) and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _parse_rdap_date(raw: str) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fetch_rdap_json(domain: str, timeout_s: float = 5.0) -> tuple[int, dict[str, Any]]:
    url = f"https://rdap.org/domain/{domain}"
    target = validate_and_resolve_url(url, dns_timeout_s=3.0)
    pinned_ip = target.resolved_addresses[0][0]
    conn = PinnedHTTPSConnection(
        pinned_ip=pinned_ip,
        server_hostname=target.hostname,
        port=target.port,
        timeout=timeout_s,
    )
    try:
        conn.request(
            "GET",
            target.path_and_query,
            headers={
                "Host": target.hostname,
                "User-Agent": "BirthWatch-Inspector/0.1 (+rdap-domain-age)",
                "Accept": "application/rdap+json, application/json",
                "Connection": "close",
            },
        )
        res = conn.getresponse()
        # Handle single rdap.org redirect to registry RDAP safely
        if res.status in {301, 302, 303, 307, 308}:
            location = res.getheader("Location")
            res.close()
            conn.close()
            if not location:
                return res.status, {}
            next_target = validate_and_resolve_url(
                location, base_url=target.href, dns_timeout_s=3.0
            )
            if next_target.scheme != "https":
                return 0, {}
            conn = PinnedHTTPSConnection(
                pinned_ip=next_target.resolved_addresses[0][0],
                server_hostname=next_target.hostname,
                port=next_target.port,
                timeout=timeout_s,
            )
            conn.request(
                "GET",
                next_target.path_and_query,
                headers={
                    "Host": next_target.hostname,
                    "User-Agent": "BirthWatch-Inspector/0.1 (+rdap-domain-age)",
                    "Accept": "application/rdap+json, application/json",
                    "Connection": "close",
                },
            )
            res = conn.getresponse()

        raw = res.read(256 * 1024)
        status = res.status
        res.close()
        if status != 200:
            return status, {}
        return status, json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()


def check_domain_age(
    hostname: str,
    *,
    is_ip_literal: bool = False,
    rdap_fetcher: Optional[Callable[[str, float], tuple[int, dict[str, Any]]]] = None,
    now: Optional[datetime] = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Look up domain registration age via RDAP."""
    if is_ip_literal or ":" in (hostname or "") or (hostname or "").replace(".", "").isdigit():
        return {
            "status": "not_applicable",
            "domain": hostname,
            "registered_on": None,
            "age_days": None,
            "summary": "This link uses a raw IP address instead of a domain name.",
            "error": None,
        }

    domain = extract_registrable_domain(hostname)
    rdap_domain = extract_rdap_domain(hostname)
    if not rdap_domain or "." not in rdap_domain:
        return {
            "status": "failed",
            "domain": domain or hostname,
            "registered_on": None,
            "age_days": None,
            "summary": "Could not determine the domain name.",
            "error": "invalid_domain",
        }

    fetcher = rdap_fetcher or _fetch_rdap_json
    try:
        http_status, data = fetcher(rdap_domain, timeout_s)
    except (FetchSafetyError, OSError, socket.timeout, ValueError) as exc:
        return {
            "status": "failed",
            "domain": domain,
            "registered_on": None,
            "age_days": None,
            "summary": "Domain age could not be checked right now.",
            "error": str(exc)[:160],
        }

    if http_status != 200 or not isinstance(data, dict):
        return {
            "status": "failed",
            "domain": domain,
            "registered_on": None,
            "age_days": None,
            "summary": f"Domain age record was unavailable (status {http_status}).",
            "error": f"rdap_status_{http_status}",
        }

    reg_date: Optional[datetime] = None
    for event in data.get("events") or []:
        if str(event.get("eventAction", "")).lower() == "registration":
            reg_date = _parse_rdap_date(event.get("eventDate", ""))
            if reg_date is not None:
                break

    if reg_date is None:
        return {
            "status": "failed",
            "domain": domain,
            "registered_on": None,
            "age_days": None,
            "summary": "The domain registry did not list a registration date.",
            "error": "missing_registration_event",
        }

    current = now or datetime.now(timezone.utc)
    age_days = max(0, (current - reg_date).days)
    years = age_days // 365
    if years >= 2:
        human_age = f"{years} years old"
    elif age_days >= 60:
        human_age = f"{age_days // 30} months old"
    else:
        human_age = f"{age_days} days old"

    return {
        "status": "completed",
        "domain": domain,
        "registered_on": reg_date.date().isoformat(),
        "age_days": age_days,
        "summary": f"Registered {reg_date.date().isoformat()} ({human_age}).",
        "error": None,
    }
