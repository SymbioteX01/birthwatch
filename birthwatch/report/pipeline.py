"""End-to-end inspection pipeline tying fetch safety, Playwright, metadata checks, and verdict."""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlsplit

from birthwatch.checks.certificate import inspect_tls_certificate
from birthwatch.checks.domain_age import check_domain_age
from birthwatch.checks.threat_lists import check_threat_lists
from birthwatch.inspector.container_runner import (
    get_active_isolation_mode,
    run_isolated_inspection,
)
from birthwatch.safety import FetchSafetyError, validate_and_resolve_url

from .analyzer import build_report


async def inspect_link(raw_url: str) -> dict[str, Any]:
    """Run all safety gates, isolated browser inspection, checks, and build plain-language report."""
    url_input = str(raw_url or "").strip()

    # Gate 1: Fetch safety validation BEFORE launching browser or external checks.
    try:
        resolved = await asyncio.to_thread(validate_and_resolve_url, url_input)
    except FetchSafetyError as exc:
        blocked_browser = {
            "status": "blocked",
            "isolation_mode": get_active_isolation_mode(),
            "initial_url": url_input,
            "final_url": url_input,
            "http_status": None,
            "error_code": exc.code.value,
            "error_message": f"Blocked for safety: {exc}",
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [{"url": url_input[:200], "reason": exc.code.value}],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [],
        }
        return build_report(
            requested_url=url_input,
            browser_result=blocked_browser,
            domain_age={
                "status": "not_applicable",
                "domain": "",
                "registered_on": None,
                "age_days": None,
                "summary": "Skipped because the link was blocked before connecting.",
                "error": exc.code.value,
            },
            certificate={
                "status": "failed",
                "https": False,
                "valid": False,
                "issue": "blocked_destination",
                "issuer": None,
                "subject": None,
                "valid_from": None,
                "valid_until": None,
                "days_until_expiry": None,
                "summary": "Skipped because the link was blocked before connecting.",
                "error": exc.code.value,
            },
            threat_lists={
                "status": "unavailable",
                "matched": False,
                "summary": "Skipped because the link was blocked before connecting.",
                "providers": [],
            },
        )

    # Gate 2: Run isolated Playwright inspection + independent metadata checks.
    browser_result = await run_isolated_inspection(resolved.href)
    final_url = browser_result.get("final_url") or resolved.href
    parsed_final = urlsplit(final_url)
    final_host = (parsed_final.hostname or resolved.hostname).lower()
    is_final_ip = resolved.is_ip_literal and final_host == resolved.hostname

    domain_age, certificate, threat_lists = await asyncio.gather(
        asyncio.to_thread(
            check_domain_age,
            final_host,
            is_ip_literal=is_final_ip,
        ),
        asyncio.to_thread(inspect_tls_certificate, final_url),
        asyncio.to_thread(check_threat_lists, [resolved.href, final_url]),
    )

    return build_report(
        requested_url=resolved.href,
        browser_result=browser_result,
        domain_age=domain_age,
        certificate=certificate,
        threat_lists=threat_lists,
    )
