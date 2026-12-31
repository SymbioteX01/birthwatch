"""Threat-list checks: Google Safe Browsing v4 and abuse.ch URLhaus.

Reports status honestly:
- "completed" with match=True/False when the provider returned a definitive answer.
- "unavailable" when an API key is not configured (never fakes a clean pass!).
- "failed" when a provider timed out or returned an error.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional

from birthwatch.safety.safe_fetch import _build_default_ssl_context

PostJsonFn = Callable[[str, bytes, dict[str, str], float], tuple[int, dict[str, Any]]]


def _default_post(
    url: str,
    body: bytes,
    headers: dict[str, str],
    timeout_s: float,
) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    ctx = _build_default_ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s, context=ctx) as res:
            data = res.read(256 * 1024)
            return int(res.status), json.loads(data.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(64 * 1024)
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            parsed = {}
        return int(exc.code), parsed


def check_google_safe_browsing(
    url: str,
    *,
    api_key: Optional[str] = None,
    post_fn: Optional[PostJsonFn] = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    key = (api_key if api_key is not None else os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "")).strip()
    if not key:
        return {
            "provider": "Google Safe Browsing",
            "status": "unavailable",
            "matched": False,
            "details": "API key not configured on server.",
        }

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(key)}"
    payload = json.dumps(
        {
            "client": {"clientId": "birthwatch", "clientVersion": "0.1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
    ).encode("utf-8")

    sender = post_fn or _default_post
    try:
        status, data = sender(
            endpoint,
            payload,
            {"Content-Type": "application/json"},
            timeout_s,
        )
    except Exception as exc:
        return {
            "provider": "Google Safe Browsing",
            "status": "failed",
            "matched": False,
            "details": f"Check failed: {type(exc).__name__}",
        }

    if status != 200 or not isinstance(data, dict):
        return {
            "provider": "Google Safe Browsing",
            "status": "failed",
            "matched": False,
            "details": f"Service returned status {status}.",
        }

    matches = data.get("matches") or []
    if matches:
        threat_types = sorted({str(m.get("threatType", "UNKNOWN")) for m in matches})
        return {
            "provider": "Google Safe Browsing",
            "status": "completed",
            "matched": True,
            "details": f"Flagged on Google Safe Browsing ({', '.join(threat_types)}).",
        }

    return {
        "provider": "Google Safe Browsing",
        "status": "completed",
        "matched": False,
        "details": "No match found.",
    }


def check_urlhaus(
    url: str,
    *,
    auth_key: Optional[str] = None,
    post_fn: Optional[PostJsonFn] = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    key = (auth_key if auth_key is not None else os.environ.get("URLHAUS_AUTH_KEY", "")).strip()
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if key:
        headers["Auth-Key"] = key
    payload = urllib.parse.urlencode({"url": url}).encode("ascii")

    sender = post_fn or _default_post
    try:
        status, data = sender(
            "https://urlhaus-api.abuse.ch/v1/url/",
            payload,
            headers,
            timeout_s,
        )
    except Exception as exc:
        return {
            "provider": "URLhaus",
            "status": "failed",
            "matched": False,
            "details": f"Check failed: {type(exc).__name__}",
        }

    if status in {401, 403}:
        return {
            "provider": "URLhaus",
            "status": "unavailable",
            "matched": False,
            "details": "URLhaus Auth-Key is required on this server.",
        }

    if status != 200 or not isinstance(data, dict):
        return {
            "provider": "URLhaus",
            "status": "failed",
            "matched": False,
            "details": f"Service returned status {status}.",
        }

    query_status = str(data.get("query_status", "")).lower()
    if query_status == "ok":
        threat = str(data.get("threat") or "malware_url")
        return {
            "provider": "URLhaus",
            "status": "completed",
            "matched": True,
            "details": f"Listed on URLhaus ({threat}).",
        }

    if query_status == "no_results":
        return {
            "provider": "URLhaus",
            "status": "completed",
            "matched": False,
            "details": "No match found.",
        }

    return {
        "provider": "URLhaus",
        "status": "failed",
        "matched": False,
        "details": f"Unexpected URLhaus status: {query_status or 'unknown'}.",
    }


def check_threat_lists(
    urls: list[str],
    *,
    post_fn: Optional[PostJsonFn] = None,
) -> dict[str, Any]:
    """Check initial and final URLs against configured threat intelligence feeds."""
    unique_urls = []
    for u in urls:
        if u and u.startswith(("http://", "https://")) and u not in unique_urls:
            unique_urls.append(u)

    if not unique_urls:
        return {
            "status": "failed",
            "matched": False,
            "summary": "No inspectable URL available for threat-list lookup.",
            "providers": [],
        }

    target_url = unique_urls[-1]
    gsb = check_google_safe_browsing(target_url, post_fn=post_fn)
    uh = check_urlhaus(target_url, post_fn=post_fn)

    # Also check initial URL if redirected across addresses and no match yet.
    if len(unique_urls) > 1 and not (gsb["matched"] or uh["matched"]):
        initial_url = unique_urls[0]
        if gsb["status"] == "completed":
            gsb_init = check_google_safe_browsing(initial_url, post_fn=post_fn)
            if gsb_init["matched"]:
                gsb = gsb_init
        if uh["status"] == "completed":
            uh_init = check_urlhaus(initial_url, post_fn=post_fn)
            if uh_init["matched"]:
                uh = uh_init

    providers = [gsb, uh]
    matched = any(p["matched"] for p in providers)
    statuses = [p["status"] for p in providers]

    if matched:
        matched_names = [p["provider"] for p in providers if p["matched"]]
        return {
            "status": "completed",
            "matched": True,
            "summary": f"Matched known threat list: {', '.join(matched_names)}.",
            "providers": providers,
        }

    if all(s == "completed" for s in statuses):
        return {
            "status": "completed",
            "matched": False,
            "summary": "No matches on Google Safe Browsing or URLhaus.",
            "providers": providers,
        }

    completed_names = [p["provider"] for p in providers if p["status"] == "completed"]
    incomplete_names = [p["provider"] for p in providers if p["status"] != "completed"]
    overall_status = "unavailable" if all(s == "unavailable" for s in statuses) else "incomplete"
    if completed_names:
        summary = f"Clean on {', '.join(completed_names)}; {', '.join(incomplete_names)} unavailable."
    else:
        summary = f"Threat-list lookup incomplete ({', '.join(incomplete_names)} unavailable)."

    return {
        "status": overall_status,
        "matched": False,
        "summary": summary,
        "providers": providers,
    }
